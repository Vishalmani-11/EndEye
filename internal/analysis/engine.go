// Package analysis runs EndEye's passive analyzers over already-fetched crawl
// observations. It performs no network I/O and never executes JavaScript.
package analysis

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/javascript"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

// Engine runs a fixed, per-instance set of modules.
type Engine struct {
	modules []core.Module
	clock   core.Clock
}

// Result is the deterministic passive analysis output. InferredEndpoints and
// ExternalHosts are additive: the existing counts keep their observed-only
// meaning, and inferred data is never registered or requested by analysis.
type Result struct {
	Findings        []findings.Finding
	Observations    []endpoint.Observation
	Endpoints       int
	Forms           int
	JavaScriptFiles int
	Routes          int
	Methods         int

	InferredEndpoints []endpoint.Endpoint
	ExternalHosts     []string

	JSDerivedEndpoints  int
	ClientRoutes        int
	WebSockets          int
	PartialRoutes       int
	ExternalReferences  int
	VendorFilesSkipped  int
	ExternalScripts     int
	InlineScripts       int
	QueryParameterNames []string
}

// New creates an engine. Modules are executed in the supplied order.
func New(modules []core.Module, clock core.Clock) (*Engine, error) {
	if clock == nil {
		clock = core.SystemClock{}
	}
	seen := make(map[string]struct{}, len(modules))
	copied := make([]core.Module, 0, len(modules))
	for _, module := range modules {
		if module == nil {
			return nil, errors.New("analysis module is nil")
		}
		name := module.Name()
		if name == "" {
			return nil, errors.New("analysis module name is required")
		}
		if _, exists := seen[name]; exists {
			return nil, fmt.Errorf("analysis module %q is duplicated", name)
		}
		seen[name] = struct{}{}
		copied = append(copied, module)
	}
	return &Engine{modules: copied, clock: clock}, nil
}

// Analyze runs every selected module and deduplicates the combined findings.
func (e *Engine) Analyze(ctx context.Context, in core.ScanInput) (Result, error) {
	if e == nil {
		return Result{}, errors.New("analysis engine is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	in.Observations = observation.CloneResponses(in.Observations)
	in.Scripts = observation.CloneScripts(in.Scripts)
	// Passive analysis is offline by construction: analyzers receive no HTTP
	// client or sessions, so they cannot fetch more data or reuse credentials.
	in.HTTP = nil
	in.Sessions = nil
	if in.Clock == nil {
		in.Clock = e.clock
	}
	var observed []endpoint.Observation
	callerObserve := in.Observe
	in.Observe = func(obs endpoint.Observation) {
		observed = append(observed, obs)
		if callerObserve != nil {
			callerObserve(obs)
		}
	}
	js := javascript.Analyze(in.Scripts)

	result := Result{
		Endpoints:       in.Endpoints.Len(),
		Forms:           countForms(in.Endpoints),
		JavaScriptFiles: len(js.Files),
		Routes:          len(js.Routes),
		Methods:         len(js.Methods),
	}
	var all []findings.Finding
	for _, module := range e.modules {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		name := module.Name()
		found, err := module.Analyze(ctx, in)
		if err != nil {
			return Result{}, fmt.Errorf("module %s: %w", name, err)
		}
		for _, finding := range found {
			if finding.Module != name {
				return Result{}, fmt.Errorf("module %s produced a finding attributed to %q", name, finding.Module)
			}
			if finding.Validated || finding.Status == findings.StatusValidated {
				return Result{}, fmt.Errorf("module %s produced a validated finding during passive analysis", name)
			}
			if err := finding.Validate(); err != nil {
				return Result{}, fmt.Errorf("module %s produced an invalid finding: %w", name, err)
			}
			all = append(all, finding)
		}
	}
	result.Findings = Deduplicate(all)
	result.Observations = deduplicateObservations(observed)
	// Derivation is offline and runs after modules so they keep seeing only
	// observed endpoints.
	derived := deriveInferred(in, js)
	result.InferredEndpoints = derived.endpoints
	result.ExternalHosts = derived.externalHosts
	result.QueryParameterNames = derived.queryParameterNames
	applyDerivedCounters(&result, js)
	return result, nil
}

// deduplicateObservations returns a deterministic, duplicate-free list.
func deduplicateObservations(items []endpoint.Observation) []endpoint.Observation {
	if len(items) == 0 {
		return nil
	}
	sorted := append([]endpoint.Observation(nil), items...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].URL != sorted[j].URL {
			return sorted[i].URL < sorted[j].URL
		}
		if sorted[i].Method != sorted[j].Method {
			return sorted[i].Method < sorted[j].Method
		}
		return sorted[i].Text < sorted[j].Text
	})
	out := sorted[:0]
	for _, obs := range sorted {
		if strings.TrimSpace(obs.Text) == "" {
			continue
		}
		if len(out) > 0 && out[len(out)-1] == obs {
			continue
		}
		out = append(out, obs)
	}
	return out
}

// HasReportableFinding reports whether a finding is medium severity or higher
// with at least medium confidence. This is the CLI's exit-code policy.
func HasReportableFinding(items []findings.Finding) bool {
	for _, finding := range items {
		if finding.Severity.AtLeastMedium() && finding.Confidence != findings.ConfidenceLow {
			return true
		}
	}
	return false
}

func countForms(snapshot endpoint.Snapshot) int {
	seen := make(map[string]struct{})
	for _, page := range snapshot.All() {
		for _, form := range page.Forms {
			parts := []string{form.Action, string(form.Method), form.Enctype}
			for _, param := range form.Parameters {
				parts = append(parts, string(param.Location)+":"+param.Name)
			}
			key := strings.Join(parts, "\x00")
			seen[key] = struct{}{}
		}
	}
	return len(seen)
}

// Deduplicate merges findings with identical deterministic IDs. It chooses the
// strongest status/severity/confidence and merges non-conflicting evidence
// details, so repeated observations do not create duplicate terminal output.
func Deduplicate(items []findings.Finding) []findings.Finding {
	if len(items) == 0 {
		return nil
	}
	sorted := append([]findings.Finding(nil), items...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if moduleOrder(sorted[i].Module) != moduleOrder(sorted[j].Module) {
			return moduleOrder(sorted[i].Module) < moduleOrder(sorted[j].Module)
		}
		if sorted[i].URL != sorted[j].URL {
			return sorted[i].URL < sorted[j].URL
		}
		if sorted[i].Parameter != sorted[j].Parameter {
			return sorted[i].Parameter < sorted[j].Parameter
		}
		if sorted[i].Title != sorted[j].Title {
			return sorted[i].Title < sorted[j].Title
		}
		return sorted[i].ID < sorted[j].ID
	})

	byID := make(map[string]int)
	out := make([]findings.Finding, 0, len(sorted))
	for _, finding := range sorted {
		if index, exists := byID[finding.ID]; exists {
			out[index] = mergeFindings(out[index], finding)
			continue
		}
		byID[finding.ID] = len(out)
		out = append(out, finding)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if moduleOrder(out[i].Module) != moduleOrder(out[j].Module) {
			return moduleOrder(out[i].Module) < moduleOrder(out[j].Module)
		}
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		if out[i].Parameter != out[j].Parameter {
			return out[i].Parameter < out[j].Parameter
		}
		if out[i].Title != out[j].Title {
			return out[i].Title < out[j].Title
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func mergeFindings(a, b findings.Finding) findings.Finding {
	if betterFinding(b, a) {
		a, b = b, a
	}
	if a.Evidence.Summary == "" {
		a.Evidence.Summary = b.Evidence.Summary
	}
	if a.Evidence.Location == "" {
		a.Evidence.Location = b.Evidence.Location
	}
	if a.Evidence.Details == nil && len(b.Evidence.Details) > 0 {
		a.Evidence.Details = make(map[string]string, len(b.Evidence.Details))
	}
	for key, value := range b.Evidence.Details {
		if _, exists := a.Evidence.Details[key]; !exists {
			a.Evidence.Details[key] = value
		}
	}
	if a.Remediation == "" {
		a.Remediation = b.Remediation
	}
	a.References = mergeStrings(a.References, b.References)
	if a.Timestamp.IsZero() || (!b.Timestamp.IsZero() && b.Timestamp.Before(a.Timestamp)) {
		a.Timestamp = b.Timestamp
	}
	return a
}

func betterFinding(a, b findings.Finding) bool {
	if statusRank(a.Status) != statusRank(b.Status) {
		return statusRank(a.Status) > statusRank(b.Status)
	}
	if severityRank(a.Severity) != severityRank(b.Severity) {
		return severityRank(a.Severity) > severityRank(b.Severity)
	}
	if confidenceRank(a.Confidence) != confidenceRank(b.Confidence) {
		return confidenceRank(a.Confidence) > confidenceRank(b.Confidence)
	}
	if !a.Timestamp.Equal(b.Timestamp) {
		if a.Timestamp.IsZero() {
			return false
		}
		if b.Timestamp.IsZero() {
			return true
		}
		return a.Timestamp.Before(b.Timestamp)
	}
	return a.Evidence.Summary < b.Evidence.Summary
}

func statusRank(status findings.Status) int {
	switch status {
	case findings.StatusValidated:
		return 6
	case findings.StatusPotential:
		return 5
	case findings.StatusSuspected:
		return 4
	case findings.StatusDiscovered:
		return 3
	case findings.StatusInconclusive:
		return 2
	case findings.StatusNotApplicable:
		return 1
	default:
		return 0
	}
}

func severityRank(severity findings.Severity) int {
	switch severity {
	case findings.SeverityCritical:
		return 5
	case findings.SeverityHigh:
		return 4
	case findings.SeverityMedium:
		return 3
	case findings.SeverityLow:
		return 2
	case findings.SeverityInformational:
		return 1
	default:
		return 0
	}
}

func confidenceRank(confidence findings.Confidence) int {
	switch confidence {
	case findings.ConfidenceHigh:
		return 3
	case findings.ConfidenceMedium:
		return 2
	case findings.ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func moduleOrder(name string) int {
	switch name {
	case "xss":
		return 1
	case "csrf":
		return 2
	case "iac":
		return 3
	case "gdpr":
		return 4
	case "pii":
		return 5
	case "redirect":
		return 6
	default:
		return 99
	}
}

func mergeStrings(a, b []string) []string {
	out := append([]string(nil), a...)
	seen := make(map[string]struct{}, len(out))
	for _, value := range out {
		seen[value] = struct{}{}
	}
	for _, value := range b {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
