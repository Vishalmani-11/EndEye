// Package findings defines EndEye's evidence-backed finding model.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/redact"
)

// Status is the lifecycle state of a finding.
type Status string

const (
	StatusDiscovered    Status = "discovered"
	StatusSuspected     Status = "suspected"
	StatusPotential     Status = "potential"
	StatusValidated     Status = "validated"
	StatusInconclusive  Status = "inconclusive"
	StatusNotApplicable Status = "not_applicable"
)

// Valid reports whether s is a known status.
func (s Status) Valid() bool {
	switch s {
	case StatusDiscovered, StatusSuspected, StatusPotential, StatusValidated, StatusInconclusive, StatusNotApplicable:
		return true
	default:
		return false
	}
}

// Severity is the assessed impact of a finding.
type Severity string

const (
	SeverityInformational Severity = "informational"
	SeverityLow           Severity = "low"
	SeverityMedium        Severity = "medium"
	SeverityHigh          Severity = "high"
	SeverityCritical      Severity = "critical"
)

// Valid reports whether s is a known severity.
func (s Severity) Valid() bool {
	switch s {
	case SeverityInformational, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}

// AtLeastMedium reports whether s is medium or higher.
func (s Severity) AtLeastMedium() bool {
	switch s {
	case SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}

// Confidence is how strongly the available evidence supports a finding.
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// Valid reports whether c is a known confidence.
func (c Confidence) Valid() bool {
	switch c {
	case ConfidenceLow, ConfidenceMedium, ConfidenceHigh:
		return true
	default:
		return false
	}
}

// Evidence is structured, already-redacted metadata supporting a finding.
// Raw response bodies, credentials, cookies, and full PII must never be put
// here. Redaction helpers live in internal/redact.
type Evidence struct {
	Summary  string            `json:"summary,omitempty"`
	Location string            `json:"location,omitempty"`
	Details  map[string]string `json:"details,omitempty"`
}

// Empty reports whether the evidence contains any information.
func (e Evidence) Empty() bool {
	return strings.TrimSpace(e.Summary) == "" &&
		strings.TrimSpace(e.Location) == "" &&
		len(e.Details) == 0
}

// Finding is a single analyzer result.
type Finding struct {
	ID          string          `json:"id"`
	Module      string          `json:"module"`
	Title       string          `json:"title"`
	URL         string          `json:"url"`
	Method      endpoint.Method `json:"method"`
	Parameter   string          `json:"parameter,omitempty"`
	Status      Status          `json:"status"`
	Severity    Severity        `json:"severity"`
	Confidence  Confidence      `json:"confidence"`
	Evidence    Evidence        `json:"evidence"`
	Remediation string          `json:"remediation,omitempty"`
	References  []string        `json:"references,omitempty"`
	Validated   bool            `json:"validated"`
	Timestamp   time.Time       `json:"timestamp"`
}

// Params are the inputs required to construct a validated finding model.
type Params struct {
	Module      string
	Title       string
	URL         string
	Method      endpoint.Method
	Parameter   string
	Status      Status
	Severity    Severity
	Confidence  Confidence
	Evidence    Evidence
	Remediation string
	References  []string
	Timestamp   time.Time
}

// New constructs a Finding, normalizing its URL and computing its
// deterministic ID. It rejects "validated" findings without evidence.
func New(p Params) (Finding, error) {
	normalized, err := endpoint.NormalizeURL(p.URL)
	if err != nil {
		return Finding{}, err
	}
	module := strings.TrimSpace(p.Module)
	title := strings.TrimSpace(p.Title)
	f := Finding{
		ID:          ComputeID(module, normalized, p.Method, p.Parameter, p.Evidence.Location, findingType(title, p.Evidence)),
		Module:      module,
		Title:       title,
		URL:         normalized,
		Method:      p.Method,
		Parameter:   p.Parameter,
		Status:      p.Status,
		Severity:    p.Severity,
		Confidence:  p.Confidence,
		Evidence:    cloneEvidence(p.Evidence),
		Remediation: p.Remediation,
		References:  append([]string(nil), p.References...),
		Validated:   p.Status == StatusValidated,
		Timestamp:   p.Timestamp.UTC(),
	}
	if err := f.Validate(); err != nil {
		return Finding{}, err
	}
	return f, nil
}

// SafeURL returns a normalized finding URL with query and fragment values
// removed. Parameter names are recorded separately, so evidence never needs to
// retain a query value that could be a token or PII.
func SafeURL(raw string) string {
	safe, ok := SafeURLValue(raw)
	if !ok {
		return "[invalid-url]"
	}
	return safe
}

// SafeURLValue is SafeURL with an explicit validity result. Analyzers use it
// to skip static references that cannot become evidence-backed findings.
func SafeURLValue(raw string) (string, bool) {
	safe := redact.URLPath(raw)
	normalized, err := endpoint.NormalizeURL(safe)
	if err != nil {
		return "", false
	}
	return normalized, true
}

// ComputeID returns the deterministic finding identifier. The key is module,
// normalized URL, method, parameter, evidence location, and finding type.
// Timestamps, severity, and confidence do not affect identity, so repeated
// observations of the same issue deduplicate to the same ID while different
// vulnerability types or locations on one endpoint stay separate. Callers pass
// the stable finding type (an indicator such as "xss.dom.sink_only"), not a
// human-readable title that may change wording.
func ComputeID(module, normalizedURL string, method endpoint.Method, parameter, location, findingType string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		module, normalizedURL, string(method), parameter, location, findingType,
	}, "\x00")))
	return "fnd_" + hex.EncodeToString(sum[:])
}

// findingType returns the stable identity type for a finding. It prefers the
// explicit finding_type evidence detail produced by the scoring table and
// falls back to the title for findings constructed before M3.
func findingType(title string, e Evidence) string {
	if e.Details != nil {
		if value := strings.TrimSpace(e.Details["finding_type"]); value != "" {
			return value
		}
	}
	return title
}

// Validate checks all finding invariants, including evidence for validated
// status and consistency of the stored ID and Validated flag.
func (f Finding) Validate() error {
	if strings.TrimSpace(f.Module) == "" {
		return errors.New("finding module is required")
	}
	if strings.TrimSpace(f.Title) == "" {
		return errors.New("finding title is required")
	}
	normalized, err := endpoint.NormalizeURL(f.URL)
	if err != nil {
		return err
	}
	if normalized != f.URL {
		return errors.New("finding URL is not normalized")
	}
	if !f.Method.Valid() {
		return errors.New("finding method is invalid")
	}
	if !f.Status.Valid() {
		return errors.New("finding status is invalid")
	}
	if !f.Severity.Valid() {
		return errors.New("finding severity is invalid")
	}
	if !f.Confidence.Valid() {
		return errors.New("finding confidence is invalid")
	}
	if f.Timestamp.IsZero() {
		return errors.New("finding timestamp is required")
	}
	if f.Status == StatusValidated {
		if !f.Validated {
			return errors.New("validated finding must set validated=true")
		}
		if f.Evidence.Empty() {
			return errors.New("validated finding requires recorded evidence")
		}
	} else if f.Validated {
		return errors.New("non-validated finding must not set validated=true")
	}
	wantID := ComputeID(f.Module, f.URL, f.Method, f.Parameter, f.Evidence.Location, findingType(f.Title, f.Evidence))
	if f.ID != wantID {
		return fmt.Errorf("finding ID does not match content")
	}
	return nil
}

func cloneEvidence(e Evidence) Evidence {
	if e.Details == nil {
		return Evidence{Summary: e.Summary, Location: e.Location}
	}
	details := make(map[string]string, len(e.Details))
	for k, v := range e.Details {
		details[k] = v
	}
	return Evidence{Summary: e.Summary, Location: e.Location, Details: details}
}
