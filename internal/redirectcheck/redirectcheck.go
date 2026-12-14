// Package redirectcheck performs the controlled active follow-up to passive
// redirect-parameter leads. It sends one marker request per candidate through
// the shared crawler transport, plus one control request with a second marker
// when the first would validate, and never follows the resulting redirect.
package redirectcheck

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/crawler"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/redact"
)

const (
	// DefaultMaxRequests bounds the number of actual DoRedirectProbe calls in
	// one Check, including control probes. Candidates beyond the bound are
	// counted, never requested.
	DefaultMaxRequests = 20
	// markerPrefix makes the synthetic value obviously non-navigable and easy
	// for a test fixture to recognize.
	markerPrefix = "endeye-redirect-"
	// findingType is the stable evidence identity for a validated marker
	// reflection. It is intentionally distinct from the passive redirect
	// finding_type so both findings survive deduplication.
	findingType = "redirect.validated.marker_reflection"
)

// ProbeClient is the one capability the check needs. It is implemented by
// *crawler.Client; tests may supply a narrower fake.
type ProbeClient interface {
	DoRedirectProbe(*http.Request) (crawler.RedirectProbe, error)
}

// Options configures a Checker.
type Options struct {
	Client ProbeClient
	Scope  core.Scope
	// MaxRequests is the hard cap on actual probe calls, including control
	// probes. Zero uses DefaultMaxRequests.
	MaxRequests int
	Clock       core.Clock
	// NewMarker is an optional deterministic marker seam for tests.
	NewMarker func() (string, error)
}

// Checker runs marker probes for passive redirect candidates.
type Checker struct {
	client      ProbeClient
	scope       core.Scope
	maxRequests int
	clock       core.Clock
	newMarker   func() (string, error)
}

// New creates a Checker. It performs no network I/O.
func New(opts Options) (*Checker, error) {
	if opts.Client == nil {
		return nil, errors.New("redirect check requires a probe client")
	}
	if opts.Scope == nil {
		return nil, errors.New("redirect check requires a scope")
	}
	maxRequests := opts.MaxRequests
	if maxRequests <= 0 {
		maxRequests = DefaultMaxRequests
	}
	clock := opts.Clock
	if clock == nil {
		clock = core.SystemClock{}
	}
	newMarker := opts.NewMarker
	if newMarker == nil {
		newMarker = defaultMarker
	}
	return &Checker{
		client:      opts.Client,
		scope:       opts.Scope,
		maxRequests: maxRequests,
		clock:       clock,
		newMarker:   newMarker,
	}, nil
}

// Result is the accounting and evidence from one Check. Findings contains only
// new validated findings; passive candidates are never mutated or discarded.
// A candidate that does not yield a validated observation leaves its passive
// finding exactly as analyzed and is counted as Inconclusive or Failed.
type Result struct {
	Candidates int
	// Probes is every actual DoRedirectProbe call, including control probes.
	Probes int
	// ControlProbes is the subset of Probes spent on control requests.
	ControlProbes int
	// Validated counts candidates confirmed by a first probe and a distinct
	// second-marker control probe.
	Validated int
	// Inconclusive counts candidates that were not validated for any
	// non-error reason, including the CouldNotConfirm subset.
	Inconclusive int
	// CouldNotConfirm counts candidates whose first probe looked positive but
	// whose control probe did not confirm parameter-specific control. It
	// includes control probes that were skipped by the budget or failed. It is
	// a subset of Inconclusive, not an additional outcome.
	CouldNotConfirm int
	// Failed counts candidates where the first request could not be built or
	// the first probe returned an error.
	Failed int
	// SkippedBudget counts candidates that received no probe because the
	// budget was already exhausted.
	SkippedBudget   int
	BudgetExhausted bool
	Findings        []findings.Finding
}

// Check evaluates every passive redirect candidate that can be reconstructed
// from the already-observed endpoint snapshot. It makes at most MaxRequests
// actual probe calls, including control probes, and never mutates the passive
// findings it consumes.
func (c *Checker) Check(ctx context.Context, passive []findings.Finding, snapshot endpoint.Snapshot) (Result, error) {
	if c == nil {
		return Result{}, errors.New("redirect checker is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	candidates := buildCandidates(passive, snapshot, c.scope)
	result := Result{Candidates: len(candidates)}
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if result.Probes >= c.maxRequests {
			result.SkippedBudget++
			result.BudgetExhausted = true
			continue
		}
		marker, err := c.newMarker()
		if err != nil {
			return result, fmt.Errorf("redirect check marker: %w", err)
		}
		req, err := newProbeRequest(ctx, candidate, marker)
		if err != nil {
			result.Failed++
			continue
		}
		result.Probes++
		probe, err := c.client.DoRedirectProbe(req)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return result, ctxErr
			}
			result.Failed++
			continue
		}
		if !probeConfirms(candidate.URL, probe, marker) {
			result.Inconclusive++
			continue
		}

		// A single marker reflection can be coincidental. Before validating,
		// require a second request with a distinct marker to prove that the
		// destination tracks this specific parameter rather than a fixed echo.
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if result.Probes >= c.maxRequests {
			result.BudgetExhausted = true
			result.Inconclusive++
			result.CouldNotConfirm++
			continue
		}
		controlMarker, err := c.newMarker()
		if err != nil {
			return result, fmt.Errorf("redirect check control marker: %w", err)
		}
		if strings.EqualFold(controlMarker, marker) {
			return result, errors.New("redirect check control marker must differ from the first marker")
		}
		controlReq, err := newProbeRequest(ctx, candidate, controlMarker)
		if err != nil {
			result.Inconclusive++
			result.CouldNotConfirm++
			continue
		}
		result.Probes++
		result.ControlProbes++
		controlProbe, err := c.client.DoRedirectProbe(controlReq)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return result, ctxErr
			}
			result.Inconclusive++
			result.CouldNotConfirm++
			continue
		}
		if !controlConfirms(candidate.URL, controlProbe, marker, controlMarker) {
			result.Inconclusive++
			result.CouldNotConfirm++
			continue
		}
		finding, err := c.validatedFinding(candidate, marker, probe, controlMarker, controlProbe)
		if err != nil {
			return result, fmt.Errorf("redirect check finding: %w", err)
		}
		result.Validated++
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

// probeConfirms reports whether one probe produced an observed redirect to a
// different origin whose destination contains that probe's marker.
func probeConfirms(sourceRaw string, probe crawler.RedirectProbe, marker string) bool {
	return probe.Observed &&
		originChanged(sourceRaw, probe.DestinationOrigin) &&
		markerReflected(probe.LocationForMatching(), marker)
}

// controlConfirms requires the distinct control marker to appear while the
// first marker does not. A destination that carries both markers is still a
// fixed or accumulating echo, not parameter-specific control.
func controlConfirms(sourceRaw string, probe crawler.RedirectProbe, firstMarker, controlMarker string) bool {
	return probeConfirms(sourceRaw, probe, controlMarker) &&
		!markerReflected(probe.LocationForMatching(), firstMarker)
}

// Close releases any idle connections owned by the probe client.
func (c *Checker) Close() {
	if c == nil {
		return
	}
	if closer, ok := c.client.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

type candidate struct {
	URL       string
	Method    endpoint.Method
	Parameter string
}

// buildCandidates only uses parameter names that the passive redirect module
// already attached to an observed endpoint. It never synthesizes a URL and
// never invents a parameter.
func buildCandidates(passive []findings.Finding, snapshot endpoint.Snapshot, scope core.Scope) []candidate {
	if scope == nil {
		return nil
	}
	type endpointKey struct {
		url    string
		method endpoint.Method
	}
	observed := make(map[endpointKey]string)
	for _, item := range snapshot.All() {
		safe := findings.SafeURL(item.URL)
		if safe == "[invalid-url]" {
			continue
		}
		key := endpointKey{url: safe, method: item.Method}
		if _, exists := observed[key]; !exists {
			observed[key] = item.URL
		}
	}

	seen := make(map[string]struct{})
	out := make([]candidate, 0, len(passive))
	for _, finding := range passive {
		if finding.Module != "redirect" {
			continue
		}
		parameter := strings.TrimSpace(finding.Parameter)
		if parameter == "" || !finding.Method.Requestable() {
			continue
		}
		safe := findings.SafeURL(finding.URL)
		raw, ok := observed[endpointKey{url: safe, method: finding.Method}]
		if !ok {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" {
			continue
		}
		if _, ok := parsed.Query()[parameter]; !ok {
			continue
		}
		if err := scope.CheckURL(raw); err != nil {
			continue
		}
		key := raw + "\x00" + string(finding.Method) + "\x00" + parameter
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, candidate{URL: raw, Method: finding.Method, Parameter: parameter})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Parameter < out[j].Parameter
	})
	return out
}

func newProbeRequest(ctx context.Context, c candidate, marker string) (*http.Request, error) {
	parsed, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	query := parsed.Query()
	query.Set(c.Parameter, marker)
	parsed.RawQuery = query.Encode()
	parsed.Fragment = ""
	return http.NewRequestWithContext(ctx, string(c.Method), parsed.String(), nil)
}

func originChanged(sourceRaw, destinationOrigin string) bool {
	sourceOrigin := redact.URLOrigin(sourceRaw)
	if sourceOrigin == "[invalid-url]" || destinationOrigin == "" ||
		destinationOrigin == "[invalid-url]" {
		return false
	}
	return !strings.EqualFold(sourceOrigin, destinationOrigin)
}

func markerReflected(destination, marker string) bool {
	if marker == "" {
		return false
	}
	lower := strings.ToLower(destination)
	for _, form := range []string{marker, url.QueryEscape(marker), url.PathEscape(marker)} {
		if strings.Contains(lower, strings.ToLower(form)) {
			return true
		}
	}
	return false
}

func (c *Checker) validatedFinding(candidate candidate, marker string, probe crawler.RedirectProbe, controlMarker string, controlProbe crawler.RedirectProbe) (findings.Finding, error) {
	safeURL := findings.SafeURL(candidate.URL)
	if safeURL == "[invalid-url]" {
		return findings.Finding{}, errors.New("candidate URL could not be safely rendered")
	}
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "controlled redirect marker probes with control",
		SourceURL:       safeURL,
		Location:        "controlled marker probes of query parameter " + candidate.Parameter + " on " + safeURL,
		Observed: "A controlled request set query parameter " + candidate.Parameter +
			" to a synthetic marker. The server returned a " + strconv.Itoa(probe.StatusCode) +
			" redirect whose Location contained the marker and whose origin differed from the request origin. " +
			"A second controlled request set the same parameter to a distinct marker and returned a " +
			strconv.Itoa(controlProbe.StatusCode) + " redirect whose Location contained that second marker, did not contain the first marker, and whose origin differed from the request origin. " +
			"The control probe confirms parameter-specific control rather than a fixed echo or an unrelated marker-shaped string. The redirects were not followed.",
		CannotConclude: "The destinations were not fetched; only the Location headers and their origins were observed. Browser and server behavior beyond the headers was not tested.",
		Extra: map[string]string{
			"finding_type":               findingType,
			"parameter":                  candidate.Parameter,
			"marker":                     marker,
			"marker_reflected":           "true",
			"destination_origin":         probe.DestinationOrigin,
			"destination_class":          "different origin; path and query withheld",
			"status_code":                strconv.Itoa(probe.StatusCode),
			"control_marker":             controlMarker,
			"control_marker_reflected":   "true",
			"control_destination_origin": controlProbe.DestinationOrigin,
			"control_status_code":        strconv.Itoa(controlProbe.StatusCode),
			"control_probe":              "confirmed parameter-specific control with a distinct marker",
			"probe":                      "DoRedirectProbe",
		},
	})
	return findings.New(findings.Params{
		Module:      "redirect",
		Title:       "Validated open redirect via reflected redirect parameter",
		URL:         safeURL,
		Method:      candidate.Method,
		Parameter:   candidate.Parameter,
		Status:      findings.StatusValidated,
		Severity:    findings.SeverityMedium,
		Confidence:  findings.ConfidenceHigh,
		Evidence:    evidence,
		Remediation: "Validate redirect destinations against an exact allowlist and never reflect user-controlled values into a Location header.",
		Timestamp:   c.clock.Now(),
	})
}

func defaultMarker() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	// Set the RFC 4122 version and variant bits so the marker has the usual
	// UUID shape while remaining an EndEye-prefixed, non-navigable value.
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s%x-%x-%x-%x-%x", markerPrefix,
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}
