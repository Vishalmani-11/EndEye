// Package redirect implements passive open-redirect indicators from observed
// URLs, response metadata, and static JavaScript. It never follows redirects
// or sends validation requests.
package redirect

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/javascript"
	"github.com/Vishalmani-11/EndEye/internal/observation"
	"github.com/Vishalmani-11/EndEye/internal/redact"
)

// Analyzer reports observed and suspected redirect behavior.
type Analyzer struct{}

// New creates a passive redirect analyzer.
func New() *Analyzer { return &Analyzer{} }

// Name implements core.Module.
func (*Analyzer) Name() string { return "redirect" }

// Description implements core.Module.
func (*Analyzer) Description() string {
	return "Passive redirect-parameter, Location-header, and static client-side redirect indicators"
}

// Analyze implements core.Module.
func (a *Analyzer) Analyze(ctx context.Context, in core.ScanInput) ([]findings.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []findings.Finding
	seen := make(map[string]struct{})
	add := func(finding findings.Finding, err error) error {
		if err != nil {
			return err
		}
		if finding.ID == "" {
			return nil
		}
		if _, exists := seen[finding.ID]; exists {
			return nil
		}
		seen[finding.ID] = struct{}{}
		out = append(out, finding)
		return nil
	}

	handled := make(map[string]struct{})
	for _, obs := range in.Observations {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if obs.StatusCode < 300 || obs.StatusCode > 399 {
			continue
		}
		if err := a.analyzeObservation(in, obs, handled, add); err != nil {
			return nil, fmt.Errorf("redirect: %w", err)
		}
	}

	for _, page := range in.Endpoints.All() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parsed, err := url.Parse(page.URL)
		if err != nil {
			continue
		}
		for name, values := range parsed.Query() {
			if !redirectParameter(name) {
				continue
			}
			key := observationKey(page.URL, name)
			if _, exists := handled[key]; exists {
				continue
			}
			value := ""
			if len(values) > 0 {
				value = strings.TrimSpace(values[0])
			}
			if value != "" && nonHTTPScheme(value) {
				finding, ferr := nonHTTPParameterFinding(in, page, name, value)
				if err := add(finding, ferr); err != nil {
					return nil, fmt.Errorf("redirect: %w", err)
				}
				continue
			}
			finding, ferr := parameterOnlyFinding(in, page, name, value)
			if err := add(finding, ferr); err != nil {
				return nil, fmt.Errorf("redirect: %w", err)
			}
		}
	}

	js := javascript.Analyze(in.Scripts)
	for _, ref := range js.Redirects {
		if !ref.Tainted {
			continue
		}
		if _, ok := findings.SafeURLValue(ref.URL); !ok {
			continue
		}
		finding, ferr := clientRedirectFinding(in, ref)
		if err := add(finding, ferr); err != nil {
			return nil, fmt.Errorf("redirect: %w", err)
		}
	}
	return out, nil
}

// analyzeObservation classifies one observed 3xx response. A same-origin or
// relative redirect is an observation; a potential finding requires both an
// out-of-scope destination and a redirect parameter in the crawled URL whose
// value matches the Location.
func (a *Analyzer) analyzeObservation(in core.ScanInput, obs observation.Response, handled map[string]struct{}, add func(findings.Finding, error) error) error {
	url := findings.SafeURL(obs.URL)
	method := methodOrGet(obs.Method)
	location := strings.TrimSpace(obs.Location)
	if location == "" {
		in.RecordObservation(endpoint.Observation{
			URL:    obs.URL,
			Method: method,
			Text:   fmt.Sprintf("3xx response (status %d) without a Location header; no redirect destination was available.", obs.StatusCode),
		})
		return nil
	}
	if nonHTTPScheme(location) {
		finding, err := nonHTTPFinding(in, obs, url, method, location)
		if err != nil {
			return err
		}
		return add(finding, nil)
	}
	dest, ok := resolveDestination(obs.URL, location)
	if !ok {
		in.RecordObservation(endpoint.Observation{
			URL:    obs.URL,
			Method: method,
			Text:   fmt.Sprintf("3xx response (status %d) contained a malformed or non-HTTP Location; it was not followed.", obs.StatusCode),
		})
		return nil
	}

	parameter, matched := matchingParameter(obs.URL, dest)
	external := externalDestination(obs.URL, dest)
	if !matched || !external {
		in.RecordObservation(endpoint.Observation{
			URL:    obs.URL,
			Method: method,
			Text:   redirectObservationText(obs.StatusCode, dest, matched, external),
		})
		if matched {
			handled[observationKey(obs.URL, parameter)] = struct{}{}
		}
		return nil
	}
	handled[observationKey(obs.URL, parameter)] = struct{}{}
	indicator := findings.RedirectObservedExternal
	if authFlowParameter(parameter, obs.URL) {
		indicator = findings.RedirectObservedExternalAuth
	}
	finding, err := externalFinding(in, obs, url, method, parameter, dest, indicator)
	if err != nil {
		return err
	}
	return add(finding, nil)
}

func redirectParameter(name string) bool {
	switch normalizeParameter(name) {
	case "redirect", "redir", "redirecturl", "redirecturi", "return", "returnurl",
		"returnto", "next", "continue", "destination", "callback", "url",
		"target", "goto", "back", "forward":
		return true
	default:
		return false
	}
}

// normalizeParameter lowercases a parameter name and removes separators so
// redirect_uri, redirectUri, redirect-uri, and REDIRECT_URI compare equally.
func normalizeParameter(name string) string {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	return normalized
}

// authFlowParameter reports whether the parameter is a known authentication or
// OAuth return parameter, or a generic return parameter on an auth-like page.
func authFlowParameter(name, pageURL string) bool {
	normalized := normalizeParameter(name)
	switch normalized {
	case "redirecturi", "return", "returnurl", "returnto", "continue", "callback":
		return true
	}
	if normalized != "next" && normalized != "redirect" && normalized != "url" && normalized != "destination" {
		return false
	}
	lower := strings.ToLower(pageURL)
	for _, marker := range []string{"login", "signin", "sign-in", "auth", "oauth", "sso", "session"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// matchingParameter returns the redirect parameter in rawURL whose value
// resolves to the same destination as the Location header.
func matchingParameter(rawURL, destination string) (string, bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	for name, values := range parsed.Query() {
		if !redirectParameter(name) || len(values) == 0 {
			continue
		}
		value := strings.TrimSpace(values[0])
		if value == "" || nonHTTPScheme(value) {
			continue
		}
		resolved, ok := resolveDestination(rawURL, value)
		if !ok {
			continue
		}
		if sameDestination(resolved, destination) {
			return name, true
		}
	}
	return "", false
}

func sameDestination(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Host, ub.Host) &&
		ua.EscapedPath() == ub.EscapedPath() &&
		ua.RawQuery == ub.RawQuery
}

func resolveDestination(baseRaw, value string) (string, bool) {
	base, err := url.Parse(baseRaw)
	if err != nil {
		return "", false
	}
	ref, err := url.Parse(strings.TrimSpace(value))
	if err != nil {
		return "", false
	}
	resolved := base.ResolveReference(ref)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return "", false
	}
	if resolved.Host == "" {
		return "", false
	}
	return resolved.String(), true
}

func nonHTTPScheme(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme == "" {
		return false
	}
	return parsed.Scheme != "http" && parsed.Scheme != "https"
}

func parameterOnlyFinding(in core.ScanInput, page endpoint.Endpoint, parameter, value string) (findings.Finding, error) {
	url := findings.SafeURL(page.URL)
	observed := "A redirect-like parameter name was observed, but no redirect behavior was observed in the crawl. A name alone is not evidence of an open redirect."
	if value != "" {
		observed = "A redirect-like parameter name and value were observed, but no matching 3xx response was observed. The parameter is a lead, not proof of an open redirect."
	}
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive query-parameter discovery",
		SourceURL:       url,
		Location:        "query parameter " + parameter + " on " + url,
		Observed:        observed,
		Extra: map[string]string{
			"parameter":     parameter,
			"value_present": strconv.FormatBool(value != ""),
		},
	})
	return scoredFinding(in, findings.RedirectParameterOnly, url, page.Method, parameter, evidence, "Remove unused redirect parameters or validate them against an allowlist; never reflect user-controlled URLs into navigation.")
}

func externalFinding(in core.ScanInput, obs observation.Response, url string, method endpoint.Method, parameter, destination string, indicator findings.Indicator) (findings.Finding, error) {
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive redirect-parameter and Location-header matching",
		SourceURL:       url,
		Location:        "query parameter " + parameter + " and Location header on " + url,
		Observed:        "A 3xx Location resolved to an out-of-scope host that matched the value of the redirect parameter in the crawled URL. The destination was not followed.",
		Extra: map[string]string{
			"status_code":        strconv.Itoa(obs.StatusCode),
			"parameter":          parameter,
			"destination":        redact.URLOrigin(destination),
			"destination_class":  "out-of-scope external host",
			"scope":              scopeLabel(in, destination),
			"matching_parameter": parameter,
		},
	})
	remediation := "Use a server-side allowlist of approved destinations and reject external or scheme-relative values."
	if indicator == findings.RedirectObservedExternalAuth {
		remediation = "Use exact-match redirect_uri registration, reject unregistered destinations, and do not derive post-login URLs from untrusted input."
	}
	return scoredFinding(in, indicator, url, method, parameter, evidence, remediation)
}

func nonHTTPFinding(in core.ScanInput, obs observation.Response, safeURL string, method endpoint.Method, location string) (findings.Finding, error) {
	scheme := "unknown"
	if parsed, err := url.Parse(strings.TrimSpace(location)); err == nil && parsed.Scheme != "" {
		scheme = parsed.Scheme + ":"
	}
	parameter, matched := matchingParameter(obs.URL, strings.TrimSpace(location))
	locationLabel := "Location header on " + safeURL
	if matched {
		locationLabel = "query parameter " + parameter + " and Location header on " + safeURL
	}
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive Location-header scheme classification",
		SourceURL:       safeURL,
		Location:        locationLabel,
		Observed:        "A 3xx response used a non-HTTP(S) destination scheme (" + scheme + "). The destination was not followed or executed.",
		Extra: map[string]string{
			"status_code": strconv.Itoa(obs.StatusCode),
			"scheme":      scheme,
			"parameter":   parameter,
		},
	})
	return scoredFinding(in, findings.RedirectNonHTTPScheme, safeURL, method, parameter, evidence, "Reject non-HTTP(S) destinations and never pass untrusted input to client-side navigation.")
}

func nonHTTPParameterFinding(in core.ScanInput, page endpoint.Endpoint, parameter, value string) (findings.Finding, error) {
	safeURL := findings.SafeURL(page.URL)
	scheme := "unknown"
	if parsed, err := url.Parse(strings.TrimSpace(value)); err == nil && parsed.Scheme != "" {
		scheme = parsed.Scheme + ":"
	}
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive redirect-parameter scheme classification",
		SourceURL:       safeURL,
		Location:        "query parameter " + parameter + " on " + safeURL,
		Observed:        "A redirect-like parameter value used a non-HTTP(S) scheme (" + scheme + "). No navigation was executed.",
		Extra: map[string]string{
			"scheme":    scheme,
			"parameter": parameter,
		},
	})
	return scoredFinding(in, findings.RedirectNonHTTPScheme, safeURL, page.Method, parameter, evidence, "Reject non-HTTP(S) destinations and never pass untrusted input to client-side navigation.")
}

func clientRedirectFinding(in core.ScanInput, ref javascript.RedirectRef) (findings.Finding, error) {
	url := findings.SafeURL(ref.URL)
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "static source-to-navigation association",
		SourceURL:       url,
		Location:        "script " + url + ":" + strconv.Itoa(ref.Line),
		Observed:        "Static JavaScript analysis observed a browser URL source flowing into a client-side navigation. JavaScript was not executed.",
		Extra: map[string]string{
			"pattern": ref.Pattern,
		},
	})
	return scoredFinding(in, findings.RedirectClientSideTainted, url, endpoint.MethodGET, "", evidence, "Validate client-side navigation against an allowlist and avoid assigning untrusted URL input to navigation APIs.")
}

func scoredFinding(in core.ScanInput, indicator findings.Indicator, url string, method endpoint.Method, parameter string, evidence findings.Evidence, remediation string) (findings.Finding, error) {
	rule, ok := findings.RuleFor(indicator)
	if !ok {
		return findings.Finding{}, fmt.Errorf("unknown scoring indicator %q", indicator)
	}
	if !rule.Finding {
		return findings.Finding{}, nil
	}
	params := findings.ApplyRule(rule, findings.Params{
		Module:      "redirect",
		URL:         url,
		Method:      method,
		Parameter:   parameter,
		Evidence:    evidence,
		Remediation: remediation,
		Timestamp:   in.Now(),
	})
	return findings.New(params)
}

func redirectObservationText(status int, destination string, matched, external bool) string {
	classification := "same-origin or relative"
	if external {
		classification = "external host without redirect-parameter evidence"
	}
	match := "no redirect parameter matched the Location"
	if matched {
		match = "a redirect parameter matched the Location"
	}
	return fmt.Sprintf("3xx response (status %d) resolved to a %s destination; %s. The redirect was not followed.", status, classification, match)
}

func externalDestination(sourceRaw, destRaw string) bool {
	source, err := url.Parse(sourceRaw)
	if err != nil {
		return true
	}
	dest, err := url.Parse(destRaw)
	if err != nil {
		return true
	}
	return !strings.EqualFold(source.Host, dest.Host)
}

func scopeLabel(in core.ScanInput, destination string) string {
	if in.Scope == nil {
		return "scope unavailable"
	}
	if err := in.Scope.CheckURL(destination); err != nil {
		return "outside authorized scope"
	}
	return "authorized by scope"
}

func methodOrGet(method endpoint.Method) endpoint.Method {
	if method.Valid() {
		return method
	}
	return endpoint.MethodGET
}

func observationKey(rawURL, parameter string) string {
	return rawURL + "\x00" + parameter
}
