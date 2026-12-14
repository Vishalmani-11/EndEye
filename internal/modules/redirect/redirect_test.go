package redirect

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

var redirectTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

type redirectClock struct{ now time.Time }

func (c redirectClock) Now() time.Time { return c.now }

func redirectInput(pageURL string, params []endpoint.Parameter, obs []observation.Response, scripts []observation.Script) core.ScanInput {
	page := endpoint.Endpoint{
		URL:          pageURL,
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		Parameters:   params,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: redirectTime,
		Classes:      []endpoint.Class{endpoint.ClassPage},
	}
	return core.ScanInput{
		Endpoints:    endpoint.NewSnapshot([]endpoint.Endpoint{page}),
		Observations: obs,
		Scripts:      scripts,
		Clock:        redirectClock{now: redirectTime},
	}
}

func TestAnalyzeRedirectParameterWithoutObservedBehavior(t *testing.T) {
	pageURL := "https://example.com/go?next=https%3A%2F%2Fevil.example%2Fpath%3Ftoken%3DSECRET"
	params := []endpoint.Parameter{{Name: "next", Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
	found, err := New().Analyze(context.Background(), redirectInput(pageURL, params, nil, nil))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Title != "Redirect parameter name observed without a destination" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "discovered" || finding.Severity != "informational" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.URL != "https://example.com/go" || finding.Parameter != "next" {
		t.Fatalf("finding URL/parameter = %+v", finding)
	}
	if finding.Validated || finding.Timestamp.IsZero() {
		t.Fatalf("finding invariants = %+v", finding)
	}
	data, err := json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET", "evil.example/path", "token"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("redirect secret %q leaked: %s", secret, data)
		}
	}
}

func TestAnalyzeRedirectParameterWithoutValue(t *testing.T) {
	pageURL := "https://example.com/go?next="
	params := []endpoint.Parameter{{Name: "next", Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
	found, err := New().Analyze(context.Background(), redirectInput(pageURL, params, nil, nil))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	if found[0].Status != "discovered" || found[0].Severity != "informational" || found[0].Confidence != "low" {
		t.Fatalf("finding = %+v", found[0])
	}
}

func TestAnalyzeRecognizesParameterVariants(t *testing.T) {
	names := []string{"redirect_uri", "redirectUri", "REDIRECT-URI", "return_url", "ReturnTo", "continue", "destination", "target", "url", "goto"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			pageURL := "https://example.com/go?" + name + "=%2Fdashboard"
			params := []endpoint.Parameter{{Name: name, Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
			found, err := New().Analyze(context.Background(), redirectInput(pageURL, params, nil, nil))
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			if len(found) != 1 {
				t.Fatalf("parameter %q was not recognized: %+v", name, found)
			}
		})
	}
}

func TestAnalyzeIgnoresNonRedirectParameters(t *testing.T) {
	pageURL := "https://example.com/search?q=hello"
	params := []endpoint.Parameter{{Name: "q", Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
	found, err := New().Analyze(context.Background(), redirectInput(pageURL, params, nil, nil))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("findings = %+v", found)
	}
}

func TestAnalyzeNonHTTPParameterValue(t *testing.T) {
	pageURL := "https://example.com/go?next=javascript%3Aalert(1)"
	params := []endpoint.Parameter{{Name: "next", Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
	found, err := New().Analyze(context.Background(), redirectInput(pageURL, params, nil, nil))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Status != "suspected" || finding.Severity != "low" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Evidence.Details["scheme"] != "javascript:" {
		t.Fatalf("scheme = %q", finding.Evidence.Details["scheme"])
	}
}

func TestAnalyzeMatchedExternalLocation(t *testing.T) {
	pageURL := "https://example.com/go?next=https%3A%2F%2Fevil.example%2Fpath%3Ftoken%3DSECRET"
	params := []endpoint.Parameter{{Name: "next", Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
	obs := []observation.Response{{
		URL:          pageURL,
		Method:       endpoint.MethodGET,
		StatusCode:   302,
		Location:     "https://evil.example/path?token=SECRET",
		DiscoveredAt: redirectTime,
	}}
	found, err := New().Analyze(context.Background(), redirectInput(pageURL, params, obs, nil))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Title != "Potential redirect to an out-of-scope destination" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "potential" || finding.Severity != "low" || finding.Confidence != "medium" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Parameter != "next" || finding.Evidence.Details["destination"] != "https://evil.example" {
		t.Fatalf("finding evidence = %+v", finding)
	}
	data, err := json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET", "evil.example/path", "token"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("redirect secret %q leaked: %s", secret, data)
		}
	}
}

func TestAnalyzeMatchedAuthFlowLocationUpliftsSeverity(t *testing.T) {
	pageURL := "https://example.com/login?redirect_uri=https%3A%2F%2Fevil.example%2Fcallback"
	params := []endpoint.Parameter{{Name: "redirect_uri", Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
	obs := []observation.Response{{
		URL:          pageURL,
		Method:       endpoint.MethodGET,
		StatusCode:   302,
		Location:     "https://evil.example/callback",
		DiscoveredAt: redirectTime,
	}}
	found, err := New().Analyze(context.Background(), redirectInput(pageURL, params, obs, nil))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Title != "Potential redirect in an authentication or OAuth flow" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "potential" || finding.Severity != "medium" || finding.Confidence != "medium" {
		t.Fatalf("finding = %+v", finding)
	}
}

func TestAnalyzeSameOriginLocationIsObservationOnly(t *testing.T) {
	pageURL := "https://example.com/go?next=%2Fdashboard"
	params := []endpoint.Parameter{{Name: "next", Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
	obs := []observation.Response{{
		URL:          pageURL,
		Method:       endpoint.MethodGET,
		StatusCode:   302,
		Location:     "/dashboard",
		DiscoveredAt: redirectTime,
	}}
	var observations []endpoint.Observation
	in := redirectInput(pageURL, params, obs, nil)
	in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("same-origin redirect produced findings: %+v", found)
	}
	if len(observations) != 1 || !strings.Contains(observations[0].Text, "same-origin") {
		t.Fatalf("observations = %+v", observations)
	}
}

func TestAnalyzeUnmatchedExternalLocationIsObservationOnly(t *testing.T) {
	obs := []observation.Response{{
		URL:          "https://example.com/start",
		Method:       endpoint.MethodGET,
		StatusCode:   302,
		Location:     "https://cdn.example.net/landing",
		DiscoveredAt: redirectTime,
	}}
	var observations []endpoint.Observation
	in := redirectInput("https://example.com/start", nil, obs, nil)
	in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("unmatched external redirect produced findings: %+v", found)
	}
	if len(observations) != 1 {
		t.Fatalf("observations = %+v", observations)
	}
}

func TestAnalyzeMissingLocationIsObservationOnly(t *testing.T) {
	obs := []observation.Response{{
		URL:          "https://example.com/start",
		Method:       endpoint.MethodGET,
		StatusCode:   302,
		DiscoveredAt: redirectTime,
	}}
	var observations []endpoint.Observation
	in := redirectInput("https://example.com/start", nil, obs, nil)
	in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("missing Location produced findings: %+v", found)
	}
	if len(observations) != 1 {
		t.Fatalf("observations = %+v", observations)
	}
}

func TestAnalyzeNonHTTPLocation(t *testing.T) {
	obs := []observation.Response{{
		URL:          "https://example.com/start",
		Method:       endpoint.MethodGET,
		StatusCode:   302,
		Location:     "javascript:alert(1)",
		DiscoveredAt: redirectTime,
	}}
	found, err := New().Analyze(context.Background(), redirectInput("https://example.com/start", nil, obs, nil))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Title != "Redirect destination uses a non-HTTP scheme" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "suspected" || finding.Severity != "low" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if strings.Contains(finding.Evidence.Summary, "alert(1)") {
		t.Fatalf("non-HTTP payload leaked: %+v", finding.Evidence)
	}
}

func TestAnalyzeClientSideRedirect(t *testing.T) {
	scripts := []observation.Script{{
		URL:        "https://example.com/app.js",
		Source:     `window.location = location.hash;`,
		Discovered: redirectTime,
	}}
	found, err := New().Analyze(context.Background(), redirectInput(
		"https://example.com/page", nil, nil, scripts))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Title != "Potential client-side redirect from URL input" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "suspected" || finding.Severity != "medium" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.URL != "https://example.com/app.js" {
		t.Fatalf("URL = %q", finding.URL)
	}
}

func TestAnalyzeClientSideStaticRedirectIgnored(t *testing.T) {
	scripts := []observation.Script{{
		URL:    "https://example.com/app.js",
		Source: `location.href = "/next";`,
	}}
	found, err := New().Analyze(context.Background(), redirectInput(
		"https://example.com/page", nil, nil, scripts))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("findings = %+v", found)
	}
}
