package redirectcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"endeye/internal/core"
	"endeye/internal/crawler"
	"endeye/internal/endpoint"
	"endeye/internal/findings"
	"endeye/internal/scope"
)

func testManager(t *testing.T, targets ...string) *scope.Manager {
	t.Helper()
	if len(targets) == 0 {
		t.Fatal("testManager needs at least one target")
	}
	manager, err := scope.NewManager(scope.Profile{
		Name:                   "redirectcheck-test",
		Authorized:             true,
		AuthorizationReference: "ENG-TEST",
		AllowActive:            true,
		LabMode:                true,
		Targets:                targets,
	}, targets[0], false)
	if err != nil {
		t.Fatalf("scope.NewManager() error = %v", err)
	}
	return manager
}

func testChecker(t *testing.T, manager *scope.Manager, max int) *Checker {
	t.Helper()
	client, err := crawler.NewClient(crawler.ClientOptions{
		Scope:         manager,
		Timeout:       5 * time.Second,
		RatePerSecond: 1000,
		MaxRedirects:  10,
		UserAgent:     "EndEye-test",
	})
	if err != nil {
		t.Fatalf("crawler.NewClient() error = %v", err)
	}
	t.Cleanup(client.CloseIdleConnections)
	checker, err := New(Options{
		Client:      client,
		Scope:       manager,
		MaxRequests: max,
		Clock:       core.SystemClock{},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return checker
}

func passiveRedirectFinding(t *testing.T, rawURL, parameter string) findings.Finding {
	t.Helper()
	safe := findings.SafeURL(rawURL)
	if safe == "[invalid-url]" {
		t.Fatalf("invalid fixture URL %q", rawURL)
	}
	finding, err := findings.New(findings.Params{
		Module:     "redirect",
		Title:      "Redirect parameter name observed without a destination",
		URL:        safe,
		Method:     endpoint.MethodGET,
		Parameter:  parameter,
		Status:     findings.StatusDiscovered,
		Severity:   findings.SeverityInformational,
		Confidence: findings.ConfidenceLow,
		Evidence: findings.Evidence{
			Summary:  "A redirect-like parameter name was observed, but no redirect behavior was observed in the crawl.",
			Location: "query parameter " + parameter + " on " + safe,
			Details: map[string]string{
				"finding_type": "redirect.parameter_only",
				"parameter":    parameter,
			},
		},
		Remediation: "Remove unused redirect parameters or validate them against an allowlist.",
		Timestamp:   time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("findings.New() error = %v", err)
	}
	return finding
}

func snapshotFor(t *testing.T, rawURLs ...string) endpoint.Snapshot {
	t.Helper()
	items := make([]endpoint.Endpoint, 0, len(rawURLs))
	for _, raw := range rawURLs {
		normalized, err := endpoint.NormalizeURL(raw)
		if err != nil {
			t.Fatalf("endpoint.NormalizeURL(%q) error = %v", raw, err)
		}
		items = append(items, endpoint.Endpoint{
			URL:          normalized,
			Method:       endpoint.MethodGET,
			Source:       endpoint.SourceHTML,
			AuthContext:  endpoint.AuthAnonymous,
			DiscoveredAt: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		})
	}
	return endpoint.NewSnapshot(items)
}

func TestCheckValidatedMarkerReflection(t *testing.T) {
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(outside.Close)

	var mu sync.Mutex
	var seenMarker string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if !strings.HasPrefix(next, markerPrefix) {
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		seenMarker = next
		mu.Unlock()
		http.Redirect(w, r, outside.URL+"/landing?marker="+url.QueryEscape(next), http.StatusFound)
	}))
	t.Cleanup(server.Close)

	rawURL := server.URL + "/go?next=" + url.QueryEscape("https://evil.example/path")
	checker := testChecker(t, testManager(t, server.URL), 20)
	passive := []findings.Finding{passiveRedirectFinding(t, rawURL, "next")}
	before := passive[0]

	result, err := checker.Check(context.Background(), passive, snapshotFor(t, rawURL))
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Candidates != 1 || result.Probes != 1 || result.Validated != 1 {
		t.Fatalf("result accounting = %+v", result)
	}
	if result.Inconclusive != 0 || result.Failed != 0 || result.SkippedBudget != 0 || result.BudgetExhausted {
		t.Fatalf("unexpected result accounting = %+v", result)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("Findings = %d, want 1", len(result.Findings))
	}
	finding := result.Findings[0]
	if finding.Status != findings.StatusValidated || !finding.Validated {
		t.Fatalf("finding status = %s validated=%t", finding.Status, finding.Validated)
	}
	if err := finding.Validate(); err != nil {
		t.Fatalf("Finding.Validate() error = %v", err)
	}
	if finding.Module != "redirect" || finding.Parameter != "next" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.URL != findings.SafeURL(rawURL) {
		t.Fatalf("finding URL = %q, want %q", finding.URL, findings.SafeURL(rawURL))
	}
	if got := finding.Evidence.Details["destination_origin"]; got != outside.URL {
		t.Fatalf("destination_origin = %q, want %q", got, outside.URL)
	}
	if got := finding.Evidence.Details["marker"]; got == "" || !strings.HasPrefix(got, markerPrefix) {
		t.Fatalf("marker detail = %q", got)
	}
	if got := finding.Evidence.Details["marker_reflected"]; got != "true" {
		t.Fatalf("marker_reflected = %q", got)
	}
	if got := finding.Evidence.Details["finding_type"]; got != findingType {
		t.Fatalf("finding_type = %q, want %q", got, findingType)
	}
	mu.Lock()
	marker := seenMarker
	mu.Unlock()
	if got := finding.Evidence.Details["marker"]; got != marker {
		t.Fatalf("marker detail = %q, server saw %q", got, marker)
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("redirect destination was fetched %d times", got)
	}
	if !reflect.DeepEqual(passive[0], before) {
		t.Fatal("passive finding was mutated")
	}
}

func TestCheckInconclusiveWithoutMarkerReflection(t *testing.T) {
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(outside.Close)

	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "fixed destination ignores parameter",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, outside.URL+"/fixed?token=STATIC", http.StatusFound)
			},
		},
		{
			name: "no redirect",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			},
		},
		{
			name: "same-origin reflection",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/landing?marker="+url.QueryEscape(r.URL.Query().Get("next")), http.StatusFound)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(tt.handler)
			t.Cleanup(server.Close)
			rawURL := server.URL + "/go?next=" + url.QueryEscape("https://evil.example/path")
			checker := testChecker(t, testManager(t, server.URL), 20)
			passive := []findings.Finding{passiveRedirectFinding(t, rawURL, "next")}
			before := passive[0]

			result, err := checker.Check(context.Background(), passive, snapshotFor(t, rawURL))
			if err != nil {
				t.Fatalf("Check() error = %v", err)
			}
			if result.Candidates != 1 || result.Probes != 1 || result.Inconclusive != 1 {
				t.Fatalf("result accounting = %+v", result)
			}
			if result.Validated != 0 || len(result.Findings) != 0 {
				t.Fatalf("unexpected validated findings = %+v", result.Findings)
			}
			if !reflect.DeepEqual(passive[0], before) {
				t.Fatal("passive finding was mutated")
			}
		})
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("redirect destination was fetched %d times", got)
	}
}

func TestCheckBudgetCapsActualProbeCalls(t *testing.T) {
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(outside.Close)

	var probes atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		next := r.URL.Query().Get("next")
		http.Redirect(w, r, outside.URL+"/landing?marker="+url.QueryEscape(next), http.StatusFound)
	}))
	t.Cleanup(server.Close)

	const candidates = 5
	rawURLs := make([]string, 0, candidates)
	passive := make([]findings.Finding, 0, candidates)
	for i := 0; i < candidates; i++ {
		rawURL := fmt.Sprintf("%s/route%d?next=https%%3A%%2F%%2Fevil.example%%2F%d", server.URL, i, i)
		rawURLs = append(rawURLs, rawURL)
		passive = append(passive, passiveRedirectFinding(t, rawURL, "next"))
	}
	checker := testChecker(t, testManager(t, server.URL), 2)
	result, err := checker.Check(context.Background(), passive, snapshotFor(t, rawURLs...))
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Candidates != candidates {
		t.Fatalf("Candidates = %d, want %d", result.Candidates, candidates)
	}
	if result.Probes != 2 || result.Validated != 2 || result.SkippedBudget != 3 {
		t.Fatalf("result accounting = %+v", result)
	}
	if !result.BudgetExhausted {
		t.Fatal("BudgetExhausted = false, want true")
	}
	if got := probes.Load(); got != 2 {
		t.Fatalf("probe requests = %d, want 2", got)
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("redirect destination was fetched %d times", got)
	}
}

func TestCheckRedactionKeepsOnlyDestinationOrigin(t *testing.T) {
	const secret = "DESTINATION_QUERY_SECRET"
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(outside.Close)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		http.Redirect(w, r, outside.URL+"/landing?token="+secret+"&marker="+url.QueryEscape(next), http.StatusFound)
	}))
	t.Cleanup(server.Close)

	rawURL := server.URL + "/go?next=" + url.QueryEscape("https://evil.example/path")
	checker := testChecker(t, testManager(t, server.URL), 20)
	result, err := checker.Check(context.Background(), []findings.Finding{passiveRedirectFinding(t, rawURL, "next")}, snapshotFor(t, rawURL))
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("Findings = %d, want 1", len(result.Findings))
	}
	finding := result.Findings[0]
	if got := finding.Evidence.Details["destination_origin"]; got != outside.URL {
		t.Fatalf("destination_origin = %q, want %q", got, outside.URL)
	}
	if strings.Contains(finding.Evidence.Details["destination_origin"], "?") {
		t.Fatalf("destination_origin retained a query: %q", finding.Evidence.Details["destination_origin"])
	}
	rendered, err := json.Marshal(finding)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	for _, text := range []string{
		string(rendered),
		fmt.Sprintf("%v", finding),
		fmt.Sprintf("%+v", finding),
		finding.Evidence.Summary,
		finding.Evidence.Location,
	} {
		if strings.Contains(text, secret) {
			t.Fatalf("finding leaked destination query secret: %s", text)
		}
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("redirect destination was fetched %d times", got)
	}
}

func TestBuildCandidatesUsesOnlyObservedPassiveParameters(t *testing.T) {
	manager := testManager(t, "https://a.example")
	snapshot := snapshotFor(t,
		"https://a.example/go?next=1",
		"https://b.example/go?next=1",
		"https://a.example/no-param",
	)
	passive := []findings.Finding{
		passiveRedirectFinding(t, "https://a.example/go?next=1", "next"),
		passiveRedirectFinding(t, "https://b.example/go?next=1", "next"),
		passiveRedirectFinding(t, "https://a.example/go?next=1", "other"),
		passiveRedirectFinding(t, "https://a.example/missing?next=1", "next"),
	}
	xss := passiveRedirectFinding(t, "https://a.example/go?next=1", "next")
	xss.Module = "xss"
	passive = append(passive, xss)

	candidates := buildCandidates(passive, snapshot, manager)
	if len(candidates) != 1 {
		t.Fatalf("candidates = %+v, want exactly one", candidates)
	}
	got := candidates[0]
	if got.URL != "https://a.example/go?next=1" || got.Method != endpoint.MethodGET || got.Parameter != "next" {
		t.Fatalf("candidate = %+v", got)
	}
}

func TestCheckProbeFailureContinuesToNextCandidate(t *testing.T) {
	manager := testManager(t, "https://a.example")
	client := &scriptedProbeClient{}
	checker, err := New(Options{Client: client, Scope: manager, Clock: core.SystemClock{}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	passive := []findings.Finding{
		passiveRedirectFinding(t, "https://a.example/one?next=1", "next"),
		passiveRedirectFinding(t, "https://a.example/two?next=1", "next"),
	}
	result, err := checker.Check(context.Background(), passive, snapshotFor(t, "https://a.example/one?next=1", "https://a.example/two?next=1"))
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Probes != 2 || result.Failed != 1 || result.Inconclusive != 1 {
		t.Fatalf("result accounting = %+v", result)
	}
	if client.calls != 2 {
		t.Fatalf("probe calls = %d, want 2", client.calls)
	}
}

type scriptedProbeClient struct {
	calls int
}

func (c *scriptedProbeClient) DoRedirectProbe(*http.Request) (crawler.RedirectProbe, error) {
	c.calls++
	if c.calls == 1 {
		return crawler.RedirectProbe{}, errors.New("probe exploded")
	}
	return crawler.RedirectProbe{}, nil
}

func TestDefaultMarkerHasUUIDShape(t *testing.T) {
	marker, err := defaultMarker()
	if err != nil {
		t.Fatalf("defaultMarker() error = %v", err)
	}
	if !strings.HasPrefix(marker, markerPrefix) {
		t.Fatalf("marker = %q, want prefix %q", marker, markerPrefix)
	}
	body := strings.TrimPrefix(marker, markerPrefix)
	parts := strings.Split(body, "-")
	wantLengths := []int{8, 4, 4, 4, 12}
	if len(parts) != len(wantLengths) {
		t.Fatalf("marker = %q, want UUID-shaped body", marker)
	}
	for i, part := range parts {
		if len(part) != wantLengths[i] {
			t.Fatalf("marker = %q, part %d length = %d, want %d", marker, i, len(part), wantLengths[i])
		}
	}
	if parts[2][0] != '4' {
		t.Fatalf("marker = %q, want UUID version 4", marker)
	}
}

func TestNewRequiresClientAndScope(t *testing.T) {
	if _, err := New(Options{Scope: testManager(t, "https://a.example")}); err == nil {
		t.Fatal("New() accepted a nil client")
	}
	if _, err := New(Options{Client: &scriptedProbeClient{}}); err == nil {
		t.Fatal("New() accepted a nil scope")
	}
}
