package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/config"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

func redirectManager(t *testing.T, target string, allowActive bool) *scope.Manager {
	t.Helper()
	manager, err := scope.NewManager(scope.Profile{
		Name:                   "redirect-cli-test",
		Authorized:             true,
		AuthorizationReference: "ENG-TEST",
		AllowActive:            allowActive,
		LabMode:                true,
		Targets:                []string{target},
	}, target, false)
	if err != nil {
		t.Fatalf("scope.NewManager() error = %v", err)
	}
	return manager
}

func redirectScopeFile(t *testing.T, target string, allowActive bool) string {
	t.Helper()
	data, err := json.Marshal(scope.Profile{
		Name:                   "redirect-cli-test",
		Authorized:             true,
		AuthorizationReference: "ENG-TEST",
		AllowActive:            allowActive,
		LabMode:                true,
		Targets:                []string{target},
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	path := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	return path
}

func redirectConfig(mode core.Mode, vulns []config.Vulnerability, target string) config.Config {
	return config.Config{
		Target:          target,
		Vulnerabilities: vulns,
		Mode:            mode,
		Timeout:         5 * time.Second,
		Rate:            1000,
	}
}

func redirectPassiveFinding(t *testing.T, rawURL, parameter string) findings.Finding {
	t.Helper()
	safe := findings.SafeURL(rawURL)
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

func redirectSnapshot(t *testing.T, rawURL string) endpoint.Snapshot {
	t.Helper()
	normalized, err := endpoint.NormalizeURL(rawURL)
	if err != nil {
		t.Fatalf("endpoint.NormalizeURL() error = %v", err)
	}
	return endpoint.NewSnapshot([]endpoint.Endpoint{{
		URL:          normalized,
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
	}})
}

func TestRedirectCheckGate(t *testing.T) {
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
		if strings.HasPrefix(next, "endeye-redirect-") {
			http.Redirect(w, r, outside.URL+"/landing?marker="+url.QueryEscape(next), http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	target := server.URL + "/"
	rawURL := server.URL + "/go?next=" + url.QueryEscape("https://evil.example/path")
	passive := []findings.Finding{redirectPassiveFinding(t, rawURL, "next")}
	snapshot := redirectSnapshot(t, rawURL)
	activeManager := redirectManager(t, target, true)
	disallowedManager := redirectManager(t, target, false)

	t.Run("passive mode is a no-op", func(t *testing.T) {
		before := probes.Load()
		prepared, err := prepareRedirectCheck(
			redirectConfig(core.ModePassive, []config.Vulnerability{config.VulRedirect}, target),
			activeManager, "test-version")
		if err != nil {
			t.Fatalf("prepareRedirectCheck() error = %v", err)
		}
		if prepared != nil {
			t.Fatal("passive mode prepared a redirect checker")
		}
		if got := probes.Load(); got != before {
			t.Fatalf("passive mode made %d request(s)", got-before)
		}
	})

	t.Run("active without redirect selection is a no-op", func(t *testing.T) {
		before := probes.Load()
		prepared, err := prepareRedirectCheck(
			redirectConfig(core.ModeActive, []config.Vulnerability{config.VulXSS}, target),
			activeManager, "test-version")
		if err != nil {
			t.Fatalf("prepareRedirectCheck() error = %v", err)
		}
		if prepared != nil {
			t.Fatal("unselected redirect feature prepared a checker")
		}
		if got := probes.Load(); got != before {
			t.Fatalf("unselected redirect feature made %d request(s)", got-before)
		}
	})

	t.Run("active without scope authorization is rejected", func(t *testing.T) {
		before := probes.Load()
		prepared, err := prepareRedirectCheck(
			redirectConfig(core.ModeActive, []config.Vulnerability{config.VulRedirect}, target),
			disallowedManager, "test-version")
		if err == nil {
			t.Fatal("prepareRedirectCheck() accepted a scope without allow_active")
		}
		if prepared != nil {
			t.Fatal("prepareRedirectCheck() returned a checker for a disallowed scope")
		}
		if got := probes.Load(); got != before {
			t.Fatalf("disallowed scope made %d request(s)", got-before)
		}
	})

	t.Run("active selected and allowed runs the check", func(t *testing.T) {
		before := probes.Load()
		prepared, err := prepareRedirectCheck(
			redirectConfig(core.ModeActive, []config.Vulnerability{config.VulRedirect}, target),
			activeManager, "test-version")
		if err != nil {
			t.Fatalf("prepareRedirectCheck() error = %v", err)
		}
		if prepared == nil {
			t.Fatal("prepareRedirectCheck() returned nil for an allowed active run")
		}
		defer prepared.Close()
		summary, found, err := prepared.Check(context.Background(), passive, snapshot)
		if err != nil {
			t.Fatalf("Check() error = %v", err)
		}
		if got := probes.Load(); got != before+2 {
			t.Fatalf("check made %d request(s), want 2 (probe plus control)", got-before)
		}
		if !summary.Ran || summary.Probes != 2 || summary.Validated != 1 {
			t.Fatalf("summary = %+v", summary)
		}
		if len(found) != 1 || found[0].Status != findings.StatusValidated {
			t.Fatalf("findings = %+v", found)
		}
	})
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("redirect destination was fetched %d times", got)
	}
}

func TestRedirectCheckWiringProducesValidatedFinding(t *testing.T) {
	const secret = "ACTIVE_REDIRECT_SECRET"
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(outside.Close)

	var goHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body><a href="/go?next=https%3A%2F%2Fevil.example%2Fpath">go</a></body></html>`)
		case "/go":
			goHits.Add(1)
			next := r.URL.Query().Get("next")
			if strings.HasPrefix(next, "endeye-redirect-") {
				http.Redirect(w, r, outside.URL+"/landing?token="+secret+"&marker="+url.QueryEscape(next), http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body>redirect landing</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	scopePath := redirectScopeFile(t, server.URL, true)
	var stdout, stderr bytes.Buffer
	runner := Runner{
		Version:   "test-version",
		LookupEnv: func(string) (string, bool) { return "", false },
		Stdout:    &stdout,
		Stderr:    &stderr,
	}
	code := runner.Run(context.Background(), []string{
		"-u", server.URL + "/",
		"--scope", scopePath,
		"--active",
		"-V", "redirect",
		"--depth", "1",
		"--rate", "1000",
		"--no-color",
		"--quiet",
	})
	out := stdout.String()
	if code != ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", code, out, stderr.String())
	}
	for _, want := range []string{
		"Crawl complete. Passive analysis and controlled redirect checks completed.",
		"Redirect checks performed: 2",
		"Redirect checks validated: 1",
		"Redirect checks inconclusive: 0",
		"Redirect budget exhausted: false",
		"Redirect parameter name observed without a destination",
		"Validated open redirect via reflected redirect parameter",
		"Findings: 2",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out+stderr.String(), secret) {
		t.Fatalf("destination query secret leaked:\nstdout=%s\nstderr=%s", out, stderr.String())
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("redirect destination was fetched %d times", got)
	}
	if got := goHits.Load(); got != 3 {
		t.Fatalf("/go requests = %d, want 3 (one crawl, two probes)", got)
	}
}

func TestRedirectCheckPassiveRunNeverProbes(t *testing.T) {
	var probeHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body><a href="/go?next=https%3A%2F%2Fevil.example%2Fpath">go</a></body></html>`)
		case "/go":
			if strings.HasPrefix(r.URL.Query().Get("next"), "endeye-redirect-") {
				probeHits.Add(1)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body>redirect landing</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	scopePath := redirectScopeFile(t, server.URL, true)
	var stdout, stderr bytes.Buffer
	runner := Runner{
		Version:   "test-version",
		LookupEnv: func(string) (string, bool) { return "", false },
		Stdout:    &stdout,
		Stderr:    &stderr,
	}
	code := runner.Run(context.Background(), []string{
		"-u", server.URL + "/",
		"--scope", scopePath,
		"-V", "redirect",
		"--depth", "1",
		"--rate", "1000",
		"--no-color",
		"--quiet",
	})
	out := stdout.String()
	if code != ExitClean {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", code, out, stderr.String())
	}
	if !strings.Contains(out, "Redirect parameter name observed without a destination") {
		t.Fatalf("passive redirect lead missing:\n%s", out)
	}
	if strings.Contains(out, "Redirect checks") || strings.Contains(out, "controlled redirect") {
		t.Fatalf("passive run reported active redirect checks:\n%s", out)
	}
	if got := probeHits.Load(); got != 0 {
		t.Fatalf("passive run sent %d marker probe(s)", got)
	}
}

func TestRedirectCheckPassiveSummaryUnchanged(t *testing.T) {
	var b bytes.Buffer
	if err := writeSummary(&b, scanOutcome{
		cfg:     config.Config{Mode: core.ModePassive},
		modules: []string{"redirect"},
	}); err != nil {
		t.Fatalf("writeSummary() error = %v", err)
	}
	got := b.String()
	if strings.Contains(got, "redirect check") || strings.Contains(got, "Redirect checks") ||
		strings.Contains(got, "Redirect budget") {
		t.Fatalf("passive summary mentioned redirect checks:\n%s", got)
	}
	if !strings.Contains(got, "Crawl complete. Passive analysis completed.") {
		t.Fatalf("passive summary changed:\n%s", got)
	}
}

func TestRedirectSummaryReportsBudgetExhaustion(t *testing.T) {
	var b bytes.Buffer
	if err := writeSummary(&b, scanOutcome{
		cfg:     config.Config{Mode: core.ModeActive},
		modules: []string{"redirect"},
		redirect: redirectSummary{
			Ran:             true,
			Candidates:      5,
			Probes:          2,
			Validated:       1,
			Inconclusive:    1,
			SkippedBudget:   3,
			BudgetExhausted: true,
		},
	}); err != nil {
		t.Fatalf("writeSummary() error = %v", err)
	}
	got := b.String()
	for _, want := range []string{
		"Redirect checks performed: 2",
		"Redirect checks validated: 1",
		"Redirect checks inconclusive: 1",
		"Redirect checks skipped (budget): 3",
		"Redirect budget exhausted: true",
		"controlled redirect marker probes",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("stdout missing %q:\n%s", want, got)
		}
	}
}

func TestRedirectCheckErrorTextDoesNotLeakDestination(t *testing.T) {
	const secret = "DESTINATION_SECRET"
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
	}))
	t.Cleanup(outside.Close)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		http.Redirect(w, r, outside.URL+"/landing?token="+secret+"&marker="+url.QueryEscape(next), http.StatusFound)
	}))
	t.Cleanup(server.Close)

	manager := redirectManager(t, server.URL, true)
	prepared, err := prepareRedirectCheck(
		redirectConfig(core.ModeActive, []config.Vulnerability{config.VulRedirect}, server.URL+"/"),
		manager, "test-version")
	if err != nil {
		t.Fatalf("prepareRedirectCheck() error = %v", err)
	}
	defer prepared.Close()
	rawURL := server.URL + "/go?next=" + url.QueryEscape("https://evil.example/path")
	summary, found, err := prepared.Check(context.Background(),
		[]findings.Finding{redirectPassiveFinding(t, rawURL, "next")},
		redirectSnapshot(t, rawURL))
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if summary.Validated != 1 || len(found) != 1 {
		t.Fatalf("summary = %+v findings = %+v", summary, found)
	}
	rendered := fmt.Sprintf("%+v", found[0])
	if strings.Contains(rendered, secret) {
		t.Fatalf("finding leaked destination secret: %s", rendered)
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("redirect destination was fetched %d times", got)
	}
}
