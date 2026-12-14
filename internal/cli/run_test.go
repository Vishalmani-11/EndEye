package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

type countingModule struct {
	name    string
	calls   int
	err     error
	finding *findings.Finding
}

func (m *countingModule) Name() string        { return m.name }
func (m *countingModule) Description() string { return "selector test module" }
func (m *countingModule) Analyze(context.Context, core.ScanInput) ([]findings.Finding, error) {
	m.calls++
	if m.err != nil {
		return nil, m.err
	}
	if m.finding == nil {
		return nil, nil
	}
	return []findings.Finding{*m.finding}, nil
}

func selectorRegistry(t *testing.T) (func(*core.Registry) error, map[string]*countingModule) {
	t.Helper()
	names := []string{"xss", "csrf", "iac", "gdpr", "pii", "redirect", "misconfig"}
	modules := make(map[string]*countingModule, len(names))
	for _, name := range names {
		modules[name] = &countingModule{name: name}
	}
	register := func(registry *core.Registry) error {
		for _, name := range names {
			if err := registry.Register(modules[name]); err != nil {
				return err
			}
		}
		return nil
	}
	return register, modules
}

func selectorScope(t *testing.T, target string) string {
	t.Helper()
	profile := scope.Profile{
		Name:                   "selector-test",
		Authorized:             true,
		AuthorizationReference: "ENG-SELECTOR",
		LabMode:                true,
		Targets:                []string{target},
	}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func selectorAuthFiles(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	b := filepath.Join(dir, "b.json")
	for _, path := range []string{a, b} {
		if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return a, b
}

func runSelector(t *testing.T, modules func(*core.Registry) error, args []string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	runner := Runner{
		Version:   "test-version",
		LookupEnv: func(string) (string, bool) { return "", false },
		Stdout:    &stdout,
		Stderr:    &stderr,
		Modules:   modules,
	}
	code := runner.Run(context.Background(), args)
	return code, stdout.String(), stderr.String()
}

func selectorServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body>selector fixture</body></html>`))
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func baseSelectorArgs(serverURL, scopePath, selector string) []string {
	return []string{
		"-u", serverURL,
		"--scope", scopePath,
		"--depth", "0",
		"-V", selector,
		"--no-color",
		"--quiet",
	}
}

func TestSelectorDispatchesEachModuleExactlyOnce(t *testing.T) {
	serverURL := selectorServer(t)
	scopePath := selectorScope(t, serverURL)
	a, b := selectorAuthFiles(t)

	tests := []struct {
		name     string
		selector string
		auth     bool
		want     map[string]int
	}{
		{"xss", "xss", false, map[string]int{"xss": 1}},
		{"csrf", "csrf", false, map[string]int{"csrf": 1}},
		{"iac", "iac", true, map[string]int{"iac": 1}},
		{"gdpr", "gdpr", false, map[string]int{"gdpr": 1}},
		{"pii", "pii", false, map[string]int{"pii": 1}},
		{"redirect", "redirect", false, map[string]int{"redirect": 1}},
		{"misconfig", "misconfig", false, map[string]int{"misconfig": 1}},
		{"combination", "xss, gdpr", false, map[string]int{"xss": 1, "gdpr": 1}},
		{"duplicates", "xss,xss, gdpr , gdpr", false, map[string]int{"xss": 1, "gdpr": 1}},
		{"mixed case and whitespace", " XSS , GdPr ", false, map[string]int{"xss": 1, "gdpr": 1}},
		{"all", "all", true, map[string]int{"xss": 1, "csrf": 1, "iac": 1, "gdpr": 1, "pii": 1, "redirect": 1, "misconfig": 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			register, modules := selectorRegistry(t)
			args := baseSelectorArgs(serverURL, scopePath, tt.selector)
			if tt.auth {
				args = append(args, "--auth-a", a, "--auth-b", b)
			}
			code, stdout, stderr := runSelector(t, register, args)
			if code != ExitClean {
				t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
			}
			for name, module := range modules {
				want := tt.want[name]
				if module.calls != want {
					t.Fatalf("%s calls = %d, want %d (all calls: %+v)", name, module.calls, want, calls(modules))
				}
			}
		})
	}
}

func TestSelectorRejectsInvalidAndAllWithoutAuth(t *testing.T) {
	serverURL := selectorServer(t)
	scopePath := selectorScope(t, serverURL)
	tests := []struct {
		name     string
		selector string
	}{
		{"unknown", "nope"},
		{"empty part", "xss,,gdpr"},
		{"all without auth", "all"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			register, modules := selectorRegistry(t)
			code, stdout, stderr := runSelector(t, register, baseSelectorArgs(serverURL, scopePath, tt.selector))
			if code != ExitUsage {
				t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
			}
			for name, count := range calls(modules) {
				if count != 0 {
					t.Fatalf("analyzer %s ran for rejected selector: %+v", name, calls(modules))
				}
			}
			if strings.Contains(stderr, "\x1b") {
				t.Fatalf("stderr contains ANSI: %q", stderr)
			}
		})
	}
}

func TestSelectorReportsModuleError(t *testing.T) {
	serverURL := selectorServer(t)
	scopePath := selectorScope(t, serverURL)
	register, modules := selectorRegistry(t)
	modules["xss"].err = errors.New("module exploded")
	code, stdout, stderr := runSelector(t, register, baseSelectorArgs(serverURL, scopePath, "xss"))
	if code != ExitRuntime {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "module exploded") {
		t.Fatalf("stderr = %q", stderr)
	}
	if modules["xss"].calls != 1 {
		t.Fatalf("xss calls = %d", modules["xss"].calls)
	}
	for name, module := range modules {
		if name != "xss" && module.calls != 0 {
			t.Fatalf("%s ran despite not being selected: %+v", name, modules)
		}
	}
}

func TestSelectedFindingKeepsProducerModule(t *testing.T) {
	serverURL := selectorServer(t)
	scopePath := selectorScope(t, serverURL)
	register, modules := selectorRegistry(t)
	finding, err := findings.New(findings.Params{
		Module:     "xss",
		Title:      "test reflection",
		URL:        serverURL + "/",
		Method:     endpoint.MethodGET,
		Status:     findings.StatusPotential,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceMedium,
		Evidence: findings.Evidence{
			Summary:  "test evidence",
			Location: "response body at " + serverURL + "/",
			Details:  map[string]string{"finding_type": "xss.test"},
		},
		Remediation: "test remediation",
		Timestamp:   time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	modules["xss"].finding = &finding
	code, stdout, stderr := runSelector(t, register, baseSelectorArgs(serverURL, scopePath, "xss,gdpr"))
	if code != ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "Module: xss") {
		t.Fatalf("producer module missing from output:\n%s", stdout)
	}
	if strings.Contains(stdout, "Module: gdpr") {
		t.Fatalf("unselected module appeared in output:\n%s", stdout)
	}
	if modules["gdpr"].calls != 1 {
		t.Fatalf("gdpr calls = %d", modules["gdpr"].calls)
	}
}

func TestCombinedRunKeepsUnrelatedFindingsSeparate(t *testing.T) {
	serverURL := selectorServer(t)
	scopePath := selectorScope(t, serverURL)
	register, modules := selectorRegistry(t)

	xssFinding := selectorFinding(t, "xss", "combined xss finding", "xss.combined", serverURL+"/?q=1")
	gdprFinding := selectorFinding(t, "gdpr", "combined gdpr finding", "gdpr.combined", serverURL+"/")
	modules["xss"].finding = &xssFinding
	modules["gdpr"].finding = &gdprFinding

	code, stdout, stderr := runSelector(t, register, baseSelectorArgs(serverURL, scopePath, "xss,gdpr"))
	if code != ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "Findings: 2") {
		t.Fatalf("combined findings were merged or dropped:\n%s", stdout)
	}
	for _, title := range []string{xssFinding.Title, gdprFinding.Title} {
		if got := strings.Count(stdout, title); got != 1 {
			t.Fatalf("title %q printed %d times, want 1:\n%s", title, got, stdout)
		}
	}
	for name, module := range modules {
		want := 0
		if name == "xss" || name == "gdpr" {
			want = 1
		}
		if module.calls != want {
			t.Fatalf("%s calls = %d, want %d", name, module.calls, want)
		}
	}
}

func selectorFinding(t *testing.T, module, title, findingType, rawURL string) findings.Finding {
	t.Helper()
	finding, err := findings.New(findings.Params{
		Module:     module,
		Title:      title,
		URL:        rawURL,
		Method:     endpoint.MethodGET,
		Status:     findings.StatusPotential,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceMedium,
		Evidence: findings.Evidence{
			Summary:  "test evidence",
			Location: "response body at " + rawURL,
			Details:  map[string]string{"finding_type": findingType},
		},
		Remediation: "test remediation",
		Timestamp:   time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	return finding
}

func calls(modules map[string]*countingModule) map[string]int {
	out := make(map[string]int, len(modules))
	for name, module := range modules {
		out[name] = module.calls
	}
	return out
}

func TestMisconfigScanMakesOnlyTheCrawlRequest(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		_, _ = w.Write([]byte(`<html><body>request-log fixture</body></html>`))
	}))
	t.Cleanup(server.Close)
	scopePath := selectorScope(t, server.URL)

	var stdout, stderr bytes.Buffer
	runner := Runner{
		Version:   "test-version",
		LookupEnv: func(string) (string, bool) { return "", false },
		Stdout:    &stdout,
		Stderr:    &stderr,
	}
	code := runner.Run(context.Background(), []string{
		"-u", server.URL,
		"--scope", scopePath,
		"--depth", "0",
		"-V", "misconfig",
		"--no-color",
		"--quiet",
	})
	if code != ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout.String(), stderr.String())
	}
	mu.Lock()
	got := append([]string(nil), requests...)
	mu.Unlock()
	if len(got) != 1 || got[0] != "GET /" {
		t.Fatalf("request log = %v, want exactly one GET /", got)
	}
	if strings.Contains(stdout.String(), "\x1b") {
		t.Fatalf("stdout contains ANSI: %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
}
