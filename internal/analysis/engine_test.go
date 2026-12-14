package analysis

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/modules"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

var analysisTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

type analysisClock struct{ now time.Time }

func (c analysisClock) Now() time.Time { return c.now }

type fakeModule struct {
	name   string
	found  []findings.Finding
	err    error
	run    func(core.ScanInput)
	calls  int
	lastIn core.ScanInput
}

func (m *fakeModule) Name() string        { return m.name }
func (m *fakeModule) Description() string { return "test module" }
func (m *fakeModule) Analyze(ctx context.Context, in core.ScanInput) ([]findings.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.calls++
	m.lastIn = in
	if m.run != nil {
		m.run(in)
	}
	return append([]findings.Finding(nil), m.found...), m.err
}

func makeFinding(t *testing.T, module, title string, status findings.Status, severity findings.Severity, confidence findings.Confidence, details map[string]string) findings.Finding {
	t.Helper()
	finding, err := findings.New(findings.Params{
		Module:     module,
		Title:      title,
		URL:        "https://example.com/path?secret=value",
		Method:     endpoint.MethodGET,
		Parameter:  "q",
		Status:     status,
		Severity:   severity,
		Confidence: confidence,
		Evidence: findings.Evidence{
			Summary:  "evidence",
			Location: "response body at https://example.com/path:1",
			Details:  details,
		},
		Remediation: "fix it",
		Timestamp:   analysisTime,
	})
	if err != nil {
		t.Fatalf("findings.New() error = %v", err)
	}
	return finding
}

func TestNewValidation(t *testing.T) {
	valid := &fakeModule{name: "valid"}
	tests := []struct {
		name    string
		modules []core.Module
	}{
		{name: "nil module", modules: []core.Module{nil}},
		{name: "empty name", modules: []core.Module{&fakeModule{name: ""}}},
		{name: "duplicate", modules: []core.Module{valid, &fakeModule{name: "valid"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.modules, analysisClock{now: analysisTime}); err == nil {
				t.Fatal("invalid engine configuration accepted")
			}
		})
	}
	if _, err := New(nil, nil); err != nil {
		t.Fatalf("empty engine rejected: %v", err)
	}
}

func TestAnalyzeRunsModulesAndCounts(t *testing.T) {
	page := endpoint.Endpoint{
		URL:          "https://example.com/page",
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: analysisTime,
		Forms: []endpoint.Form{{
			Action: "https://example.com/save", Method: endpoint.MethodPOST,
			Parameters: []endpoint.Parameter{{Name: "x", Location: endpoint.LocationBody, Type: endpoint.TypeString}},
		}},
		Classes: []endpoint.Class{endpoint.ClassPage, endpoint.ClassForm},
	}
	script := observation.Script{
		URL:        "https://example.com/app.js",
		Source:     `fetch("/api/users", {method:"POST"});`,
		Discovered: analysisTime,
	}
	module := &fakeModule{name: "fake"}
	engine, err := New([]core.Module{module}, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Analyze(context.Background(), core.ScanInput{
		Endpoints:    endpoint.NewSnapshot([]endpoint.Endpoint{page}),
		Observations: []observation.Response{{URL: page.URL, Body: []byte("hello")}},
		Scripts:      []observation.Script{script},
		Clock:        analysisClock{now: analysisTime},
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if module.calls != 1 {
		t.Fatalf("module calls = %d", module.calls)
	}
	if result.Endpoints != 1 || result.Forms != 1 {
		t.Fatalf("result = %+v", result)
	}
	if result.JavaScriptFiles != 1 || result.Routes != 1 || result.Methods != 1 {
		t.Fatalf("JS result = %+v", result)
	}
}

func TestAnalyzeClonesObservationInputs(t *testing.T) {
	body := []byte("original")
	module := &fakeModule{name: "fake", run: func(in core.ScanInput) {
		in.Observations[0].Body[0] = 'X'
		in.Scripts[0].Source = "changed"
	}}
	engine, err := New([]core.Module{module}, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	_, err = engine.Analyze(context.Background(), core.ScanInput{
		Observations: []observation.Response{{Body: body}},
		Scripts:      []observation.Script{{Source: "source"}},
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if string(body) != "original" {
		t.Fatalf("observation body was mutated: %q", body)
	}
}

func TestAnalyzeStripsNetworkAndSessions(t *testing.T) {
	var received core.ScanInput
	module := &fakeModule{name: "fake", run: func(in core.ScanInput) {
		received = in
	}}
	engine, err := New([]core.Module{module}, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	_, err = engine.Analyze(context.Background(), core.ScanInput{
		HTTP:     http.DefaultClient,
		Sessions: map[string]core.Session{"identity": nil},
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if received.HTTP != nil {
		t.Fatal("passive analyzer received an HTTP client")
	}
	if received.Sessions != nil {
		t.Fatal("passive analyzer received auth sessions")
	}
}

func TestAnalyzeRejectsValidatedFinding(t *testing.T) {
	validated, err := findings.New(findings.Params{
		Module: "fake", Title: "validated", URL: "https://example.com/",
		Method: endpoint.MethodGET, Status: findings.StatusValidated,
		Severity: findings.SeverityMedium, Confidence: findings.ConfidenceHigh,
		Evidence:  findings.Evidence{Summary: "evidence"},
		Timestamp: analysisTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := New([]core.Module{&fakeModule{name: "fake", found: []findings.Finding{validated}}}, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Analyze(context.Background(), core.ScanInput{}); err == nil {
		t.Fatal("validated passive finding was accepted")
	}
}

func TestAnalyzeRejectsValidatedFlagAndInvalidFinding(t *testing.T) {
	valid := makeFinding(t, "fake", "valid", findings.StatusDiscovered, findings.SeverityLow, findings.ConfidenceLow, nil)
	flagged := valid
	flagged.Validated = true
	invalid := valid
	invalid.Title = ""
	invalid.ID = ""
	for _, tt := range []struct {
		name    string
		finding findings.Finding
	}{
		{name: "validated flag", finding: flagged},
		{name: "invalid model", finding: invalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			engine, err := New([]core.Module{&fakeModule{name: "fake", found: []findings.Finding{tt.finding}}}, analysisClock{now: analysisTime})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := engine.Analyze(context.Background(), core.ScanInput{}); err == nil {
				t.Fatal("invalid passive finding was accepted")
			}
		})
	}
}

func TestAnalyzeRejectsMisattributedFinding(t *testing.T) {
	misattributed := makeFinding(t, "other", "wrong module", findings.StatusDiscovered, findings.SeverityLow, findings.ConfidenceLow, nil)
	engine, err := New([]core.Module{&fakeModule{name: "fake", found: []findings.Finding{misattributed}}}, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Analyze(context.Background(), core.ScanInput{}); err == nil {
		t.Fatal("finding attributed to another module was accepted")
	}
}

func TestAnalyzeModuleErrors(t *testing.T) {
	engine, err := New([]core.Module{&fakeModule{name: "fake", err: errors.New("boom")}}, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Analyze(context.Background(), core.ScanInput{}); err == nil {
		t.Fatal("module error was not propagated")
	}
}

func TestAnalyzeCancellation(t *testing.T) {
	engine, err := New([]core.Module{&fakeModule{name: "fake"}}, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := engine.Analyze(ctx, core.ScanInput{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Analyze() error = %v, want context.Canceled", err)
	}
}

func TestDeduplicateMergesEvidenceDeterministically(t *testing.T) {
	weak := makeFinding(t, "fake", "same", findings.StatusDiscovered, findings.SeverityHigh, findings.ConfidenceLow, map[string]string{"a": "weak", "shared": "weak"})
	strong := makeFinding(t, "fake", "same", findings.StatusPotential, findings.SeverityMedium, findings.ConfidenceHigh, map[string]string{"b": "strong", "shared": "strong"})
	strong.Timestamp = analysisTime.Add(time.Hour)
	weak.Timestamp = analysisTime.Add(-time.Hour)
	merged := Deduplicate([]findings.Finding{strong, weak})
	if len(merged) != 1 {
		t.Fatalf("merged = %+v", merged)
	}
	got := merged[0]
	if got.Status != findings.StatusPotential || got.Severity != findings.SeverityMedium || got.Confidence != findings.ConfidenceHigh {
		t.Fatalf("stronger fields not chosen: %+v", got)
	}
	if got.Evidence.Details["a"] != "weak" || got.Evidence.Details["b"] != "strong" {
		t.Fatalf("details not merged: %+v", got.Evidence.Details)
	}
	if got.Evidence.Details["shared"] != "strong" {
		t.Fatalf("shared detail = %q, want strong", got.Evidence.Details["shared"])
	}
	if !got.Timestamp.Equal(analysisTime.Add(-time.Hour)) {
		t.Fatalf("timestamp = %v, want earliest", got.Timestamp)
	}
	again := Deduplicate([]findings.Finding{weak, strong})
	if !reflect.DeepEqual(merged, again) {
		t.Fatalf("deduplication is not deterministic:\n%+v\n%+v", merged, again)
	}
}

func TestDeduplicateSortsByModuleAndURL(t *testing.T) {
	xss := makeFinding(t, "xss", "xss", findings.StatusPotential, findings.SeverityMedium, findings.ConfidenceMedium, nil)
	csrf := makeFinding(t, "csrf", "csrf", findings.StatusSuspected, findings.SeverityMedium, findings.ConfidenceLow, nil)
	out := Deduplicate([]findings.Finding{xss, csrf})
	if len(out) != 2 || out[0].Module != "xss" || out[1].Module != "csrf" {
		t.Fatalf("order = %+v", out)
	}
}

func TestHasReportableFinding(t *testing.T) {
	tests := []struct {
		name string
		f    findings.Finding
		want bool
	}{
		{"medium high", makeFinding(t, "xss", "a", findings.StatusPotential, findings.SeverityMedium, findings.ConfidenceHigh, nil), true},
		{"medium medium", makeFinding(t, "xss", "b", findings.StatusPotential, findings.SeverityMedium, findings.ConfidenceMedium, nil), true},
		{"medium low", makeFinding(t, "xss", "c", findings.StatusPotential, findings.SeverityMedium, findings.ConfidenceLow, nil), false},
		{"low high", makeFinding(t, "xss", "d", findings.StatusPotential, findings.SeverityLow, findings.ConfidenceHigh, nil), false},
		{"info high", makeFinding(t, "xss", "e", findings.StatusDiscovered, findings.SeverityInformational, findings.ConfidenceHigh, nil), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HasReportableFinding([]findings.Finding{tt.f}); got != tt.want {
				t.Fatalf("HasReportableFinding() = %v, want %v", got, tt.want)
			}
		})
	}
	if HasReportableFinding(nil) {
		t.Fatal("empty findings triggered exit policy")
	}
}

func TestDeduplicateKeepsNonZeroTimestamp(t *testing.T) {
	withTime := makeFinding(t, "fake", "same", findings.StatusPotential, findings.SeverityMedium, findings.ConfidenceHigh, nil)
	zero := withTime
	zero.Timestamp = time.Time{}
	merged := Deduplicate([]findings.Finding{zero, withTime})
	if len(merged) != 1 || !merged[0].Timestamp.Equal(analysisTime) {
		t.Fatalf("merged timestamp = %v, want %v", merged, analysisTime)
	}
}

func FuzzDeduplicate(f *testing.F) {
	f.Add("xss", "title", "q")
	f.Add("csrf", "same", "")
	f.Add("redirect", "Potential open redirect", "next")
	f.Fuzz(func(t *testing.T, module, title, parameter string) {
		if len(module) > 64 || len(title) > 256 || len(parameter) > 128 {
			t.Skip()
		}
		finding, err := findings.New(findings.Params{
			Module:     module,
			Title:      title,
			URL:        "https://example.com/path",
			Method:     endpoint.MethodGET,
			Parameter:  parameter,
			Status:     findings.StatusPotential,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Evidence:   findings.Evidence{Summary: "evidence", Details: map[string]string{"key": parameter}},
			Timestamp:  analysisTime,
		})
		if err != nil {
			t.Skip()
		}
		stronger := finding
		stronger.Severity = findings.SeverityHigh
		stronger.Confidence = findings.ConfidenceHigh
		stronger.Evidence.Details = map[string]string{"strong": "yes"}
		first := Deduplicate([]findings.Finding{finding, stronger})
		second := Deduplicate([]findings.Finding{stronger, finding})
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("non-deterministic deduplication for %q/%q/%q", module, title, parameter)
		}
		if len(first) != 1 {
			t.Fatalf("deduplication produced %d findings, want 1", len(first))
		}
		if first[0].Severity != findings.SeverityHigh || first[0].Confidence != findings.ConfidenceHigh {
			t.Fatalf("stronger fields not retained: %+v", first[0])
		}
	})
}

func TestRepeatedAnalysisDoesNotDuplicateFindings(t *testing.T) {
	page := endpoint.Endpoint{
		URL:          "https://example.com/search?q=hello",
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		Parameters:   []endpoint.Parameter{{Name: "q", Location: endpoint.LocationQuery, Type: endpoint.TypeString}},
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: analysisTime,
		Forms: []endpoint.Form{{
			Action: "https://example.com/save", Method: endpoint.MethodPOST,
			Parameters: []endpoint.Parameter{{Name: "title", Location: endpoint.LocationBody, Type: endpoint.TypeString}},
		}},
		Classes: []endpoint.Class{endpoint.ClassPage, endpoint.ClassForm},
	}
	in := core.ScanInput{
		Endpoints: endpoint.NewSnapshot([]endpoint.Endpoint{page}),
		Observations: []observation.Response{{
			URL:          page.URL,
			Method:       endpoint.MethodGET,
			StatusCode:   200,
			ContentType:  "text/html",
			Body:         []byte(`<html><body>hello alice@example.com</body></html>`),
			DiscoveredAt: analysisTime,
		}},
		Scripts: []observation.Script{{
			URL:        "https://example.com/app.js",
			Source:     `const q = location.hash; document.body.innerHTML = q;`,
			Discovered: analysisTime,
		}},
		Clock: analysisClock{now: analysisTime},
	}
	registry := core.NewRegistry()
	if err := modules.Register(registry); err != nil {
		t.Fatal(err)
	}
	selected, err := registry.Select([]string{"xss", "csrf", "gdpr", "pii", "redirect"})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := New(selected, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	first, err := engine.Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("first Analyze() error = %v", err)
	}
	second, err := engine.Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("second Analyze() error = %v", err)
	}
	if len(first.Findings) == 0 {
		t.Fatal("fixture produced no findings")
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("repeated analysis is not deterministic:\n%+v\n%+v", first, second)
	}
	seen := make(map[string]struct{}, len(first.Findings))
	for _, finding := range first.Findings {
		if _, exists := seen[finding.ID]; exists {
			t.Fatalf("duplicate finding ID %q", finding.ID)
		}
		seen[finding.ID] = struct{}{}
		if finding.Validated || finding.Status == findings.StatusValidated {
			t.Fatalf("passive finding was validated: %+v", finding)
		}
	}
}
