package findings

import (
	"strings"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

func baseParams(now time.Time) Params {
	return Params{
		Module:     "xss",
		Title:      "Reflected input in HTML context",
		URL:        "https://example.com/search?q=test",
		Method:     endpoint.MethodGET,
		Parameter:  "q",
		Status:     StatusPotential,
		Severity:   SeverityMedium,
		Confidence: ConfidenceMedium,
		Evidence:   Evidence{Summary: "marker reflected; encoding not assessed"},
		Timestamp:  now,
	}
}

func TestFindingDeterministicID(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	p := baseParams(now)
	first, err := New(p)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	p.Timestamp = now.Add(time.Hour)
	p.Severity = SeverityHigh
	second, err := New(p)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if first.ID != second.ID {
		t.Fatalf("ID changed with timestamp/severity: %q vs %q", first.ID, second.ID)
	}
	if !strings.HasPrefix(first.ID, "fnd_") || len(first.ID) != len("fnd_")+64 {
		t.Fatalf("unexpected ID format %q", first.ID)
	}

	p = baseParams(now)
	p.URL = "https://EXAMPLE.com:443/search?q=test#fragment"
	third, err := New(p)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if first.ID != third.ID {
		t.Fatalf("normalization did not stabilize ID: %q vs %q", first.ID, third.ID)
	}

	p = baseParams(now)
	p.Parameter = "other"
	fourth, err := New(p)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if first.ID == fourth.ID {
		t.Fatal("ID did not change with parameter")
	}
}

func TestHardRuleValidatedRequiresEvidence(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	p := baseParams(now)
	p.Status = StatusValidated
	p.Evidence = Evidence{}
	if _, err := New(p); err == nil {
		t.Fatal("validated finding without evidence was accepted")
	}
	p.Evidence = Evidence{Summary: "controlled marker reflection in HTML text context"}
	f, err := New(p)
	if err != nil {
		t.Fatalf("validated finding with evidence rejected: %v", err)
	}
	if !f.Validated || f.Status != StatusValidated {
		t.Fatal("validated flag/status mismatch")
	}
}

func TestFindingValidation(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	valid, err := New(baseParams(now))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*Finding)
	}{
		{name: "empty module", mutate: func(f *Finding) { f.Module = "" }},
		{name: "empty title", mutate: func(f *Finding) { f.Title = "" }},
		{name: "unnormalized URL", mutate: func(f *Finding) { f.URL = "https://EXAMPLE.com/search?q=test" }},
		{name: "bad method", mutate: func(f *Finding) { f.Method = endpoint.Method("TRACE") }},
		{name: "bad status", mutate: func(f *Finding) { f.Status = Status("maybe") }},
		{name: "bad severity", mutate: func(f *Finding) { f.Severity = Severity("severe") }},
		{name: "bad confidence", mutate: func(f *Finding) { f.Confidence = Confidence("certain") }},
		{name: "zero timestamp", mutate: func(f *Finding) { f.Timestamp = time.Time{} }},
		{name: "tampered ID", mutate: func(f *Finding) { f.ID = "fnd_bad" }},
		{name: "potential marked validated", mutate: func(f *Finding) { f.Validated = true }},
		{name: "validated without evidence", mutate: func(f *Finding) {
			f.Status = StatusValidated
			f.Validated = true
			f.Evidence = Evidence{}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clone := valid
			tt.mutate(&clone)
			if err := clone.Validate(); err == nil {
				t.Fatal("invalid finding accepted")
			}
		})
	}
}

func TestSeverityAtLeastMedium(t *testing.T) {
	if SeverityInformational.AtLeastMedium() || SeverityLow.AtLeastMedium() {
		t.Fatal("low severities must not trigger exit code 1")
	}
	for _, s := range []Severity{SeverityMedium, SeverityHigh, SeverityCritical} {
		if !s.AtLeastMedium() {
			t.Fatalf("%s must be at least medium", s)
		}
	}
}

func TestSafeURLDropsQueryAndFragment(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"https://EXAMPLE.com:443/search?q=PII&token=SECRET#frag", "https://example.com/search"},
		{"https://example.com", "https://example.com/"},
		{"not a url", "[invalid-url]"},
	}
	for _, tt := range tests {
		if got := SafeURL(tt.raw); got != tt.want {
			t.Fatalf("SafeURL(%q) = %q, want %q", tt.raw, got, tt.want)
		}
		if _, ok := SafeURLValue(tt.raw); ok != (tt.want != "[invalid-url]") {
			t.Fatalf("SafeURLValue(%q) validity mismatch", tt.raw)
		}
	}
}

func TestEvidenceLocationIsEvidence(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	p := baseParams(now)
	p.Status = StatusValidated
	p.Evidence = Evidence{Location: "response body at https://example.com/:1"}
	f, err := New(p)
	if err != nil {
		t.Fatalf("validated finding with location-only evidence rejected: %v", err)
	}
	if f.Evidence.Location == "" {
		t.Fatal("evidence location was not retained")
	}
	if (Evidence{}).Empty() != true {
		t.Fatal("empty evidence reported non-empty")
	}
	if (Evidence{Location: "x"}).Empty() {
		t.Fatal("location-only evidence reported empty")
	}
}
