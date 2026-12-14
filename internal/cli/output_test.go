package cli

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/config"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/terminal"
)

func TestRedactFindingURLsStripsQueryAndFragment(t *testing.T) {
	items := []findings.Finding{
		{URL: "https://example.com/path?token=SECRET#fragment"},
		{URL: "https://example.com/other?q=value"},
	}
	got := redactFindingURLs(items)
	for _, finding := range got {
		if strings.Contains(finding.URL, "SECRET") || strings.Contains(finding.URL, "value") || strings.Contains(finding.URL, "#") {
			t.Fatalf("finding URL was not redacted: %q", finding.URL)
		}
	}
	if got[0].URL != "https://example.com/path" || got[1].URL != "https://example.com/other" {
		t.Fatalf("unexpected redacted URLs: %q, %q", got[0].URL, got[1].URL)
	}
	if items[0].URL != "https://example.com/path?token=SECRET#fragment" {
		t.Fatal("redactFindingURLs modified the input slice")
	}
}

func TestWriteFindingSanitizesUntrustedDisplayText(t *testing.T) {
	finding := findings.Finding{
		Title:      "Reflected\x1b[31m input\n    Status: validated",
		Module:     "xss",
		URL:        "http://127.0.0.1:8080/search?q=x",
		Method:     endpoint.MethodGET,
		Parameter:  "q\n    Status: validated",
		Status:     findings.StatusPotential,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceMedium,
		Evidence: findings.Evidence{
			Summary:  "reflected\n    Severity: informational",
			Location: "body\x1b[0m",
		},
		Remediation: "encode\noutput",
	}

	var b bytes.Buffer
	writeFinding(&b, finding, terminal.NewColorMapFor(false))
	got := b.String()

	if strings.ContainsRune(got, '\x1b') || strings.ContainsRune(got, '\r') {
		t.Fatalf("terminal output contains an unsanitized control character: %q", got)
	}
	if count := strings.Count(got, "\n    Status:"); count != 1 {
		t.Fatalf("terminal output has %d Status lines, want 1: %q", count, got)
	}
	if count := strings.Count(got, "\n    Severity:"); count != 1 {
		t.Fatalf("terminal output has %d Severity lines, want 1: %q", count, got)
	}
	if !strings.Contains(got, "Parameter: q     Status: validated") {
		t.Fatalf("parameter text was not flattened onto one line: %q", got)
	}
}

func TestWriteFindingColorsEveryStatus(t *testing.T) {
	statuses := []struct {
		value findings.Status
		code  int
	}{
		{findings.StatusDiscovered, 34},
		{findings.StatusSuspected, 33},
		{findings.StatusPotential, 93},
		{findings.StatusValidated, 32},
		{findings.StatusInconclusive, 90},
		{findings.StatusNotApplicable, 90},
	}
	for _, tt := range statuses {
		t.Run(string(tt.value), func(t *testing.T) {
			var b bytes.Buffer
			writeFinding(&b, findings.Finding{
				Title:      "colored finding",
				Module:     "xss",
				URL:        "https://example.com/",
				Method:     endpoint.MethodGET,
				Status:     tt.value,
				Severity:   findings.SeverityLow,
				Confidence: findings.ConfidenceLow,
			}, terminal.NewColorMapFor(true))

			want := fmt.Sprintf("Status: \x1b[%dm%s\x1b[0m", tt.code, tt.value)
			if got := b.String(); !strings.Contains(got, want) {
				t.Fatalf("output does not contain colored status %q: %q", want, got)
			}
		})
	}
}

func TestWriteFindingColorsEverySeverity(t *testing.T) {
	severities := []struct {
		value findings.Severity
		code  int
	}{
		{findings.SeverityInformational, 90},
		{findings.SeverityLow, 34},
		{findings.SeverityMedium, 93},
		{findings.SeverityHigh, 33},
		{findings.SeverityCritical, 91},
	}
	for _, tt := range severities {
		t.Run(string(tt.value), func(t *testing.T) {
			var b bytes.Buffer
			writeFinding(&b, findings.Finding{
				Title:      "colored finding",
				Module:     "xss",
				URL:        "https://example.com/",
				Method:     endpoint.MethodGET,
				Status:     findings.StatusPotential,
				Severity:   tt.value,
				Confidence: findings.ConfidenceLow,
			}, terminal.NewColorMapFor(true))

			want := fmt.Sprintf("Severity: \x1b[%dm%s\x1b[0m", tt.code, tt.value)
			if got := b.String(); !strings.Contains(got, want) {
				t.Fatalf("output does not contain colored severity %q: %q", want, got)
			}
		})
	}
}

func TestWriteFindingColorsEveryConfidence(t *testing.T) {
	confidences := []struct {
		value findings.Confidence
		code  int
	}{
		{findings.ConfidenceLow, 90},
		{findings.ConfidenceMedium, 93},
		{findings.ConfidenceHigh, 32},
	}
	for _, tt := range confidences {
		t.Run(string(tt.value), func(t *testing.T) {
			var b bytes.Buffer
			writeFinding(&b, findings.Finding{
				Title:      "colored finding",
				Module:     "xss",
				URL:        "https://example.com/",
				Method:     endpoint.MethodGET,
				Status:     findings.StatusPotential,
				Severity:   findings.SeverityMedium,
				Confidence: tt.value,
			}, terminal.NewColorMapFor(true))

			want := fmt.Sprintf("Confidence: \x1b[%dm%s\x1b[0m", tt.code, tt.value)
			if got := b.String(); !strings.Contains(got, want) {
				t.Fatalf("output does not contain colored confidence %q: %q", want, got)
			}
		})
	}
}

func TestWriteFindingLeavesUnknownValuesPlain(t *testing.T) {
	var b bytes.Buffer
	writeFinding(&b, findings.Finding{
		Title:      "unknown mapping",
		Module:     "xss",
		URL:        "https://example.com/",
		Method:     endpoint.MethodGET,
		Status:     findings.Status("mystery"),
		Severity:   findings.Severity("severe"),
		Confidence: findings.Confidence("certain"),
	}, terminal.NewColorMapFor(true))

	got := b.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("unknown values received ANSI sequences: %q", got)
	}
	for _, want := range []string{
		"Status: mystery",
		"Severity: severe",
		"Confidence: certain",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("unknown-value output missing %q: %q", want, got)
		}
	}
}

func TestWriteFindingDisablesColor(t *testing.T) {
	var b bytes.Buffer
	writeFinding(&b, findings.Finding{
		Title:      "plain finding",
		Module:     "xss",
		URL:        "https://example.com/",
		Method:     endpoint.MethodGET,
		Status:     findings.StatusPotential,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceHigh,
	}, terminal.NewColorMapFor(false))

	got := b.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("color-disabled output contains ANSI: %q", got)
	}
	for _, want := range []string{
		"Status: potential",
		"Severity: medium",
		"Confidence: high",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("color-disabled output missing %q: %q", want, got)
		}
	}
}

func TestSummaryReflectsActualExecutionPath(t *testing.T) {
	activeNoIDOR := scanOutcome{
		cfg:     config.Config{Mode: core.ModeActive},
		modules: []string{"xss"},
	}
	var b bytes.Buffer
	if err := writeSummary(&b, activeNoIDOR); err != nil {
		t.Fatalf("writeSummary: %v", err)
	}
	got := b.String()
	if strings.Contains(got, "Active analysis completed") {
		t.Fatalf("summary claimed active analysis without an active phase: %q", got)
	}
	if !strings.Contains(got, "no active checks executed") {
		t.Fatalf("summary did not disclose that no active checks ran: %q", got)
	}

	activeIDOR := scanOutcome{
		cfg:     config.Config{Mode: core.ModeActive},
		idor:    idorSummary{Ran: true},
		modules: []string{"iac"},
	}
	b.Reset()
	if err := writeSummary(&b, activeIDOR); err != nil {
		t.Fatalf("writeSummary: %v", err)
	}
	got = b.String()
	if !strings.Contains(got, "controlled IDOR comparison completed") {
		t.Fatalf("summary did not report the executed IDOR comparison: %q", got)
	}
	if strings.Contains(got, "or reports") {
		t.Fatalf("summary falsely denied report generation: %q", got)
	}

	if limitations := scanLimitations(activeNoIDOR); strings.Contains(limitations, "IDOR gate") {
		t.Fatalf("active no-IDOR limitations claim an IDOR gate: %q", limitations)
	}
	if limitations := scanLimitations(activeIDOR); !strings.Contains(limitations, "IDOR gate") {
		t.Fatalf("active IDOR limitations omitted the IDOR gate: %q", limitations)
	}
}
