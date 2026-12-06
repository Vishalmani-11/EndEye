package cli

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"endeye/internal/analysis"
	"endeye/internal/auth"
	"endeye/internal/config"
	"endeye/internal/core"
	"endeye/internal/endpoint"
	"endeye/internal/findings"
	"endeye/internal/terminal"
)

var updateEndpointGolden = flag.Bool("update-endpoint-golden", false, "update endpoint section golden file")

func goldenEndpointView() analysis.EndpointView {
	return analysis.EndpointView{
		Summary: analysis.EndpointSummary{
			TotalEndpoints:        2,
			Pages:                 1,
			Forms:                 1,
			JSDerived:             1,
			QueryParamNames:       2,
			Leads:                 3,
			ExternalReferences:    1,
			VendorSkipped:         1,
			StaticAssetsNotListed: 1,
			UnattachedFindings:    1,
		},
		Rows: []analysis.EndpointRow{
			{
				Method:     "GET",
				Endpoint:   "https://example.com/page?q&token",
				Sources:    []string{"html:https://example.com/page:1"},
				ParamNames: []string{"q", "token"},
				Leads: []endpoint.Lead{
					{Category: endpoint.LeadXSS, Basis: endpoint.BasisParam, Name: "q", Reason: "input vector q may reach an HTML sink; cross-site scripting is unverified"},
					{Category: endpoint.LeadInputHandling, Basis: endpoint.BasisParam, Name: "q", Reason: "input vector q needs input-validation review; input handling is unverified"},
				},
				Findings: map[string]int{"xss": 1},
			},
			{
				Method:     "GET (default)",
				Endpoint:   "/api/users/{id}",
				Sources:    []string{"js:fetch:https://example.com/app.js:2", "+1 more"},
				ParamNames: []string{"id"},
				Leads: []endpoint.Lead{
					{Category: endpoint.LeadAccessControl, Basis: endpoint.BasisPath, Name: "{id}", Reason: "identifier {id} may select an object; access control is unverified"},
				},
			},
		},
	}
}

func TestWriteFindingSkipsDuplicateDetailValues(t *testing.T) {
	const note = "Modern browsers default to Lax-like behavior when SameSite is absent; this is not a vulnerability claim."
	finding := findings.Finding{
		Title:      "duplicate detail values",
		Module:     "csrf",
		URL:        "https://example.com/",
		Method:     endpoint.MethodGET,
		Status:     findings.StatusDiscovered,
		Severity:   findings.SeverityInformational,
		Confidence: findings.ConfidenceMedium,
		Evidence: findings.Evidence{
			Summary: "cookie observation",
			Details: map[string]string{
				"browser_note":     note,
				"cannot_conclude":  note,
				"detection_method": "passive cookie analysis",
			},
		},
	}
	var b bytes.Buffer
	writeFinding(&b, finding, terminal.NewColorMapForMode(terminal.ColorNone))
	got := b.String()
	if !strings.Contains(got, "Detail[browser_note]: "+note) {
		t.Fatalf("first sorted duplicate was not printed: %q", got)
	}
	if strings.Contains(got, "Detail[cannot_conclude]") {
		t.Fatalf("duplicate detail value was printed twice: %q", got)
	}
	if !strings.Contains(got, "Detail[detection_method]: passive cookie analysis") {
		t.Fatalf("distinct detail missing: %q", got)
	}
}

func TestWriteEndpointSectionGolden(t *testing.T) {
	var b bytes.Buffer
	writeEndpointSection(&b, goldenEndpointView())
	got := b.String()

	path := filepath.Join("testdata", "endpoint_section_plain.golden")
	if *updateEndpointGolden {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatalf("write golden: %v", err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if got != string(want) {
		t.Fatalf("endpoint section mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestWriteEndpointSectionNoESC(t *testing.T) {
	var b bytes.Buffer
	writeEndpointSection(&b, goldenEndpointView())
	if strings.ContainsRune(b.String(), '\x1b') {
		t.Fatalf("endpoint section contains ESC: %q", b.String())
	}
}

func TestWriteEndpointSectionSanitizesHostileText(t *testing.T) {
	view := analysis.EndpointView{
		Summary: analysis.EndpointSummary{TotalEndpoints: 1, Leads: 1},
		Rows: []analysis.EndpointRow{{
			Method:     "GET\x1b[31m\n    Status: validated",
			Endpoint:   "https://example.com/#/x\x1b[31mred\nmore",
			Sources:    []string{"js:fetch:https://example.com/app.js\x1b[2J:1"},
			ParamNames: []string{"q\x1b[0m\n"},
			Leads: []endpoint.Lead{{
				Category: endpoint.LeadXSS,
				Basis:    endpoint.BasisParam,
				Name:     "q\x1b[31m",
				Reason:   "input vector q may reach an HTML sink; cross-site scripting is unverified",
			}},
			Findings: map[string]int{"xss\n": 1},
		}},
	}
	var b bytes.Buffer
	writeEndpointSection(&b, view)
	got := b.String()
	if strings.ContainsRune(got, '\x1b') || strings.ContainsRune(got, '\r') {
		t.Fatalf("hostile text was not sanitized: %q", got)
	}
	if strings.Contains(got, "\n    Status: validated") {
		t.Fatalf("hostile text forged a terminal line: %q", got)
	}
	if !strings.Contains(got, "red more") {
		t.Fatalf("sanitized endpoint text missing: %q", got)
	}
}

func TestWriteEndpointSectionRowCap(t *testing.T) {
	rows := make([]analysis.EndpointRow, 0, maxEndpointRows+1)
	for i := 0; i <= maxEndpointRows; i++ {
		rows = append(rows, analysis.EndpointRow{
			Method:   "GET",
			Endpoint: fmt.Sprintf("https://example.com/%02d", i),
		})
	}
	var b bytes.Buffer
	writeEndpointSection(&b, analysis.EndpointView{
		Summary: analysis.EndpointSummary{TotalEndpoints: len(rows)},
		Rows:    rows,
	})
	got := b.String()
	if !strings.Contains(got, "1 more endpoints not shown") {
		t.Fatalf("row cap message missing: %q", got)
	}
	if strings.Contains(got, "https://example.com/50") {
		t.Fatalf("row beyond the cap was listed: %q", got)
	}
	if strings.Contains(got, "https://example.com/49") == false {
		t.Fatalf("last allowed row was not listed: %q", got)
	}
}

func TestWriteEndpointSectionEmpty(t *testing.T) {
	var b bytes.Buffer
	writeEndpointSection(&b, analysis.EndpointView{})
	got := b.String()
	if !strings.Contains(got, "ENDPOINT INTELLIGENCE") || !strings.Contains(got, "No endpoints to list") {
		t.Fatalf("empty section = %q", got)
	}
}

func TestWriteEndpointSectionPlacement(t *testing.T) {
	outcome := scanOutcome{
		cfg:     config.Config{Mode: core.ModePassive},
		modules: []string{"xss"},
		colors:  terminal.NewColorMapForMode(terminal.ColorNone),
		findings: []findings.Finding{{
			Title:      "finding",
			Module:     "xss",
			URL:        "https://example.com/page",
			Method:     endpoint.MethodGET,
			Status:     findings.StatusPotential,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
		}},
		idor: idorSummary{
			Ran:         true,
			Comparisons: 2,
			StateA:      auth.StateAuthenticated,
			StateB:      auth.StateAuthenticated,
		},
	}
	var b bytes.Buffer
	if err := writeSummary(&b, outcome); err != nil {
		t.Fatalf("writeSummary: %v", err)
	}
	got := b.String()
	findingsAt := strings.Index(got, "Findings: 1")
	idorAt := strings.Index(got, "IDOR comparisons: 2")
	inventoryAt := strings.Index(got, "ENDPOINT INTELLIGENCE")
	summaryAt := strings.Index(got, "FINDING SUMMARY")
	if findingsAt < 0 || idorAt < 0 || inventoryAt < 0 || summaryAt < 0 {
		t.Fatalf("missing section markers: %q", got)
	}
	if !(findingsAt < idorAt && idorAt < inventoryAt && inventoryAt < summaryAt) {
		t.Fatalf("section order is wrong: %q", got)
	}
	if strings.ContainsRune(got, '\x1b') {
		t.Fatalf("no-color output contains ESC: %q", got)
	}
}

func TestWriteFindingSkipsDuplicateDetails(t *testing.T) {
	finding := findings.Finding{
		Title:      "detail cleanup",
		Module:     "xss",
		URL:        "https://example.com/path?q=1",
		Method:     endpoint.MethodGET,
		Status:     findings.StatusPotential,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceMedium,
		Evidence: findings.Evidence{
			Summary:  "summary fact",
			Location: "response body",
			Details: map[string]string{
				"observed":         "observed detail",
				"location":         "response body",
				"source_url":       findings.SafeURL("https://example.com/path?q=1"),
				"empty":            "",
				"detection_method": "passive comparison",
				"cannot_conclude":  "execution",
			},
		},
	}
	var b bytes.Buffer
	writeFinding(&b, finding, terminal.NewColorMapForMode(terminal.ColorNone))
	got := b.String()
	for _, skipped := range []string{"Detail[observed]", "Detail[location]", "Detail[source_url]", "Detail[empty]"} {
		if strings.Contains(got, skipped) {
			t.Fatalf("duplicate or empty detail %q was printed: %q", skipped, got)
		}
	}
	for _, kept := range []string{"Detail[detection_method]: passive comparison", "Detail[cannot_conclude]: execution"} {
		if !strings.Contains(got, kept) {
			t.Fatalf("distinct detail %q missing: %q", kept, got)
		}
	}
}
