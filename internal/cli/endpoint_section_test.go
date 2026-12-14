package cli

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Vishalmani-11/EndEye/internal/analysis"
	"github.com/Vishalmani-11/EndEye/internal/auth"
	"github.com/Vishalmani-11/EndEye/internal/config"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/terminal"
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
	layouts := []struct {
		name    string
		columns string
		label   string
	}{
		{name: "table 120", columns: "120", label: "COLUMNS=120"},
		{name: "compact 60", columns: "60", label: "COLUMNS=60"},
		{name: "compact default 80", columns: "", label: "COLUMNS unset (80)"},
	}

	var got strings.Builder
	for _, layout := range layouts {
		t.Run(layout.name, func(t *testing.T) {
			t.Setenv("COLUMNS", layout.columns)
			var b bytes.Buffer
			writeEndpointSection(&b, goldenEndpointView(), "https://example.com")
			got.WriteString("=== " + layout.label + " ===\n")
			got.WriteString(b.String())
		})
	}

	path := filepath.Join("testdata", "endpoint_section_plain.golden")
	if *updateEndpointGolden {
		if err := os.WriteFile(path, []byte(got.String()), 0o600); err != nil {
			t.Fatalf("write golden: %v", err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if got.String() != string(want) {
		t.Fatalf("endpoint section mismatch:\n--- got ---\n%s\n--- want ---\n%s", got.String(), want)
	}
}

func TestWriteEndpointSectionChoosesLayoutByWidth(t *testing.T) {
	tests := []struct {
		name      string
		width     int
		wantTable bool
	}{
		{name: "wide threshold", width: 110, wantTable: true},
		{name: "narrow below threshold", width: 109, wantTable: false},
		{name: "unset defaults to 80", width: 0, wantTable: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			writeEndpointSectionAtWidth(&b, goldenEndpointView(), "https://example.com", tt.width)
			got := b.String()
			if strings.Contains(got, "METHOD") != tt.wantTable {
				t.Fatalf("width %d table layout = %v, want %v:\n%s", tt.width, !tt.wantTable, tt.wantTable, got)
			}
		})
	}
}

func TestWriteEndpointSectionNoESC(t *testing.T) {
	var b bytes.Buffer
	writeEndpointSection(&b, goldenEndpointView(), "https://example.com")
	if strings.ContainsRune(b.String(), '\x1b') {
		t.Fatalf("endpoint section contains ESC: %q", b.String())
	}
	if strings.ContainsRune(b.String(), '\r') {
		t.Fatalf("endpoint section contains CR: %q", b.String())
	}
}

func TestEndpointOriginTrimming(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		endpoint string
		want     string
	}{
		{
			name:     "same origin",
			target:   "https://example.com",
			endpoint: "https://example.com/page?q&token",
			want:     "/page?q&token",
		},
		{
			name:     "same origin with port",
			target:   "http://127.0.0.1:8080",
			endpoint: "http://127.0.0.1:8080/api/items",
			want:     "/api/items",
		},
		{
			name:     "other host kept",
			target:   "https://example.com",
			endpoint: "https://sub.example.com/page",
			want:     "https://sub.example.com/page",
		},
		{
			name:     "origin prefix without a boundary kept",
			target:   "https://example.com",
			endpoint: "https://example.com.evil.example/page",
			want:     "https://example.com.evil.example/page",
		},
		{
			name:     "other port kept",
			target:   "https://example.com",
			endpoint: "https://example.com:8443/page",
			want:     "https://example.com:8443/page",
		},
		{
			name:     "other scheme kept",
			target:   "https://example.com",
			endpoint: "http://example.com/page",
			want:     "http://example.com/page",
		},
		{
			name:     "client route fragment kept",
			target:   "https://example.com",
			endpoint: "https://example.com/#/login",
			want:     "/#/login",
		},
		{
			name:     "path only unchanged",
			target:   "https://example.com",
			endpoint: "/api/users/{id}",
			want:     "/api/users/{id}",
		},
		{
			name:     "empty target unchanged",
			target:   "",
			endpoint: "https://example.com/page",
			want:     "https://example.com/page",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := trimEndpointOrigin(tt.endpoint, tt.target); got != tt.want {
				t.Fatalf("trimEndpointOrigin(%q, %q) = %q, want %q", tt.endpoint, tt.target, got, tt.want)
			}
		})
	}
}

func TestSourceCellShortensOrigin(t *testing.T) {
	text := findings.SanitizeDisplay
	tests := []struct {
		name    string
		target  string
		sources []string
		want    string
	}{
		{
			name:    "html source",
			target:  "https://example.com",
			sources: []string{"html:https://example.com/page:1"},
			want:    "html:/page:1",
		},
		{
			name:    "javascript source",
			target:  "https://example.com",
			sources: []string{"js:fetch:https://example.com/app.js:2"},
			want:    "js:fetch:/app.js:2",
		},
		{
			name:    "other host kept",
			target:  "https://example.com",
			sources: []string{"js:fetch:https://cdn.example.com/app.js:2"},
			want:    "js:fetch:https://cdn.example.com/app.js:2",
		},
		{
			name:    "other port kept",
			target:  "https://example.com",
			sources: []string{"js:fetch:https://example.com:8443/app.js:2"},
			want:    "js:fetch:https://example.com:8443/app.js:2",
		},
		{
			name:    "inline source already short",
			target:  "https://example.com",
			sources: []string{"inline:/page:2"},
			want:    "inline:/page:2",
		},
		{
			name:    "target with port",
			target:  "http://127.0.0.1:8080",
			sources: []string{"html:http://127.0.0.1:8080/page:1"},
			want:    "html:/page:1",
		},
		{
			name:    "more suffix kept",
			target:  "https://example.com",
			sources: []string{"js:fetch:https://example.com/app.js:2", "+1 more"},
			want:    "js:fetch:/app.js:2 (+1 more)",
		},
		{
			name:    "other origin in a path is kept",
			target:  "https://example.com",
			sources: []string{"html:https://evil.example/page:https://example.com/x:1"},
			want:    "html:https://evil.example/page:https://example.com/x:1",
		},
		{
			name:    "same origin path containing an origin is trimmed",
			target:  "https://example.com",
			sources: []string{"html:https://example.com/page:https://evil.example/x:1"},
			want:    "html:/page:https://evil.example/x:1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sourceCell(tt.sources, tt.target, text); got != tt.want {
				t.Fatalf("sourceCell(%v, %q) = %q, want %q", tt.sources, tt.target, got, tt.want)
			}
		})
	}
}

func TestLeadsCellGroupsAndCapsNames(t *testing.T) {
	text := findings.SanitizeDisplay
	leads := []endpoint.Lead{
		{Category: endpoint.LeadXSS, Name: "q"},
		{Category: endpoint.LeadXSS, Name: "lang"},
		{Category: endpoint.LeadXSS, Name: "q"},
		{Category: endpoint.LeadXSS, Name: "en"},
		{Category: endpoint.LeadXSS, Name: "fr"},
		{Category: endpoint.LeadInputHandling, Name: "q"},
		{Category: endpoint.LeadInputHandling, Name: "lang"},
	}
	want := "input-handling(lang,q) xss(en,fr,lang,+1)"
	if got := leadsCell(leads, text); got != want {
		t.Fatalf("leadsCell() = %q, want %q", got, want)
	}
}

func TestTruncateRunesSanitizesAndNeverSplitsRunes(t *testing.T) {
	tests := []struct {
		name  string
		value string
		width int
		want  string
	}{
		{name: "fits", value: "abc", width: 5, want: "abc"},
		{name: "ascii", value: "abcdef", width: 5, want: "ab..."},
		{name: "multibyte", value: "héllo世界", width: 6, want: "hél..."},
		{name: "rune boundary", value: "a界bcd", width: 4, want: "a..."},
		{name: "hostile ansi sanitized first", value: "a\x1b[31mbcdef", width: 5, want: "ab..."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := truncateRunes(findings.SanitizeDisplay(tt.value), tt.width)
			if got != tt.want {
				t.Fatalf("truncateRunes(SanitizeDisplay(%q), %d) = %q, want %q", tt.value, tt.width, got, tt.want)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("truncated value is not valid UTF-8: %q", got)
			}
			if strings.ContainsRune(got, '\x1b') {
				t.Fatalf("truncated value contains ESC: %q", got)
			}
		})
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
	writeEndpointSection(&b, view, "https://example.com")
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
	t.Setenv("COLUMNS", "80")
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
	}, "https://example.com")
	got := b.String()
	if !strings.Contains(got, "1 more endpoints not shown") {
		t.Fatalf("row cap message missing: %q", got)
	}
	if strings.Contains(got, "/50") {
		t.Fatalf("row beyond the cap was listed: %q", got)
	}
	if strings.Contains(got, "/49") == false {
		t.Fatalf("last allowed row was not listed: %q", got)
	}
}

func TestWriteEndpointSectionEmpty(t *testing.T) {
	var b bytes.Buffer
	writeEndpointSection(&b, analysis.EndpointView{}, "https://example.com")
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
