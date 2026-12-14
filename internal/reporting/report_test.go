package reporting

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
)

func sampleFinding() findings.Finding {
	return findings.Finding{
		ID:         "finding-1",
		Module:     `xss"><script>`,
		Title:      `<img src=x onerror=alert(1)>`,
		URL:        `http://127.0.0.1:8080/search?q=%3Cscript%3E`,
		Method:     endpoint.MethodGET,
		Status:     findings.StatusPotential,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceMedium,
		Evidence: findings.Evidence{
			Summary:  `reflected "<script>alert(1)</script>"`,
			Location: `body`,
		},
		Remediation: "encode output",
	}
}

func TestHTMLReportUsesCrawlStatsAndEscapesDynamicValues(t *testing.T) {
	report := NewHTMLReport().
		SetVersion("v-test").
		SetTarget(`http://127.0.0.1:8080/?next="><script>alert(1)</script>`).
		SetMode("passive").
		SetCrawlStats(map[string]int{
			"pages":         4,
			"endpoints":     5,
			"forms":         1,
			"js":            1,
			"errors":        0,
			"script_errors": 0,
		}).
		SetEndpointStats(map[string]int{"GET": 4, "POST": 1}).
		SetFindings([]findings.Finding{sampleFinding()}).
		SetLimitations(`do not trust "raw" output`)
	report.Scope = "explicit"
	report.Modules = []string{"xss"}
	report.Depth = 3
	report.Threads = 5
	report.Timeout = "10s"
	report.Rate = 5
	report.MaxPages = 100

	var buf bytes.Buffer
	if err := report.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	html := buf.String()

	for _, want := range []string{
		"<strong>Pages Crawled:</strong> 4",
		"<strong>Endpoints Discovered:</strong> 5",
		"<strong>Forms Analyzed:</strong> 1",
		"<strong>JavaScript Analyzed:</strong> 1",
		"&lt;img src=x onerror=alert(1)&gt;",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML report missing %q", want)
		}
	}
	for _, forbidden := range []string{
		`<img src=x onerror=alert(1)>`,
		`<script>alert(1)</script>`,
		`"><script>`,
	} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("HTML report contains unescaped %q", forbidden)
		}
	}
}

func TestJSONReportStripsANSIFromDynamicValues(t *testing.T) {
	finding := sampleFinding()
	finding.Title = "title\x1b[31mred\x1b[0m"
	finding.Evidence.Details = map[string]string{
		"observed": "value\x1b]8;;https://evil.example\x07link\x1b]8;;\x07",
	}
	report := NewJSONReport().
		SetTarget("http://127.0.0.1:8080/\x1b[31m").
		SetFindings([]findings.Finding{finding}).
		SetLimitations("limitation\x1b[0m")

	var buf bytes.Buffer
	if err := report.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if strings.ContainsRune(buf.String(), '\x1b') {
		t.Fatalf("JSON report contains a literal ESC byte: %q", buf.String())
	}
	var decoded struct {
		Target   string `json:"target"`
		Findings []struct {
			Title    string `json:"title"`
			Evidence struct {
				Details map[string]string `json:"details"`
			} `json:"evidence"`
		} `json:"findings"`
		Limitations string `json:"limitations"`
	}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if strings.ContainsRune(decoded.Target, '\x1b') ||
		strings.ContainsRune(decoded.Findings[0].Title, '\x1b') ||
		strings.ContainsRune(decoded.Findings[0].Evidence.Details["observed"], '\x1b') ||
		strings.ContainsRune(decoded.Limitations, '\x1b') {
		t.Fatalf("decoded JSON retained an ESC byte: %+v", decoded)
	}
}

func TestTXTReportStripsANSIAndIncludesEvidenceDetails(t *testing.T) {
	finding := sampleFinding()
	finding.Title = "title\x1b[31mred\x1b[0m"
	finding.Evidence.Details = map[string]string{
		"detection_method": "passive comparison",
		"cannot_conclude":  "execution\x1b[0m",
	}
	report := NewTXTReport().
		SetTarget("http://127.0.0.1:8080/\x1b[31m").
		SetFindings([]findings.Finding{finding}).
		SetLimitations("limitation\x1b[0m")

	var buf bytes.Buffer
	if err := report.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	out := buf.String()
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("TXT report contains ESC: %q", out)
	}
	if !strings.Contains(out, "Detail[detection_method]: passive comparison") {
		t.Fatalf("TXT report omitted evidence details: %q", out)
	}
	if !strings.Contains(out, "Detail[cannot_conclude]: execution") {
		t.Fatalf("TXT report omitted cannot-conclude detail: %q", out)
	}
}

func TestHTMLReportStripsOSC8AndRejectsNonHTTPHrefs(t *testing.T) {
	finding := sampleFinding()
	finding.URL = "javascript:alert(1)\x1b]8;;https://evil.example\x07"
	finding.Title = "title\x1b]8;;https://evil.example\x07link"
	report := NewHTMLReport().SetFindings([]findings.Finding{finding})

	var buf bytes.Buffer
	if err := report.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	out := buf.String()
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("HTML report contains ESC: %q", out)
	}
	if strings.Contains(out, `href="javascript:`) {
		t.Fatalf("HTML report emitted an unsafe link: %q", out)
	}
	if !strings.Contains(out, "javascript:alert(1)") {
		t.Fatalf("HTML report did not render the rejected URL as plain text: %q", out)
	}
}

func TestHTMLReportSanitizesControlCharacters(t *testing.T) {
	finding := sampleFinding()
	finding.Title = "Reflected\x1b[31m input"
	finding.Parameter = "q\nStatus: validated\u202e"

	report := NewHTMLReport().SetFindings([]findings.Finding{finding})
	var buf bytes.Buffer
	if err := report.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	html := buf.String()

	if strings.ContainsRune(html, '\x1b') || strings.ContainsRune(html, '\u202e') {
		t.Fatalf("HTML report contains an unsanitized control character: %q", html)
	}
	if !strings.Contains(html, "Parameter:</strong> q Status: validated") {
		t.Fatalf("parameter text was not flattened onto one line: %q", html)
	}
}

func TestJSONReportIncludesZeroDepth(t *testing.T) {
	report := NewJSONReport()
	report.Depth = 0

	var buf bytes.Buffer
	if err := report.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	raw, ok := decoded["depth"]
	if !ok {
		t.Fatal("JSON report omitted an explicit depth of zero")
	}
	if string(raw) != "0" {
		t.Fatalf("depth = %s, want 0", raw)
	}
}

func TestReportWritersUseAtomic0600Files(t *testing.T) {
	writers := []struct {
		name  string
		write func(string) error
	}{
		{"json", func(path string) error {
			return NewJSONReport().SetFindings([]findings.Finding{sampleFinding()}).WriteToFile(path)
		}},
		{"html", func(path string) error {
			return NewHTMLReport().SetFindings([]findings.Finding{sampleFinding()}).WriteToFile(path)
		}},
		{"txt", func(path string) error {
			return NewTXTReport().SetFindings([]findings.Finding{sampleFinding()}).WriteToFile(path)
		}},
	}
	for _, tt := range writers {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "report."+tt.name)
			if err := tt.write(path); err != nil {
				t.Fatalf("WriteToFile: %v", err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("Stat: %v", err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("report mode = %o, want 600", info.Mode().Perm())
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("ReadDir: %v", err)
			}
			if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
				t.Fatalf("temporary files left behind: %v", entries)
			}
		})
	}
}

func TestJSONReportAtomicWriteReflectsScanMetadata(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	report := NewJSONReport().
		SetVersion("v-test").
		SetTarget("http://127.0.0.1:8080").
		SetMode("passive").
		SetCrawlStats(map[string]int{"pages": 4, "endpoints": 5, "errors": 0}).
		SetEndpointStats(map[string]int{"GET": 4, "POST": 1}).
		SetFindings([]findings.Finding{sampleFinding()}).
		SetLimitations("passive only")
	report.Scope = "explicit"
	report.Modules = []string{"xss"}
	report.Depth = 3
	report.Threads = 5
	report.Timeout = "10s"
	report.Rate = 5
	report.MaxPages = 100

	if err := report.WriteToFile(path); err != nil {
		t.Fatalf("WriteToFile: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var decoded struct {
		Target     string         `json:"target"`
		Mode       string         `json:"mode"`
		Scope      string         `json:"scope"`
		Modules    []string       `json:"modules"`
		Depth      int            `json:"depth"`
		Threads    int            `json:"threads"`
		MaxPages   int            `json:"max_pages"`
		CrawlStats map[string]int `json:"crawl_stats"`
		Findings   []struct {
			Title string `json:"title"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if decoded.Target != "http://127.0.0.1:8080" ||
		decoded.Mode != "passive" ||
		decoded.Scope != "explicit" ||
		decoded.Depth != 3 ||
		decoded.Threads != 5 ||
		decoded.MaxPages != 100 {
		t.Fatalf("report metadata = %+v", decoded)
	}
	if decoded.CrawlStats["pages"] != 4 || decoded.CrawlStats["endpoints"] != 5 {
		t.Fatalf("crawl stats = %+v", decoded.CrawlStats)
	}
	if len(decoded.Findings) != 1 || decoded.Findings[0].Title != sampleFinding().Title {
		t.Fatalf("findings = %+v", decoded.Findings)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("report mode = %o, want 600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "report.json" {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}
