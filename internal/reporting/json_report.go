package reporting

import (
	"encoding/json"
	"io"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/findings"
)

// JSONReport generates a JSON report from findings.
type JSONReport struct {
	// Report metadata
	SchemaVersion string                   `json:"schema_version"`
	Title         string                   `json:"title"`
	Version       string                   `json:"version"`
	Target        string                   `json:"target"`
	Timestamp     string                   `json:"timestamp"`
	Mode          string                   `json:"mode"`
	Scope         string                   `json:"scope,omitempty"`
	Modules       []string                 `json:"modules,omitempty"`
	Depth         int                      `json:"depth"`
	Threads       int                      `json:"threads,omitempty"`
	Timeout       string                   `json:"timeout,omitempty"`
	Rate          float64                  `json:"rate,omitempty"`
	MaxPages      int                      `json:"max_pages,omitempty"`
	CrawlStats    map[string]int           `json:"crawl_stats"`
	EndpointStats map[string]int           `json:"endpoint_stats"`
	AuthSummary   string                   `json:"auth_summary"`
	FindingStats  *FindingStats            `json:"finding_stats"`
	Findings      []map[string]interface{} `json:"findings"`
	Limitations   string                   `json:"limitations"`

	// EndpointInventory is additive and omitted for scans that do not supply
	// one, so the old report bytes and schema_version stay unchanged.
	EndpointInventory *EndpointInventory `json:"endpoint_inventory,omitempty"`
}

// NewJSONReport creates a new JSON report generator.
func NewJSONReport() *JSONReport {
	return &JSONReport{
		SchemaVersion: "1.0",
		Title:         "EndEye Security Assessment Report",
		Version:       "0.1.0-dev",
		Timestamp:     time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		CrawlStats:    make(map[string]int),
		EndpointStats: make(map[string]int),
	}
}

// SetTitle sets the report title.
func (r *JSONReport) SetTitle(title string) *JSONReport {
	r.Title = title
	return r
}

// SetVersion sets the EndEye version.
func (r *JSONReport) SetVersion(version string) *JSONReport {
	r.Version = version
	return r
}

// SetTarget sets the target URL.
func (r *JSONReport) SetTarget(target string) *JSONReport {
	r.Target = target
	return r
}

// SetTimestamp sets the scan timestamp.
func (r *JSONReport) SetTimestamp(t time.Time) *JSONReport {
	r.Timestamp = t.Format("2006-01-02T15:04:05Z")
	return r
}

// SetMode sets the scan mode.
func (r *JSONReport) SetMode(mode string) *JSONReport {
	r.Mode = mode
	return r
}

// SetCrawlStats sets the crawl statistics.
func (r *JSONReport) SetCrawlStats(stats map[string]int) *JSONReport {
	r.CrawlStats = stats
	return r
}

// SetEndpointStats sets the endpoint statistics.
func (r *JSONReport) SetEndpointStats(stats map[string]int) *JSONReport {
	r.EndpointStats = stats
	return r
}

// SetAuthSummary sets the authentication/IDOR summary.
func (r *JSONReport) SetAuthSummary(summary string) *JSONReport {
	r.AuthSummary = summary
	return r
}

// SetFindingStats sets the finding statistics.
func (r *JSONReport) SetFindingStats(stats *FindingStats) *JSONReport {
	r.FindingStats = stats
	return r
}

// SetFindings sets the findings to include in the report.
func (r *JSONReport) SetFindings(findings []findings.Finding) *JSONReport {
	r.Findings = make([]map[string]interface{}, 0, len(findings))
	for _, f := range findings {
		methodStr := string(f.Method)
		findingMap := map[string]interface{}{
			"id":          f.ID,
			"module":      f.Module,
			"title":       f.Title,
			"url":         f.URL,
			"method":      methodStr,
			"parameter":   f.Parameter,
			"status":      string(f.Status),
			"severity":    string(f.Severity),
			"confidence":  string(f.Confidence),
			"evidence":    evidenceToMap(f.Evidence),
			"remediation": f.Remediation,
			"references":  f.References,
			"validated":   f.Validated,
			"timestamp":   f.Timestamp.Format("2006-01-02T15:04:05Z"),
		}
		r.Findings = append(r.Findings, findingMap)
	}
	return r
}

// SetLimitations sets the scan limitations note.
func (r *JSONReport) SetLimitations(limitations string) *JSONReport {
	r.Limitations = limitations
	return r
}

// SetEndpointInventory adds the optional endpoint inventory. A nil inventory
// leaves the existing JSON report byte-identical.
func (r *JSONReport) SetEndpointInventory(inv *EndpointInventory) *JSONReport {
	if inv == nil {
		r.EndpointInventory = nil
		return r
	}
	capped := capEndpointInventory(*inv, maxReportEndpointRows)
	r.EndpointInventory = &capped
	return r
}

// evidenceToMap converts an Evidence struct to a map for JSON serialization.
func evidenceToMap(e findings.Evidence) map[string]interface{} {
	m := make(map[string]interface{})
	if e.Summary != "" {
		m["summary"] = e.Summary
	}
	if e.Location != "" {
		m["location"] = e.Location
	}
	if len(e.Details) > 0 {
		m["details"] = e.Details
	}
	return m
}

// Write writes the report to the given writer. Dynamic values are sanitized
// on a copy so no sink can emit ANSI sequences or control characters.
func (r *JSONReport) Write(w io.Writer) error {
	safe := *r
	safe.Title = reportText(r.Title)
	safe.Version = reportText(r.Version)
	safe.Target = reportText(r.Target)
	safe.Mode = reportText(r.Mode)
	safe.Scope = reportText(r.Scope)
	safe.Modules = reportStrings(r.Modules)
	safe.AuthSummary = reportText(r.AuthSummary)
	safe.Limitations = reportText(r.Limitations)
	safe.CrawlStats = sanitizeCountMap(r.CrawlStats)
	safe.EndpointStats = sanitizeCountMap(r.EndpointStats)
	safe.FindingStats = sanitizeFindingStats(r.FindingStats)
	safe.Findings = sanitizeJSONFindings(r.Findings)
	safe.EndpointInventory = sanitizeEndpointInventory(r.EndpointInventory)
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(&safe)
}

// WriteToFile writes the report to a file using atomic writing.
func (r *JSONReport) WriteToFile(path string) error {
	return writeAtomic(path, r.Write)
}
