package reporting

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/findings"
)

// TXTReport generates a plain-text report from findings.
type TXTReport struct {
	// Report metadata
	title     string
	version   string
	target    string
	timestamp time.Time
	mode      string
	// Scan data
	crawlStats    map[string]int
	endpointStats map[string]int
	authSummary   string
	findingStats  *FindingStats
	findings      []findings.Finding
	limitations   string
	// EndpointInventory is additive; when nil the TXT report is unchanged.
	endpointInventory *EndpointInventory
	// Internal: scope summary set via SetScopeSummary
	scopeSummarySet bool
	scopeSummary    string
}

// FindingStats holds counts for the finding summary dashboard.
type FindingStats struct {
	StatusCounts     map[string]int
	SeverityCounts   map[string]int
	ConfidenceCounts map[string]int
}

// NewTXTReport creates a new TXT report generator.
func NewTXTReport() *TXTReport {
	return &TXTReport{
		title:         "EndEye Security Assessment Report",
		version:       "0.1.0-dev",
		timestamp:     time.Now().UTC(),
		crawlStats:    make(map[string]int),
		endpointStats: make(map[string]int),
	}
}

// SetTitle sets the report title.
func (r *TXTReport) SetTitle(title string) *TXTReport {
	r.title = title
	return r
}

// SetVersion sets the EndEye version.
func (r *TXTReport) SetVersion(version string) *TXTReport {
	r.version = version
	return r
}

// SetTarget sets the target URL.
func (r *TXTReport) SetTarget(target string) *TXTReport {
	r.target = target
	return r
}

// SetTimestamp sets the scan timestamp.
func (r *TXTReport) SetTimestamp(t time.Time) *TXTReport {
	r.timestamp = t
	return r
}

// SetMode sets the scan mode.
func (r *TXTReport) SetMode(mode string) *TXTReport {
	r.mode = mode
	return r
}

// SetCrawlStats sets the crawl statistics.
func (r *TXTReport) SetCrawlStats(stats map[string]int) *TXTReport {
	r.crawlStats = stats
	return r
}

// SetEndpointStats sets the endpoint statistics.
func (r *TXTReport) SetEndpointStats(stats map[string]int) *TXTReport {
	r.endpointStats = stats
	return r
}

// SetAuthSummary sets the authentication/IDOR summary.
func (r *TXTReport) SetAuthSummary(summary string) *TXTReport {
	r.authSummary = summary
	return r
}

// SetFindingStats sets the finding statistics.
func (r *TXTReport) SetFindingStats(stats *FindingStats) *TXTReport {
	r.findingStats = stats
	return r
}

// SetFindings sets the findings to include in the report.
func (r *TXTReport) SetFindings(findings []findings.Finding) *TXTReport {
	r.findings = findings
	return r
}

// SetLimitations sets the scan limitations note.
func (r *TXTReport) SetLimitations(limitations string) *TXTReport {
	r.limitations = limitations
	return r
}

// SetEndpointInventory adds the optional endpoint inventory. A nil inventory
// leaves the existing TXT report unchanged.
func (r *TXTReport) SetEndpointInventory(inv *EndpointInventory) *TXTReport {
	if inv == nil {
		r.endpointInventory = nil
		return r
	}
	capped := capEndpointInventory(*inv, maxReportEndpointRows)
	r.endpointInventory = &capped
	return r
}

// SetScopeSummary sets the scope summary (called by CLI).
func (r *TXTReport) SetScopeSummary(summary string) *TXTReport {
	r.scopeSummary = summary
	r.scopeSummarySet = true
	return r
}

// Write writes the report to the given writer.
func (r *TXTReport) Write(w io.Writer) error {
	var buf bytes.Buffer

	// Write report header
	buf.WriteString("========================================\n")
	buf.WriteString(reportText(r.title) + "\n")
	buf.WriteString("========================================\n\n")

	// Report metadata
	buf.WriteString(fmt.Sprintf("EndEye Version    : %s\n", reportText(r.version)))
	buf.WriteString(fmt.Sprintf("Target            : %s\n", reportText(r.target)))
	buf.WriteString(fmt.Sprintf("Scan Timestamp    : %s\n", r.timestamp.Format("2006-01-02 15:04:05 UTC")))
	buf.WriteString(fmt.Sprintf("Scan Mode         : %s\n", reportText(r.mode)))
	buf.WriteString("\n")

	// Scope summary
	buf.WriteString("SCOPE SUMMARY\n")
	buf.WriteString("-------------\n")
	if r.scopeSummarySet || r.scopeSummary != "" {
		buf.WriteString(reportText(r.scopeSummary) + "\n")
	} else {
		buf.WriteString("(not specified)\n")
	}
	buf.WriteString("\n")

	// Crawl statistics
	buf.WriteString("CRAWL STATISTICS\n")
	buf.WriteString("----------------\n")
	buf.WriteString(fmt.Sprintf("Pages Crawled        : %d\n", r.crawlStats["pages"]))
	buf.WriteString(fmt.Sprintf("Endpoints Discovered : %d\n", r.crawlStats["endpoints"]))
	buf.WriteString(fmt.Sprintf("Forms Analyzed       : %d\n", r.crawlStats["forms"]))
	buf.WriteString(fmt.Sprintf("JavaScript Analyzed  : %d\n", r.crawlStats["js"]))
	buf.WriteString("\n")

	// Endpoint statistics
	buf.WriteString("ENDPOINT STATISTICS\n")
	buf.WriteString("-------------------\n")
	for _, key := range sortedStringKeys(r.endpointStats) {
		buf.WriteString(fmt.Sprintf("%s : %d\n", reportText(key), r.endpointStats[key]))
	}
	buf.WriteString("\n")

	// Authentication/IDOR summary
	buf.WriteString("AUTHENTICATION/IDOR SUMMARY\n")
	buf.WriteString("--------------------------\n")
	buf.WriteString(reportText(r.authSummary) + "\n")
	buf.WriteString("\n")

	// Finding statistics
	buf.WriteString("FINDING SUMMARY\n")
	buf.WriteString("---------------\n")
	if r.findingStats != nil {
		buf.WriteString("Status breakdown:\n")
		for _, status := range sortedStringKeys(r.findingStats.StatusCounts) {
			buf.WriteString(fmt.Sprintf("  %s : %d\n", reportText(status), r.findingStats.StatusCounts[status]))
		}
		buf.WriteString("Severity breakdown:\n")
		for _, severity := range sortedStringKeys(r.findingStats.SeverityCounts) {
			buf.WriteString(fmt.Sprintf("  %s : %d\n", reportText(severity), r.findingStats.SeverityCounts[severity]))
		}
		buf.WriteString("Confidence breakdown:\n")
		for _, confidence := range sortedStringKeys(r.findingStats.ConfidenceCounts) {
			buf.WriteString(fmt.Sprintf("  %s : %d\n", reportText(confidence), r.findingStats.ConfidenceCounts[confidence]))
		}
	}
	buf.WriteString("\n")

	writeEndpointInventoryTXT(&buf, r.endpointInventory)

	// Individual findings
	buf.WriteString("INDIVIDUAL FINDINGS\n")
	buf.WriteString("-------------------\n")
	for _, finding := range r.findings {
		buf.WriteString(formatFinding(finding) + "\n")
	}
	buf.WriteString("\n")

	// Remediation hint
	buf.WriteString("REMEDIATION\n")
	buf.WriteString("------------\n")
	buf.WriteString("Context-appropriate output encoding.\n")
	buf.WriteString("\n")

	// Validation limitations
	buf.WriteString("VALIDATION LIMITATIONS\n")
	buf.WriteString("-----------------------\n")
	buf.WriteString(reportText(r.limitations) + "\n")
	buf.WriteString("\n")

	// Known scan limitations
	buf.WriteString("KNOWN SCAN LIMITATIONS\n")
	buf.WriteString("----------------------\n")
	buf.WriteString("EndEye discovers web attack surface and reports evidence-backed findings.\n")
	buf.WriteString("Active validation requires explicit authorization; no state-changing requests.\n")
	buf.WriteString("Findings are indicators, not proof; human review required.\n")
	buf.WriteString("\n")

	// Exit code explanation
	buf.WriteString("EXIT CODE EXPLANATION\n")
	buf.WriteString("---------------------\n")
	buf.WriteString("0  - Successful assessment\n")
	buf.WriteString("1  - Findings detected (medium+ severity, medium/high confidence)\n")
	buf.WriteString("2  - Configuration or authorization error\n")
	buf.WriteString("3  - Internal execution error\n")
	buf.WriteString("\n")

	// End-of-report marker
	buf.WriteString("==============================================================\n")
	buf.WriteString("End of EndEye Security Assessment Report\n")
	buf.WriteString("==============================================================\n")

	// Write the buffer to the target writer
	_, err := buf.WriteTo(w)
	return err
}

// formatFinding formats a single finding for TXT output. Every dynamic value is
// sanitized and evidence details are included so the report carries the same
// detection method, location, observed fact, and limitation as the terminal.
func formatFinding(f findings.Finding) string {
	var varr strings.Builder

	// Status label
	statusLabel := "[" + reportText(string(f.Status)) + "]"
	fmt.Fprintf(&varr, "%s %s\n", statusLabel, reportText(f.Title))

	// Module
	fmt.Fprintf(&varr, "Module     : %s\n", reportText(f.Module))

	// URL
	fmt.Fprintf(&varr, "URL        : %s\n", reportText(f.URL))

	// Method
	fmt.Fprintf(&varr, "Method     : %s\n", reportText(string(f.Method)))

	// Parameter
	if f.Parameter != "" {
		fmt.Fprintf(&varr, "Parameter  : %s\n", reportText(f.Parameter))
	}

	// Severity
	fmt.Fprintf(&varr, "Severity   : %s\n", reportText(string(f.Severity)))

	// Confidence
	fmt.Fprintf(&varr, "Confidence : %s\n", reportText(string(f.Confidence)))

	// Evidence
	if f.Evidence.Summary != "" {
		fmt.Fprintf(&varr, "Evidence   : %s\n", reportText(f.Evidence.Summary))
	}
	if f.Evidence.Location != "" {
		fmt.Fprintf(&varr, "Location   : %s\n", reportText(f.Evidence.Location))
	}
	for _, key := range sortedStringKeys(f.Evidence.Details) {
		fmt.Fprintf(&varr, "Detail[%s]: %s\n", reportText(key), reportText(f.Evidence.Details[key]))
	}
	if f.Remediation != "" {
		fmt.Fprintf(&varr, "Remediation: %s\n", reportText(f.Remediation))
	}

	return varr.String()
}

// WriteToFile writes the report to a file using atomic writing.
func (r *TXTReport) WriteToFile(path string) error {
	return writeAtomic(path, r.Write)
}
