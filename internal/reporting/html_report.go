package reporting

import (
	"bytes"
	"html"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/findings"
)

// HTMLReport generates an HTML report from findings.
type HTMLReport struct {
	// Report metadata
	Title     string
	Version   string
	Target    string
	Timestamp string
	Mode      string
	Scope     string
	Modules   []string
	Depth     int
	Threads   int
	Timeout   string
	Rate      float64
	MaxPages  int
	// Scan data
	CrawlStats    map[string]int
	EndpointStats map[string]int
	AuthSummary   string
	FindingStats  *FindingStats
	Findings      []findings.Finding
	Limitations   string
	// EndpointInventory is additive; when nil the HTML report is unchanged.
	EndpointInventory *EndpointInventory
}

// NewHTMLReport creates a new HTML report generator.
func NewHTMLReport() *HTMLReport {
	return &HTMLReport{
		Title:         "EndEye Security Assessment Report",
		Version:       "0.1.0-dev",
		Timestamp:     time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		CrawlStats:    make(map[string]int),
		EndpointStats: make(map[string]int),
	}
}

// SetTitle sets the report title.
func (r *HTMLReport) SetTitle(title string) *HTMLReport {
	r.Title = title
	return r
}

// SetVersion sets the EndEye version.
func (r *HTMLReport) SetVersion(version string) *HTMLReport {
	r.Version = version
	return r
}

// SetTarget sets the target URL.
func (r *HTMLReport) SetTarget(target string) *HTMLReport {
	r.Target = target
	return r
}

// SetTimestamp sets the scan timestamp.
func (r *HTMLReport) SetTimestamp(t time.Time) *HTMLReport {
	r.Timestamp = t.Format("2006-01-02T15:04:05Z")
	return r
}

// SetMode sets the scan mode.
func (r *HTMLReport) SetMode(mode string) *HTMLReport {
	r.Mode = mode
	return r
}

// SetCrawlStats sets the crawl statistics.
func (r *HTMLReport) SetCrawlStats(stats map[string]int) *HTMLReport {
	r.CrawlStats = stats
	return r
}

// SetEndpointStats sets the endpoint statistics.
func (r *HTMLReport) SetEndpointStats(stats map[string]int) *HTMLReport {
	r.EndpointStats = stats
	return r
}

// SetAuthSummary sets the authentication/IDOR summary.
func (r *HTMLReport) SetAuthSummary(summary string) *HTMLReport {
	r.AuthSummary = summary
	return r
}

// SetFindingStats sets the finding statistics.
func (r *HTMLReport) SetFindingStats(stats *FindingStats) *HTMLReport {
	r.FindingStats = stats
	return r
}

// SetFindings sets the findings to include in the report.
func (r *HTMLReport) SetFindings(items []findings.Finding) *HTMLReport {
	r.Findings = items
	return r
}

// SetLimitations sets the scan limitations note.
func (r *HTMLReport) SetLimitations(limitations string) *HTMLReport {
	r.Limitations = limitations
	return r
}

// SetEndpointInventory adds the optional endpoint inventory. A nil inventory
// leaves the existing HTML report unchanged.
func (r *HTMLReport) SetEndpointInventory(inv *EndpointInventory) *HTMLReport {
	if inv == nil {
		r.EndpointInventory = nil
		return r
	}
	capped := capEndpointInventory(*inv, maxReportEndpointRows)
	r.EndpointInventory = &capped
	return r
}

// Write writes the report to the given writer.
func (r *HTMLReport) Write(w io.Writer) error {
	var buf bytes.Buffer

	title := r.Title
	if title == "" {
		title = "EndEye Security Assessment Report"
	}

	buf.WriteString("<!DOCTYPE html>\n")
	buf.WriteString("<html lang=\"en\">\n")
	buf.WriteString("<head>\n")
	buf.WriteString("\t<meta charset=\"UTF-8\">\n")
	buf.WriteString("\t<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
	buf.WriteString("\t<title>" + safeHTML(title) + "</title>\n")
	buf.WriteString("<style>\n")
	buf.WriteString("body { font-family: Arial, sans-serif; margin: 40px; line-height: 1.6; color: #333; }\n")
	buf.WriteString(".container { max-width: 100%; margin: 0 auto; }\n")
	buf.WriteString("h1, h2, h3 { color: #2c3e50; }\n")
	buf.WriteString(".header { padding-bottom: 20px; border-bottom: 1px solid #eee; margin-bottom: 20px; }\n")
	buf.WriteString(".section { margin-bottom: 30px; }\n")
	buf.WriteString(".finding { padding: 15px; margin: 10px 0; border: 1px solid #e0e0e0; border-radius: 4px; }\n")
	buf.WriteString(".finding.discovered { border-left: 4px solid #3498db; }\n")
	buf.WriteString(".finding.suspected { border-left: 4px solid #f39c12; }\n")
	buf.WriteString(".finding.potential { border-left: 4px solid #f1c40f; }\n")
	buf.WriteString(".finding.validated { border-left: 4px solid #e74c3c; }\n")
	buf.WriteString(".finding.inconclusive { border-left: 4px solid #95a5a6; }\n")
	buf.WriteString(".finding.not-applicable { border-left: 4px solid #7f8c8d; }\n")
	buf.WriteString(".finding.unknown { border-left: 4px solid #bdc3c7; }\n")
	buf.WriteString(".badge { display: inline-block; padding: 2px 6px; font-size: 80%; font-weight: bold; color: white; margin-left: 4px; }\n")
	buf.WriteString(".badge-status-discovered { background-color: #3498db; }\n")
	buf.WriteString(".badge-status-suspected { background-color: #f39c12; }\n")
	buf.WriteString(".badge-status-potential { background-color: #f1c40f; }\n")
	buf.WriteString(".badge-status-validated { background-color: #e74c3c; }\n")
	buf.WriteString(".badge-status-inconclusive { background-color: #95a5a6; }\n")
	buf.WriteString(".badge-status-not-applicable { background-color: #7f8c8d; }\n")
	buf.WriteString(".badge-status-unknown { background-color: #bdc3c7; }\n")
	buf.WriteString(".badge-severity-informational { background-color: #95a5a6; }\n")
	buf.WriteString(".badge-severity-low { background-color: #3498db; }\n")
	buf.WriteString(".badge-severity-medium { background-color: #f1c40f; }\n")
	buf.WriteString(".badge-severity-high { background-color: #f39c12; }\n")
	buf.WriteString(".badge-severity-critical { background-color: #c0392b; }\n")
	buf.WriteString(".badge-severity-unknown { background-color: #bdc3c7; }\n")
	buf.WriteString(".badge-confidence-low { background-color: #95a5a6; }\n")
	buf.WriteString(".badge-confidence-medium { background-color: #f1c40f; }\n")
	buf.WriteString(".badge-confidence-high { background-color: #27ae60; }\n")
	buf.WriteString(".badge-confidence-unknown { background-color: #bdc3c7; }\n")
	buf.WriteString(".table { width: 100%; border-collapse: collapse; margin: 20px 0; }\n")
	buf.WriteString(".table th, .table td { border: 1px solid #ddd; padding: 8px; text-align: left; }\n")
	buf.WriteString(".table th { background-color: #f8f9fa; }\n")
	buf.WriteString(".limitations { background-color: #f8f9fa; padding: 15px; border-radius: 4px; margin: 20px 0; }\n")
	buf.WriteString("code { background-color: #f4f4f4; padding: 2px 4px; border-radius: 3px; }\n")
	buf.WriteString("</style>\n")
	buf.WriteString("</head>\n")
	buf.WriteString("<body>\n")
	buf.WriteString("<div class=\"container\">\n")
	buf.WriteString("<div class=\"header\">\n")
	buf.WriteString("<h1>" + safeHTML(title) + "</h1>\n")
	buf.WriteString("<p><strong>Version:</strong> " + safeHTML(r.Version) + "</p>\n")
	buf.WriteString("<p><strong>Target:</strong> " + safeHTML(r.Target) + "</p>\n")
	buf.WriteString("<p><strong>Scan Mode:</strong> " + safeHTML(r.Mode) + "</p>\n")
	if r.Scope != "" {
		buf.WriteString("<p><strong>Scope:</strong> " + safeHTML(r.Scope) + "</p>\n")
	}
	if len(r.Modules) > 0 {
		buf.WriteString("<p><strong>Modules:</strong> " + safeHTML(strings.Join(r.Modules, ", ")) + "</p>\n")
	}
	buf.WriteString("<p><strong>Crawl Settings:</strong> depth " + strconv.Itoa(r.Depth) +
		", threads " + strconv.Itoa(r.Threads) +
		", timeout " + safeHTML(r.Timeout) +
		", rate " + strconv.FormatFloat(r.Rate, 'f', -1, 64) + "/s" +
		", max pages " + strconv.Itoa(r.MaxPages) + "</p>\n")
	buf.WriteString("<p><strong>Timestamp:</strong> " + safeHTML(r.Timestamp) + "</p>\n")
	buf.WriteString("</div>\n")

	buf.WriteString("<div class=\"section\">\n")
	buf.WriteString("<h2>Scan Summary</h2>\n")
	buf.WriteString("<p><strong>Pages Crawled:</strong> " + strconv.Itoa(r.CrawlStats["pages"]) + "</p>\n")
	buf.WriteString("<p><strong>Endpoints Discovered:</strong> " + strconv.Itoa(r.CrawlStats["endpoints"]) + "</p>\n")
	buf.WriteString("<p><strong>Forms Analyzed:</strong> " + strconv.Itoa(r.CrawlStats["forms"]) + "</p>\n")
	buf.WriteString("<p><strong>JavaScript Analyzed:</strong> " + strconv.Itoa(r.CrawlStats["js"]) + "</p>\n")
	buf.WriteString("<p><strong>Crawl Errors:</strong> " + strconv.Itoa(r.CrawlStats["errors"]) + "</p>\n")
	buf.WriteString("<p><strong>Script Errors:</strong> " + strconv.Itoa(r.CrawlStats["script_errors"]) + "</p>\n")
	buf.WriteString("</div>\n")

	if len(r.EndpointStats) > 0 {
		buf.WriteString("<div class=\"section\">\n")
		buf.WriteString("<h2>Endpoint Statistics</h2>\n")
		buf.WriteString("<ul>\n")
		for method, count := range r.EndpointStats {
			buf.WriteString("<li><strong>" + safeHTML(method) + "</strong>: " + strconv.Itoa(count) + "</li>\n")
		}
		buf.WriteString("</ul>\n")
		buf.WriteString("</div>\n")
	}

	if r.AuthSummary != "" {
		buf.WriteString("<div class=\"section\">\n")
		buf.WriteString("<h2>Authentication/IDOR Summary</h2>\n")
		buf.WriteString("<p>" + safeHTML(r.AuthSummary) + "</p>\n")
		buf.WriteString("</div>\n")
	}

	writeEndpointInventoryHTML(&buf, r.EndpointInventory)

	buf.WriteString("<div class=\"section\">\n")
	buf.WriteString("<h2>Finding Summary</h2>\n")
	buf.WriteString("<table class=\"table\">\n")
	buf.WriteString("<thead>\n")
	buf.WriteString("<tr>\n")
	buf.WriteString("<th>Status</th>\n")
	buf.WriteString("<th>Severity</th>\n")
	buf.WriteString("<th>Confidence</th>\n")
	buf.WriteString("<th>Title</th>\n")
	buf.WriteString("<th>Module</th>\n")
	buf.WriteString("<th>URL</th>\n")
	buf.WriteString("</tr>\n")
	buf.WriteString("</thead>\n")
	buf.WriteString("<tbody>\n")
	for _, finding := range r.Findings {
		status := safeHTML(string(finding.Status))
		severity := safeHTML(string(finding.Severity))
		confidence := safeHTML(string(finding.Confidence))
		statusClass := classToken(string(finding.Status), "discovered", "suspected", "potential", "validated", "inconclusive", "not-applicable")
		severityClass := classToken(string(finding.Severity), "informational", "low", "medium", "high", "critical")
		confidenceClass := classToken(string(finding.Confidence), "low", "medium", "high")
		url := safeHTML(finding.URL)
		buf.WriteString("<tr>\n")
		buf.WriteString("<td><span class=\"badge badge-status-" + statusClass + "\">" + status + "</span></td>\n")
		buf.WriteString("<td><span class=\"badge badge-severity-" + severityClass + "\">" + severity + "</span></td>\n")
		buf.WriteString("<td><span class=\"badge badge-confidence-" + confidenceClass + "\">" + confidence + "</span></td>\n")
		if href, ok := safeHref(finding.URL); ok {
			buf.WriteString("<td><a href=\"" + href + "\">" + safeHTML(finding.Title) + "</a></td>\n")
		} else {
			buf.WriteString("<td>" + safeHTML(finding.Title) + "</td>\n")
		}
		buf.WriteString("<td>" + safeHTML(finding.Module) + "</td>\n")
		buf.WriteString("<td>" + url + "</td>\n")
		buf.WriteString("</tr>\n")
	}
	buf.WriteString("</tbody>\n")
	buf.WriteString("</table>\n")
	buf.WriteString("</div>\n")

	if r.FindingStats != nil {
		buf.WriteString("<div class=\"section\">\n")
		buf.WriteString("<h2>Detailed Finding Statistics</h2>\n")
		buf.WriteString("<p>Status breakdown:<br>")
		for status, count := range r.FindingStats.StatusCounts {
			buf.WriteString("<strong>" + safeHTML(status) + "</strong>: " + strconv.Itoa(count) + "<br>")
		}
		buf.WriteString("</p>\n")
		buf.WriteString("<p>Severity breakdown:<br>")
		for severity, count := range r.FindingStats.SeverityCounts {
			buf.WriteString("<strong>" + safeHTML(severity) + "</strong>: " + strconv.Itoa(count) + "<br>")
		}
		buf.WriteString("</p>\n")
		buf.WriteString("<p>Confidence breakdown:<br>")
		for confidence, count := range r.FindingStats.ConfidenceCounts {
			buf.WriteString("<strong>" + safeHTML(confidence) + "</strong>: " + strconv.Itoa(count) + "<br>")
		}
		buf.WriteString("</p>\n")
		buf.WriteString("</div>\n")
	}

	buf.WriteString("<div class=\"section\">\n")
	buf.WriteString("<h2>Individual Findings</h2>\n")
	for _, finding := range r.Findings {
		status := safeHTML(string(finding.Status))
		statusClass := classToken(string(finding.Status), "discovered", "suspected", "potential", "validated", "inconclusive", "not-applicable")
		buf.WriteString("<div class=\"finding " + statusClass + "\">\n")
		buf.WriteString("<h3>" + status + ": " + safeHTML(finding.Title) + "</h3>\n")
		buf.WriteString("<p><strong>Module:</strong> " + safeHTML(finding.Module) + "</p>\n")
		if href, ok := safeHref(finding.URL); ok {
			buf.WriteString("<p><strong>URL:</strong> <a href=\"" + href + "\">" + safeHTML(finding.URL) + "</a></p>\n")
		} else {
			buf.WriteString("<p><strong>URL:</strong> " + safeHTML(finding.URL) + "</p>\n")
		}
		buf.WriteString("<p><strong>Method:</strong> " + safeHTML(string(finding.Method)) + "</p>\n")
		if finding.Parameter != "" {
			buf.WriteString("<p><strong>Parameter:</strong> " + safeHTML(finding.Parameter) + "</p>\n")
		}
		buf.WriteString("<p><strong>Severity:</strong> " + safeHTML(string(finding.Severity)) + "</p>\n")
		buf.WriteString("<p><strong>Confidence:</strong> " + safeHTML(string(finding.Confidence)) + "</p>\n")
		if finding.Evidence.Summary != "" {
			buf.WriteString("<p><strong>Evidence:</strong> " + safeHTML(finding.Evidence.Summary) + "</p>\n")
		}
		if finding.Evidence.Location != "" {
			buf.WriteString("<p><strong>Location:</strong> " + safeHTML(finding.Evidence.Location) + "</p>\n")
		}
		for _, key := range sortedStringKeys(finding.Evidence.Details) {
			buf.WriteString("<p><strong>" + safeHTML(key) + ":</strong> " + safeHTML(finding.Evidence.Details[key]) + "</p>\n")
		}
		if finding.Remediation != "" {
			buf.WriteString("<p><strong>Remediation:</strong> " + safeHTML(finding.Remediation) + "</p>\n")
		}
		buf.WriteString("</div>\n")
	}
	buf.WriteString("</div>\n")

	buf.WriteString("<div class=\"section limitations\">\n")
	buf.WriteString("<h2>Validation Limitations</h2>\n")
	buf.WriteString("<p>" + safeHTML(r.Limitations) + "</p>\n")
	buf.WriteString("</div>\n")

	buf.WriteString("<p>End of EndEye Security Assessment Report</p>\n")
	buf.WriteString("</div>\n")
	buf.WriteString("</body>\n")
	buf.WriteString("</html>\n")

	_, err := buf.WriteTo(w)
	return err
}

// safeHTML escapes dynamic content and removes control characters that HTML
// escaping alone would preserve. Findings may contain target-controlled
// parameter names or evidence text.
func safeHTML(value string) string {
	return html.EscapeString(findings.SanitizeDisplay(value))
}

// safeHref returns an escaped href only for absolute HTTP(S) URLs. Other
// schemes and malformed values are rendered as plain text instead of links.
func safeHref(raw string) (string, bool) {
	sanitized := findings.SanitizeDisplay(raw)
	parsed, err := url.Parse(sanitized)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", false
	}
	return html.EscapeString(sanitized), true
}

// WriteToFile writes the report to a file using atomic writing.
func (r *HTMLReport) WriteToFile(path string) error {
	return writeAtomic(path, r.Write)
}
