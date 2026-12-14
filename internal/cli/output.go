package cli

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/auth"
	"github.com/Vishalmani-11/EndEye/internal/config"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/modules/pii"
	"github.com/Vishalmani-11/EndEye/internal/observation"
	"github.com/Vishalmani-11/EndEye/internal/redact"
	"github.com/Vishalmani-11/EndEye/internal/reporting"
	"github.com/Vishalmani-11/EndEye/internal/terminal"
)

// writeSummary renders the human-readable scan result from the actual resolved
// configuration and the actual crawl/analysis output.
func writeSummary(w io.Writer, o scanOutcome) error {
	var b bytes.Buffer

	switch {
	case o.cfg.Mode == core.ModeActive && o.idor.Ran && o.redirect.Ran:
		b.WriteString("Crawl complete. Passive analysis, controlled IDOR comparison, and controlled redirect checks completed.\n")
	case o.cfg.Mode == core.ModeActive && o.idor.Ran:
		b.WriteString("Crawl complete. Passive analysis and controlled IDOR comparison completed.\n")
	case o.cfg.Mode == core.ModeActive && o.redirect.Ran:
		b.WriteString("Crawl complete. Passive analysis and controlled redirect checks completed.\n")
	case o.cfg.Mode == core.ModeActive:
		b.WriteString("Crawl complete. Passive analysis completed; no active checks executed.\n")
	default:
		b.WriteString("Crawl complete. Passive analysis completed.\n")
	}
	fmt.Fprintf(&b, "Target: %s\n", redact.URLOrigin(o.cfg.Target))
	fmt.Fprintf(&b, "Mode: %s\n", o.cfg.Mode)
	fmt.Fprintf(&b, "Modules: %s\n", strings.Join(o.modules, ", "))
	fmt.Fprintf(&b, "Scope: %s\n", scopeKind(o.cfg))
	fmt.Fprintf(&b, "Depth: %d | Threads: %d | Timeout: %s | Rate: %s/s | Max pages: %d\n",
		o.cfg.Depth, o.cfg.Threads, o.cfg.Timeout, formatRate(o.cfg.Rate), o.cfg.MaxPages)
	fmt.Fprintf(&b, "Log level: %s\n", o.cfg.LogLevel)
	fmt.Fprintf(&b, "Pages crawled: %d\n", o.crawl.Pages)
	fmt.Fprintf(&b, "Endpoints discovered: %d\n", o.crawl.Endpoints)
	fmt.Fprintf(&b, "Endpoints analyzed: %d\n", o.result.Endpoints)
	fmt.Fprintf(&b, "Forms analyzed: %d\n", o.result.Forms)
	fmt.Fprintf(&b, "JavaScript files analyzed: %d\n", o.result.JavaScriptFiles)
	fmt.Fprintf(&b, "JavaScript routes observed: %d\n", o.result.Routes)
	fmt.Fprintf(&b, "JavaScript methods observed: %d\n", o.result.Methods)
	fmt.Fprintf(&b, "Crawl errors: %d\n", o.crawl.Errors)
	fmt.Fprintf(&b, "Script errors: %d\n", o.crawl.ScriptErrors)
	if o.crawl.Truncated {
		b.WriteString("Max pages reached: yes\n")
	}
	if o.crawl.ScriptsCapped {
		b.WriteString("Script cap reached: yes\n")
	}
	fmt.Fprintf(&b, "Findings: %d\n", len(o.findings))

	if o.idor.Ran {
		fmt.Fprintf(&b, "IDOR comparisons: %d\n", o.idor.Comparisons)
		fmt.Fprintf(&b, "Authentication: identity-a=%s | identity-b=%s\n", o.idor.StateA, o.idor.StateB)
		if o.idor.StateA != auth.StateAuthenticated || o.idor.StateB != auth.StateAuthenticated {
			b.WriteString("IDOR note: authentication could not be established for at least one identity.\n")
		}
	}
	if o.redirect.Ran {
		fmt.Fprintf(&b, "Redirect checks performed: %d\n", o.redirect.Probes)
		fmt.Fprintf(&b, "Redirect checks validated: %d\n", o.redirect.Validated)
		fmt.Fprintf(&b, "Redirect checks inconclusive: %d\n", o.redirect.Inconclusive)
		if o.redirect.Failed > 0 {
			fmt.Fprintf(&b, "Redirect checks failed: %d\n", o.redirect.Failed)
		}
		if o.redirect.SkippedBudget > 0 {
			fmt.Fprintf(&b, "Redirect checks skipped (budget): %d\n", o.redirect.SkippedBudget)
		}
		fmt.Fprintf(&b, "Redirect budget exhausted: %t\n", o.redirect.BudgetExhausted)
	}

	b.WriteString("\n")
	writeEndpointSectionAtWidth(&b, o.view, redact.URLOrigin(o.cfg.Target), o.width)

	if len(o.findings) == 0 {
		b.WriteString("No findings match the filter criteria.\n")
	} else {
		b.WriteString("FINDING SUMMARY\n")
		b.WriteString("---------------\n")
		for _, finding := range redactFindingURLs(o.findings) {
			fullPII := ""
			if o.showPII && finding.Module == "pii" {
				fullPII = piiUnmaskedValue(finding, o.observations)
			}
			writeFindingWithPII(&b, finding, o.colors, fullPII)
		}
	}

	b.WriteString("\n")
	b.WriteString(analysisStatusLine(o))
	b.WriteString("\n")

	_, err := io.Copy(w, &b)
	return err
}

func writeFinding(b *bytes.Buffer, finding findings.Finding, colors terminal.ColorMap) {
	writeFindingWithPII(b, finding, colors, "")
}

// writeFindingWithPII renders a finding. fullPII is non-empty only when the
// operator enabled --show-pii; it is printed once here and never stored in the
// finding, a report, or a log.
func writeFindingWithPII(b *bytes.Buffer, finding findings.Finding, colors terminal.ColorMap, fullPII string) {
	// Title, parameter names, and evidence can contain target-controlled text.
	// Sanitize every displayed field so control characters cannot forge
	// terminal lines or inject ANSI sequences.
	text := findings.SanitizeDisplay
	fmt.Fprintf(b, "[!] %s\n", text(finding.Title))
	fmt.Fprintf(b, "    Module: %s\n", text(finding.Module))
	fmt.Fprintf(b, "    URL: %s\n", text(findings.SafeURL(finding.URL)))
	fmt.Fprintf(b, "    Method: %s\n", text(string(finding.Method)))
	if finding.Parameter != "" {
		fmt.Fprintf(b, "    Parameter: %s\n", text(finding.Parameter))
	}
	fmt.Fprintf(b, "    Status: %s\n", colors.Status(text(string(finding.Status))))
	fmt.Fprintf(b, "    Severity: %s\n", colors.Severity(text(string(finding.Severity))))
	fmt.Fprintf(b, "    Confidence: %s\n", colors.Confidence(text(string(finding.Confidence))))
	if finding.Evidence.Summary != "" {
		fmt.Fprintf(b, "    Evidence: %s\n", text(finding.Evidence.Summary))
	}
	if finding.Evidence.Location != "" {
		fmt.Fprintf(b, "    Location: %s\n", text(finding.Evidence.Location))
	}
	if len(finding.Evidence.Details) > 0 {
		keys := make([]string, 0, len(finding.Evidence.Details))
		for key := range finding.Evidence.Details {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		seenValues := make(map[string]struct{}, len(keys))
		for _, key := range keys {
			value := finding.Evidence.Details[key]
			if strings.TrimSpace(value) == "" {
				continue
			}
			// F7b: only the first Detail by sorted key is printed when several
			// keys share a value. Reports keep every field.
			if _, exists := seenValues[value]; exists {
				continue
			}
			seenValues[value] = struct{}{}
			// F7: the terminal already shows URL, Location and the observed
			// summary. Repeating them as Detail lines is noise; reports keep
			// every field. Evidence.Observed is stored as the summary and as
			// the "observed" detail by findings.BuildEvidence.
			if value == finding.URL ||
				value == findings.SafeURL(finding.URL) ||
				value == finding.Evidence.Location ||
				value == finding.Evidence.Summary ||
				value == finding.Evidence.Details["observed"] {
				continue
			}
			fmt.Fprintf(b, "    Detail[%s]: %s\n", text(key), text(value))
		}
	}
	// The masked Detail[sample] above is always kept for consistency with
	// reports. This extra line is the only place an unmasked PII value is
	// printed, and only when the operator explicitly enabled --show-pii.
	if fullPII != "" {
		fmt.Fprintf(b, "    Detail[unmasked_value]: %s\n", text(fullPII))
	}
	if finding.Remediation != "" {
		fmt.Fprintf(b, "    Remediation: %s\n", text(finding.Remediation))
	}
}

// piiUnmaskedValue re-detects the raw value for a PII finding from an
// already-fetched observation. It is called only for the explicit --show-pii
// terminal path. The value is returned to the caller, printed once, and never
// retained in the finding or any report.
func piiUnmaskedValue(finding findings.Finding, observations []observation.Response) string {
	if finding.Module != "pii" || len(observations) == 0 {
		return ""
	}
	details := finding.Evidence.Details
	sample := details["sample"]
	if sample == "" {
		return ""
	}
	category := pii.Category(details["category"])
	context := details["context"]
	line := locationLine(finding.Evidence.Location)
	for _, obs := range observations {
		if findings.SafeURL(obs.URL) != finding.URL {
			continue
		}
		for _, unmasked := range pii.UnmaskedMatches(obs.Body, obs.URL) {
			match := unmasked.Match
			if match.Category != category || match.Sample != sample || match.Context != context {
				continue
			}
			if line > 0 && match.Line != line {
				continue
			}
			value := strings.TrimSpace(unmasked.Value)
			if value == "" {
				continue
			}
			return value
		}
	}
	return ""
}

// locationLine extracts the trailing line number from a PII evidence location
// such as "response body at https://example.test/:3". It returns 0 when the
// location has no usable line suffix.
func locationLine(location string) int {
	idx := strings.LastIndex(location, ":")
	if idx < 0 {
		return 0
	}
	n, err := strconv.Atoi(location[idx+1:])
	if err != nil || n < 1 {
		return 0
	}
	return n
}

func analysisStatusLine(o scanOutcome) string {
	if o.cfg.Mode == core.ModePassive {
		return "Analysis: passive M3 analyzers only"
	}
	if o.idor.Ran && o.redirect.Ran {
		return "Analysis: passive analyzers plus controlled IDOR comparison and redirect marker probes; no payloads or state changes."
	}
	if o.idor.Ran {
		return "Analysis: passive analyzers plus controlled IDOR comparison; no payloads or state changes."
	}
	if o.redirect.Ran {
		return "Analysis: passive analyzers plus controlled redirect marker probes; no payloads or state changes."
	}
	return "Analysis: active mode requested; no active checks executed; passive analyzers only"
}

func scopeKind(cfg config.Config) string {
	if cfg.ScopePath == "" {
		return "implicit"
	}
	return "explicit"
}

func formatRate(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}

// writeReport writes the selected structured report from the same outcome the
// terminal summary used. It is intentionally only reachable from a real crawl:
// the injectable test seam produces synthetic crawl statistics and must not
// create report artifacts.
func writeReport(o scanOutcome, version string) error {
	crawlStats := crawlReportStats(o)
	endpointStats := endpointReportStats(o.snapshot)
	findingStats := reportFindingStats(o.findings)
	authSummary := reportAuthSummary(o.idor)
	limitations := scanLimitations(o)
	timestamp := time.Now().UTC()
	inventory := buildEndpointInventory(o.view, o.result.ExternalHosts)

	switch strings.ToLower(filepath.Ext(o.cfg.OutputPath)) {
	case ".json":
		report := reporting.NewJSONReport().
			SetVersion(version).
			SetTarget(redact.URLOrigin(o.cfg.Target)).
			SetTimestamp(timestamp).
			SetMode(string(o.cfg.Mode)).
			SetCrawlStats(crawlStats).
			SetEndpointStats(endpointStats).
			SetAuthSummary(authSummary).
			SetFindingStats(findingStats).
			SetFindings(redactFindingURLs(o.findings)).
			SetLimitations(limitations).
			SetEndpointInventory(inventory)
		report.Scope = scopeKind(o.cfg)
		report.Modules = append([]string(nil), o.modules...)
		report.Depth = o.cfg.Depth
		report.Threads = o.cfg.Threads
		report.Timeout = o.cfg.Timeout.String()
		report.Rate = o.cfg.Rate
		report.MaxPages = o.cfg.MaxPages
		return report.WriteToFile(o.cfg.OutputPath)
	case ".html":
		report := reporting.NewHTMLReport().
			SetVersion(version).
			SetTarget(redact.URLOrigin(o.cfg.Target)).
			SetTimestamp(timestamp).
			SetMode(string(o.cfg.Mode)).
			SetCrawlStats(crawlStats).
			SetEndpointStats(endpointStats).
			SetAuthSummary(authSummary).
			SetFindingStats(findingStats).
			SetFindings(redactFindingURLs(o.findings)).
			SetLimitations(limitations).
			SetEndpointInventory(inventory)
		report.Scope = scopeKind(o.cfg)
		report.Modules = append([]string(nil), o.modules...)
		report.Depth = o.cfg.Depth
		report.Threads = o.cfg.Threads
		report.Timeout = o.cfg.Timeout.String()
		report.Rate = o.cfg.Rate
		report.MaxPages = o.cfg.MaxPages
		return report.WriteToFile(o.cfg.OutputPath)
	case ".txt":
		report := reporting.NewTXTReport().
			SetVersion(version).
			SetTarget(redact.URLOrigin(o.cfg.Target)).
			SetTimestamp(timestamp).
			SetMode(string(o.cfg.Mode)).
			SetCrawlStats(crawlStats).
			SetEndpointStats(endpointStats).
			SetAuthSummary(authSummary).
			SetFindingStats(findingStats).
			SetFindings(redactFindingURLs(o.findings)).
			SetLimitations(limitations).
			SetEndpointInventory(inventory).
			SetScopeSummary(scopeKind(o.cfg))
		return report.WriteToFile(o.cfg.OutputPath)
	default:
		return fmt.Errorf("unsupported report format")
	}
}

func crawlReportStats(o scanOutcome) map[string]int {
	return map[string]int{
		"pages":         o.crawl.Pages,
		"endpoints":     o.crawl.Endpoints,
		"forms":         o.result.Forms,
		"js":            o.result.JavaScriptFiles,
		"routes":        o.result.Routes,
		"methods":       o.result.Methods,
		"errors":        o.crawl.Errors,
		"script_errors": o.crawl.ScriptErrors,
	}
}

func endpointReportStats(snapshot endpoint.Snapshot) map[string]int {
	stats := make(map[string]int)
	for _, item := range snapshot.All() {
		stats[string(item.Method)]++
	}
	return stats
}

func reportFindingStats(items []findings.Finding) *reporting.FindingStats {
	stats := &reporting.FindingStats{
		StatusCounts:     make(map[string]int),
		SeverityCounts:   make(map[string]int),
		ConfidenceCounts: make(map[string]int),
	}
	for _, finding := range items {
		stats.StatusCounts[string(finding.Status)]++
		stats.SeverityCounts[string(finding.Severity)]++
		stats.ConfidenceCounts[string(finding.Confidence)]++
	}
	return stats
}

// redactFindingURLs strips query and fragment values before presentation.
// Analyzers already use findings.SafeURL, but output is the final boundary and
// must not rely on every future analyzer doing the right thing.
func redactFindingURLs(items []findings.Finding) []findings.Finding {
	out := make([]findings.Finding, len(items))
	copy(out, items)
	for i := range out {
		out[i].URL = findings.SafeURL(out[i].URL)
	}
	return out
}

func reportAuthSummary(summary idorSummary) string {
	if !summary.Ran {
		return "Not run."
	}
	return fmt.Sprintf("IDOR comparisons: %d\nidentity-a=%s | identity-b=%s",
		summary.Comparisons, summary.StateA, summary.StateB)
}

func scanLimitations(o scanOutcome) string {
	if o.cfg.Mode == core.ModeActive {
		if o.idor.Ran && o.redirect.Ran {
			return "Active mode is limited to the explicit IDOR comparison and controlled redirect marker probes; no payloads, form submission, JavaScript execution, or state-changing requests. Findings remain indicators unless a controlled check established them, and require human review."
		}
		if o.idor.Ran {
			return "Active mode is limited to the explicit IDOR gate; no payloads, form submission, JavaScript execution, or state-changing requests. Findings remain indicators and require human review."
		}
		if o.redirect.Ran {
			return "Active mode is limited to controlled redirect marker probes; no payloads, form submission, JavaScript execution, or state-changing requests. Findings remain indicators unless a controlled check established them, and require human review."
		}
		return "Active mode was requested but no active checks ran; passive analysis only, with no payloads, form submission, active validation, or JavaScript execution. Findings remain indicators and require human review."
	}
	return "Passive analysis only; no payloads, form submission, active validation, or JavaScript execution. Findings remain indicators and require human review."
}
