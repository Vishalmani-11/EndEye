package cli

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"endeye/internal/analysis"
	"endeye/internal/endpoint"
	"endeye/internal/findings"
)

// maxEndpointRows bounds terminal inventory rows. The full inventory is still
// counted; only the listing is capped.
const maxEndpointRows = 50

// writeEndpointSection renders the derived endpoint inventory. Every
// target-controlled string goes through findings.SanitizeDisplay. The section
// is deliberately plain: no module-to-severity mapping exists, so finding
// counts must not borrow a color meaning that does not apply.
func writeEndpointSection(b *bytes.Buffer, view analysis.EndpointView) {
	text := findings.SanitizeDisplay

	b.WriteString("ENDPOINT INTELLIGENCE\n")
	b.WriteString(strings.Repeat("-", len("ENDPOINT INTELLIGENCE")) + "\n")

	summary := view.Summary
	fmt.Fprintf(b, "Endpoints: %d | Pages: %d | Forms: %d | JS-derived: %d\n",
		summary.TotalEndpoints, summary.Pages, summary.Forms, summary.JSDerived)
	fmt.Fprintf(b, "Client routes: %d | WebSockets: %d | Partial routes: %d\n",
		summary.ClientRoutes, summary.WebSockets, summary.PartialRoutes)
	fmt.Fprintf(b, "Query parameter names: %d | Leads: %d | External references: %d\n",
		summary.QueryParamNames, summary.Leads, summary.ExternalReferences)
	fmt.Fprintf(b, "Vendor files skipped: %d | Static assets not listed: %d | Unattached findings: %d\n",
		summary.VendorSkipped, summary.StaticAssetsNotListed, summary.UnattachedFindings)

	if len(view.Rows) == 0 {
		b.WriteString("No endpoints to list\n\n")
		return
	}

	rows := view.Rows
	more := 0
	if len(rows) > maxEndpointRows {
		more = len(rows) - maxEndpointRows
		rows = rows[:maxEndpointRows]
	}

	writeEndpointTable(b, rows, text)
	if more > 0 {
		fmt.Fprintf(b, "%d more endpoints not shown\n", more)
	}
	b.WriteString("Legend: GET (default) = method inferred from a JavaScript call; ? = method unknown; route = client-side route; WS = WebSocket.\n\n")
}

func writeEndpointTable(b *bytes.Buffer, rows []analysis.EndpointRow, text func(string) string) {
	headers := [6]string{"METHOD", "ENDPOINT", "SOURCE", "PARAMS", "LEADS", "FINDINGS"}
	widths := [6]int{
		utf8.RuneCountInString(headers[0]),
		utf8.RuneCountInString(headers[1]),
		utf8.RuneCountInString(headers[2]),
		utf8.RuneCountInString(headers[3]),
		utf8.RuneCountInString(headers[4]),
		utf8.RuneCountInString(headers[5]),
	}
	cells := make([][6]string, 0, len(rows))
	for _, row := range rows {
		cell := [6]string{
			text(row.Method),
			text(row.Endpoint),
			text(sourceCell(row.Sources)),
			text(strings.Join(row.ParamNames, ",")),
			text(leadsCell(row.Leads)),
			text(findingsCell(row.Findings)),
		}
		for i := range cell {
			if width := utf8.RuneCountInString(cell[i]); width > widths[i] {
				widths[i] = width
			}
		}
		cells = append(cells, cell)
	}

	fmt.Fprintf(b, "%-*s  %-*s  %-*s  %-*s  %-*s  %s\n",
		widths[0], headers[0], widths[1], headers[1], widths[2], headers[2],
		widths[3], headers[3], widths[4], headers[4], headers[5])
	for _, cell := range cells {
		fmt.Fprintf(b, "%-*s  %-*s  %-*s  %-*s  %-*s  %s\n",
			widths[0], cell[0], widths[1], cell[1], widths[2], cell[2],
			widths[3], cell[3], widths[4], cell[4], cell[5])
	}
}

func sourceCell(sources []string) string {
	if len(sources) == 0 {
		return "-"
	}
	if len(sources) == 1 {
		return sources[0]
	}
	return sources[0] + " (" + strings.Join(sources[1:], ", ") + ")"
}

func leadsCell(leads []endpoint.Lead) string {
	if len(leads) == 0 {
		return "-"
	}
	seen := make(map[string]struct{}, len(leads))
	parts := make([]string, 0, len(leads))
	for _, lead := range leads {
		part := string(lead.Category)
		if lead.Name != "" {
			part += "(" + lead.Name + ")"
		}
		if _, exists := seen[part]; exists {
			continue
		}
		seen[part] = struct{}{}
		parts = append(parts, part)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func findingsCell(counts map[string]int) string {
	if len(counts) == 0 {
		return "-"
	}
	modules := make([]string, 0, len(counts))
	for module := range counts {
		modules = append(modules, module)
	}
	sort.Strings(modules)
	parts := make([]string, 0, len(modules))
	for _, module := range modules {
		parts = append(parts, fmt.Sprintf("%s:%d", module, counts[module]))
	}
	return strings.Join(parts, ",")
}
