package cli

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vishalmani-11/EndEye/internal/analysis"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
)

// maxEndpointRows bounds terminal inventory rows. The full inventory is still
// counted; only the listing is capped.
const maxEndpointRows = 50

// Endpoint table layout thresholds and column caps. COLUMNS=110 is the
// smallest table width; below it the two-line compact layout is used.
const (
	endpointTableMinWidth = 110
	endpointColumnWidth   = 40
	sourceColumnWidth     = 32
	paramsColumnWidth     = 14
	leadsColumnWidth      = 34
	findingsColumnWidth   = 12
)

// writeEndpointSection renders the derived endpoint inventory. Every
// target-controlled string goes through findings.SanitizeDisplay. The section
// is deliberately plain: no module-to-severity mapping exists, so finding
// counts must not borrow a color meaning that does not apply.
func writeEndpointSection(b *bytes.Buffer, view analysis.EndpointView, targetOrigin string) {
	writeEndpointSectionAtWidth(b, view, targetOrigin, bannerWidth(os.Getenv("COLUMNS")))
}

func writeEndpointSectionAtWidth(b *bytes.Buffer, view analysis.EndpointView, targetOrigin string, width int) {
	if width <= 0 {
		width = defaultBannerWidth
	}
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

	if width >= endpointTableMinWidth {
		writeEndpointTable(b, rows, targetOrigin, text)
	} else {
		writeEndpointCompact(b, rows, targetOrigin, text)
	}
	if more > 0 {
		fmt.Fprintf(b, "%d more endpoints not shown\n", more)
	}
	b.WriteString("Legend: GET (default) = method inferred from a JavaScript call; ? = method unknown; route = client-side route; WS = WebSocket.\n\n")
}

func writeEndpointTable(b *bytes.Buffer, rows []analysis.EndpointRow, targetOrigin string, text func(string) string) {
	headers := [6]string{"METHOD", "ENDPOINT", "SOURCE", "PARAMS", "LEADS", "FINDINGS"}
	maxWidths := [6]int{0, endpointColumnWidth, sourceColumnWidth, paramsColumnWidth, leadsColumnWidth, findingsColumnWidth}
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
		cell := endpointRowCells(row, targetOrigin, text)
		for i := range cell {
			if maxWidths[i] > 0 {
				cell[i] = truncateRunes(cell[i], maxWidths[i])
			}
			if width := utf8.RuneCountInString(cell[i]); width > widths[i] {
				widths[i] = width
			}
		}
		cells = append(cells, cell)
	}

	fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s\n",
		padDisplay(headers[0], widths[0]), padDisplay(headers[1], widths[1]),
		padDisplay(headers[2], widths[2]), padDisplay(headers[3], widths[3]),
		padDisplay(headers[4], widths[4]), headers[5])
	for _, cell := range cells {
		fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s\n",
			padDisplay(cell[0], widths[0]), padDisplay(cell[1], widths[1]),
			padDisplay(cell[2], widths[2]), padDisplay(cell[3], widths[3]),
			padDisplay(cell[4], widths[4]), cell[5])
	}
}

func padDisplay(value string, width int) string {
	if n := utf8.RuneCountInString(value); n < width {
		return value + strings.Repeat(" ", width-n)
	}
	return value
}

func writeEndpointCompact(b *bytes.Buffer, rows []analysis.EndpointRow, targetOrigin string, text func(string) string) {
	for _, row := range rows {
		cell := endpointRowCells(row, targetOrigin, text)
		endpoint := truncateRunes(cell[1], endpointColumnWidth)
		method := strings.TrimRight(cell[0]+" "+endpoint, " ")
		b.WriteString(method + "\n")

		parts := make([]string, 0, 4)
		if value := truncateRunes(cell[2], sourceColumnWidth); hasDisplayValue(value) {
			parts = append(parts, "src "+value)
		}
		if value := truncateRunes(cell[3], paramsColumnWidth); hasDisplayValue(value) {
			parts = append(parts, "params "+value)
		}
		if value := truncateRunes(cell[4], leadsColumnWidth); hasDisplayValue(value) {
			parts = append(parts, "leads "+value)
		}
		if value := truncateRunes(cell[5], findingsColumnWidth); hasDisplayValue(value) {
			parts = append(parts, "findings "+value)
		}
		if len(parts) > 0 {
			b.WriteString("  " + strings.Join(parts, "  ") + "\n")
		}
	}
}

func endpointRowCells(row analysis.EndpointRow, targetOrigin string, text func(string) string) [6]string {
	return [6]string{
		text(row.Method),
		trimEndpointOrigin(text(row.Endpoint), targetOrigin),
		sourceCell(row.Sources, targetOrigin, text),
		paramsCell(row.ParamNames, text),
		leadsCell(row.Leads, text),
		findingsCell(row.Findings, text),
	}
}

func sourceCell(sources []string, targetOrigin string, text func(string) string) string {
	if len(sources) == 0 {
		return "-"
	}
	parts := make([]string, len(sources))
	for i, source := range sources {
		parts[i] = trimSourceOrigin(text(source), targetOrigin)
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return parts[0] + " (" + strings.Join(parts[1:], ", ") + ")"
}

func paramsCell(names []string, text func(string) string) string {
	parts := make([]string, 0, len(names))
	for _, name := range names {
		if value := text(name); value != "" {
			parts = append(parts, value)
		}
	}
	return strings.Join(parts, ",")
}

func leadsCell(leads []endpoint.Lead, text func(string) string) string {
	if len(leads) == 0 {
		return "-"
	}
	groups := make(map[string]map[string]struct{}, len(leads))
	for _, lead := range leads {
		category := strings.TrimSuffix(text(string(lead.Category)), "-candidate")
		if category == "" {
			continue
		}
		if groups[category] == nil {
			groups[category] = make(map[string]struct{})
		}
		if name := text(lead.Name); name != "" {
			groups[category][name] = struct{}{}
		}
	}
	if len(groups) == 0 {
		return "-"
	}
	categories := make([]string, 0, len(groups))
	for category := range groups {
		categories = append(categories, category)
	}
	sort.Strings(categories)
	parts := make([]string, 0, len(categories))
	for _, category := range categories {
		names := make([]string, 0, len(groups[category]))
		for name := range groups[category] {
			names = append(names, name)
		}
		sort.Strings(names)
		switch {
		case len(names) == 0:
			parts = append(parts, category)
		case len(names) <= 3:
			parts = append(parts, category+"("+strings.Join(names, ",")+")")
		default:
			parts = append(parts, category+"("+strings.Join(names[:3], ",")+",+"+strconv.Itoa(len(names)-3)+")")
		}
	}
	return strings.Join(parts, " ")
}

func findingsCell(counts map[string]int, text func(string) string) string {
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
		name := text(module)
		if name == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s:%d", name, counts[module]))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

func trimEndpointOrigin(display, targetOrigin string) string {
	if display == "" {
		return display
	}
	rest, ok := trimOriginPrefix(display, targetOrigin)
	if !ok {
		return display
	}
	return originRestPath(rest)
}

func trimSourceOrigin(source, targetOrigin string) string {
	if source == "" || strings.HasPrefix(source, "inline:") || strings.HasPrefix(source, "+") {
		return source
	}
	start := sourceURLStart(source)
	if start < 0 {
		return source
	}
	rest, ok := trimOriginPrefix(source[start:], targetOrigin)
	if !ok {
		return source
	}
	return source[:start] + originRestPath(rest)
}

// trimOriginPrefix compares the canonical origin at the start of value. It
// returns the remainder only when the origin is a complete scheme+host+port
// and is followed by a path, query, or fragment boundary.
func trimOriginPrefix(value, targetOrigin string) (string, bool) {
	if targetOrigin == "" || targetOrigin == "[invalid-url]" || len(value) < len(targetOrigin) {
		return "", false
	}
	if !strings.EqualFold(value[:len(targetOrigin)], targetOrigin) {
		return "", false
	}
	rest := value[len(targetOrigin):]
	if rest != "" && rest[0] != '/' && rest[0] != '?' && rest[0] != '#' {
		return "", false
	}
	return rest, true
}

func originRestPath(rest string) string {
	if rest == "" {
		return "/"
	}
	if rest[0] == '?' || rest[0] == '#' {
		return "/" + rest
	}
	return rest
}

// sourceURLStart finds the absolute URL in a source display form such as
// "html:https://example.com/page:1" or "js:fetch:/app.js:2". Inline sources
// are handled by the caller and never reach this helper.
func sourceURLStart(source string) int {
	lower := strings.ToLower(source)
	start := -1
	for _, scheme := range []string{"http://", "https://"} {
		for offset := 0; offset < len(lower); {
			idx := strings.Index(lower[offset:], scheme)
			if idx < 0 {
				break
			}
			idx += offset
			if idx == 0 || source[idx-1] == ':' {
				if start < 0 || idx < start {
					start = idx
				}
				break
			}
			offset = idx + 1
		}
	}
	return start
}

func truncateRunes(value string, width int) string {
	if width <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= width {
		return value
	}
	if width <= 3 {
		return strings.Repeat(".", width)
	}
	return string(runes[:width-3]) + "..."
}

func hasDisplayValue(value string) bool {
	return value != "" && value != "-"
}
