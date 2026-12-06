package reporting

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

// maxReportEndpointRows bounds how many inventory rows a report may carry.
// Above it the report keeps the first rows, sets Truncated, and records the
// complete row count in TotalRows.
const maxReportEndpointRows = 10000

// EndpointInventory is the report-side endpoint inventory. It is deliberately
// defined in this package so reporting never imports internal/analysis. The CLI
// maps one analysis.EndpointView into this type once per scan.
type EndpointInventory struct {
	Format        int                      `json:"format"`
	Summary       EndpointInventorySummary `json:"summary"`
	Rows          []EndpointInventoryRow   `json:"rows"`
	ExternalHosts []string                 `json:"external_hosts"`
	Truncated     bool                     `json:"truncated"`
	TotalRows     int                      `json:"total_rows"`
}

// EndpointInventorySummary carries the same counters the terminal inventory
// prints. Every value is supplied from the single EndpointView for the scan.
type EndpointInventorySummary struct {
	Endpoints             int `json:"endpoints"`
	Pages                 int `json:"pages"`
	Forms                 int `json:"forms"`
	JSDerived             int `json:"js_derived"`
	ClientRoutes          int `json:"client_routes"`
	WebSockets            int `json:"websockets"`
	PartialRoutes         int `json:"partial_routes"`
	QueryParamNames       int `json:"query_param_names"`
	Leads                 int `json:"leads"`
	ExternalReferences    int `json:"external_references"`
	VendorSkipped         int `json:"vendor_skipped"`
	StaticAssetsNotListed int `json:"static_assets_not_listed"`
	UnattachedFindings    int `json:"unattached_findings"`
}

// EndpointInventoryRow is one full endpoint row. Values are not truncated and
// the endpoint keeps its origin; query values are already removed upstream.
type EndpointInventoryRow struct {
	Method           string                     `json:"method"`
	MethodProvenance string                     `json:"method_provenance"`
	Kind             string                     `json:"kind"`
	Inferred         bool                       `json:"inferred"`
	Endpoint         string                     `json:"endpoint"`
	Sources          []EndpointInventorySource  `json:"sources"`
	ParamNames       []string                   `json:"parameters"`
	Leads            []EndpointInventoryLead    `json:"leads"`
	Findings         []EndpointInventoryFinding `json:"findings"`
}

// EndpointInventorySource is one full source reference.
type EndpointInventorySource struct {
	Type   string `json:"type"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Inline bool   `json:"inline"`
}

// EndpointInventoryLead is an investigation lead, not a finding.
type EndpointInventoryLead struct {
	Category string `json:"category"`
	Basis    string `json:"basis"`
	Name     string `json:"name"`
	Reason   string `json:"reason"`
}

// EndpointInventoryFinding correlates a row to a finding by identifier.
type EndpointInventoryFinding struct {
	ID     string `json:"id"`
	Module string `json:"module"`
}

// capEndpointInventory returns a deep-enough copy capped at limit rows. A
// non-positive limit uses maxReportEndpointRows. TotalRows always describes the
// uncapped inventory.
func capEndpointInventory(inv EndpointInventory, limit int) EndpointInventory {
	out := cloneEndpointInventory(inv)
	out.Format = 1
	out.TotalRows = len(out.Rows)
	if limit <= 0 {
		limit = maxReportEndpointRows
	}
	if len(out.Rows) > limit {
		out.Rows = out.Rows[:limit]
		out.Truncated = true
	} else {
		out.Truncated = false
	}
	return out
}

func cloneEndpointInventory(inv EndpointInventory) EndpointInventory {
	out := inv
	out.ExternalHosts = append([]string{}, inv.ExternalHosts...)
	if inv.Rows == nil {
		out.Rows = nil
		return out
	}
	out.Rows = make([]EndpointInventoryRow, len(inv.Rows))
	for i, row := range inv.Rows {
		out.Rows[i] = row
		// Use empty literals so JSON emits [] rather than null for a present
		// but empty list; the section schema keeps every list an array.
		out.Rows[i].Sources = append([]EndpointInventorySource{}, row.Sources...)
		out.Rows[i].ParamNames = append([]string{}, row.ParamNames...)
		out.Rows[i].Leads = append([]EndpointInventoryLead{}, row.Leads...)
		out.Rows[i].Findings = append([]EndpointInventoryFinding{}, row.Findings...)
	}
	return out
}

// sanitizeEndpointInventory sanitizes a deep copy. It never mutates the
// inventory held by the report, so repeated writes are deterministic.
func sanitizeEndpointInventory(inv *EndpointInventory) *EndpointInventory {
	if inv == nil {
		return nil
	}
	out := cloneEndpointInventory(*inv)
	out.ExternalHosts = reportStrings(out.ExternalHosts)
	for i := range out.Rows {
		row := &out.Rows[i]
		row.Method = reportText(row.Method)
		row.MethodProvenance = reportText(row.MethodProvenance)
		row.Kind = reportText(row.Kind)
		row.Endpoint = reportText(row.Endpoint)
		row.ParamNames = reportStrings(row.ParamNames)
		for j := range row.Sources {
			row.Sources[j].Type = reportText(row.Sources[j].Type)
			row.Sources[j].File = reportText(row.Sources[j].File)
		}
		for j := range row.Leads {
			row.Leads[j].Category = reportText(row.Leads[j].Category)
			row.Leads[j].Basis = reportText(row.Leads[j].Basis)
			row.Leads[j].Name = reportText(row.Leads[j].Name)
			row.Leads[j].Reason = reportText(row.Leads[j].Reason)
		}
		for j := range row.Findings {
			row.Findings[j].ID = reportText(row.Findings[j].ID)
			row.Findings[j].Module = reportText(row.Findings[j].Module)
		}
	}
	return &out
}

func inventorySummaryRows(s EndpointInventorySummary) []struct {
	Label string
	Count int
} {
	return []struct {
		Label string
		Count int
	}{
		{"Endpoints", s.Endpoints},
		{"Pages", s.Pages},
		{"Forms", s.Forms},
		{"JS-derived", s.JSDerived},
		{"Client routes", s.ClientRoutes},
		{"WebSockets", s.WebSockets},
		{"Partial routes", s.PartialRoutes},
		{"Query parameter names", s.QueryParamNames},
		{"Leads", s.Leads},
		{"External references", s.ExternalReferences},
		{"Vendor files skipped", s.VendorSkipped},
		{"Static assets not listed", s.StaticAssetsNotListed},
		{"Unattached findings", s.UnattachedFindings},
	}
}

func inventorySourceLine(source EndpointInventorySource) string {
	line := ""
	if source.Line > 0 {
		line = ":" + strconv.Itoa(source.Line)
	}
	kind := reportText(source.Type)
	if kind == "" {
		kind = "unknown"
	}
	if source.Inline {
		return "inline " + reportText(source.File) + line
	}
	return kind + " " + reportText(source.File) + line
}

func inventoryLeadLine(lead EndpointInventoryLead) string {
	label := reportText(lead.Category)
	if lead.Basis != "" {
		label += " [" + reportText(lead.Basis) + "]"
	}
	if lead.Name != "" {
		label += " " + reportText(lead.Name)
	}
	if lead.Reason != "" {
		label += ": " + reportText(lead.Reason)
	}
	return label
}

func inventoryFindingLine(finding EndpointInventoryFinding) string {
	label := reportText(finding.ID)
	if finding.Module != "" {
		label += " (" + reportText(finding.Module) + ")"
	}
	return label
}

// writeEndpointInventoryTXT renders the plain-text inventory section. Every
// dynamic value is sanitized through reportText.
func writeEndpointInventoryTXT(buf *bytes.Buffer, inv *EndpointInventory) {
	if inv == nil {
		return
	}
	buf.WriteString("ENDPOINT INVENTORY\n")
	buf.WriteString("------------------\n")
	summary := inv.Summary
	fmt.Fprintf(buf, "Endpoints: %d | Pages: %d | Forms: %d | JS-derived: %d\n",
		summary.Endpoints, summary.Pages, summary.Forms, summary.JSDerived)
	fmt.Fprintf(buf, "Client routes: %d | WebSockets: %d | Partial routes: %d\n",
		summary.ClientRoutes, summary.WebSockets, summary.PartialRoutes)
	fmt.Fprintf(buf, "Query parameter names: %d | Leads: %d | External references: %d\n",
		summary.QueryParamNames, summary.Leads, summary.ExternalReferences)
	fmt.Fprintf(buf, "Vendor files skipped: %d | Static assets not listed: %d | Unattached findings: %d\n",
		summary.VendorSkipped, summary.StaticAssetsNotListed, summary.UnattachedFindings)
	hosts := "(none)"
	if len(inv.ExternalHosts) > 0 {
		hosts = strings.Join(reportStrings(inv.ExternalHosts), ", ")
	}
	fmt.Fprintf(buf, "External hosts: %s\n", hosts)
	truncated := "no"
	if inv.Truncated {
		truncated = "yes"
	}
	fmt.Fprintf(buf, "Truncated: %s | Total rows: %d\n\n", truncated, inv.TotalRows)

	for i, row := range inv.Rows {
		fmt.Fprintf(buf, "[%d] %s %s\n", i+1, reportText(row.Method), reportText(row.Endpoint))
		inferred := "no"
		if row.Inferred {
			inferred = "yes"
		}
		fmt.Fprintf(buf, "    provenance=%s kind=%s inferred=%s\n",
			reportText(row.MethodProvenance), reportText(row.Kind), inferred)
		if len(row.Sources) == 0 {
			buf.WriteString("    sources: (none)\n")
		} else {
			buf.WriteString("    sources:\n")
			for _, source := range row.Sources {
				fmt.Fprintf(buf, "      %s\n", inventorySourceLine(source))
			}
		}
		params := "(none)"
		if len(row.ParamNames) > 0 {
			params = strings.Join(reportStrings(row.ParamNames), ", ")
		}
		fmt.Fprintf(buf, "    parameters: %s\n", params)
		if len(row.Leads) == 0 {
			buf.WriteString("    investigation leads (not findings): (none)\n")
		} else {
			buf.WriteString("    investigation leads (not findings):\n")
			for _, lead := range row.Leads {
				fmt.Fprintf(buf, "      %s\n", inventoryLeadLine(lead))
			}
		}
		if len(row.Findings) == 0 {
			buf.WriteString("    findings: (none)\n")
		} else {
			buf.WriteString("    findings:\n")
			for _, finding := range row.Findings {
				fmt.Fprintf(buf, "      %s\n", inventoryFindingLine(finding))
			}
		}
		buf.WriteString("\n")
	}

	buf.WriteString("Legend: GET (default) = method inferred from a JavaScript call; ? = method unknown; route = client-side route; WS = WebSocket.\n")
	buf.WriteString("Inventory rows are observations and investigation leads; they are not findings.\n")
	buf.WriteString("\n")
}

// writeEndpointInventoryHTML renders the HTML inventory section. It uses the
// existing safeHTML helper for every dynamic value and never emits links or
// scripts, so target-controlled text cannot become markup or a resource load.
func writeEndpointInventoryHTML(buf *bytes.Buffer, inv *EndpointInventory) {
	if inv == nil {
		return
	}
	buf.WriteString("<div class=\"section\">\n")
	buf.WriteString("<h2>Endpoint inventory</h2>\n")
	buf.WriteString("<p>Inventory rows are observations and investigation leads; they are not findings.</p>\n")

	buf.WriteString("<table class=\"table\">\n")
	buf.WriteString("<thead><tr><th>Metric</th><th>Count</th></tr></thead>\n")
	buf.WriteString("<tbody>\n")
	for _, row := range inventorySummaryRows(inv.Summary) {
		buf.WriteString("<tr><td>" + safeHTML(row.Label) + "</td><td>" + strconv.Itoa(row.Count) + "</td></tr>\n")
	}
	buf.WriteString("</tbody>\n")
	buf.WriteString("</table>\n")

	buf.WriteString("<p><strong>External hosts:</strong> ")
	if len(inv.ExternalHosts) == 0 {
		buf.WriteString("(none)")
	} else {
		escaped := make([]string, len(inv.ExternalHosts))
		for i, host := range inv.ExternalHosts {
			escaped[i] = safeHTML(host)
		}
		buf.WriteString(strings.Join(escaped, ", "))
	}
	buf.WriteString("</p>\n")
	truncated := "no"
	if inv.Truncated {
		truncated = "yes"
	}
	buf.WriteString("<p><strong>Truncated:</strong> " + truncated + " | <strong>Total rows:</strong> " + strconv.Itoa(inv.TotalRows) + "</p>\n")

	buf.WriteString("<div style=\"overflow-x: auto;\">\n")
	buf.WriteString("<table class=\"table\">\n")
	buf.WriteString("<thead>\n<tr>\n")
	buf.WriteString("<th>METHOD</th>\n")
	buf.WriteString("<th>ENDPOINT</th>\n")
	buf.WriteString("<th>SOURCES</th>\n")
	buf.WriteString("<th>PARAMETERS</th>\n")
	buf.WriteString("<th>INVESTIGATION LEADS (not findings)</th>\n")
	buf.WriteString("<th>FINDINGS</th>\n")
	buf.WriteString("</tr>\n</thead>\n")
	buf.WriteString("<tbody>\n")
	for _, row := range inv.Rows {
		buf.WriteString("<tr>\n")
		buf.WriteString("<td>" + safeHTML(row.Method) + "</td>\n")
		buf.WriteString("<td>" + safeHTML(row.Endpoint) + "</td>\n")
		buf.WriteString("<td>")
		if len(row.Sources) == 0 {
			buf.WriteString("-")
		} else {
			for i, source := range row.Sources {
				if i > 0 {
					buf.WriteString("<br>")
				}
				buf.WriteString(safeHTML(inventorySourceLine(source)))
			}
		}
		buf.WriteString("</td>\n")
		buf.WriteString("<td>")
		if len(row.ParamNames) == 0 {
			buf.WriteString("-")
		} else {
			for i, name := range row.ParamNames {
				if i > 0 {
					buf.WriteString(", ")
				}
				buf.WriteString(safeHTML(name))
			}
		}
		buf.WriteString("</td>\n")
		buf.WriteString("<td>")
		if len(row.Leads) == 0 {
			buf.WriteString("-")
		} else {
			buf.WriteString("<ul style=\"margin: 0; padding-left: 18px; color: #8a6d3b;\">")
			for _, lead := range row.Leads {
				buf.WriteString("<li>" + safeHTML(inventoryLeadLine(lead)) + "</li>")
			}
			buf.WriteString("</ul>")
		}
		buf.WriteString("</td>\n")
		buf.WriteString("<td>")
		if len(row.Findings) == 0 {
			buf.WriteString("-")
		} else {
			buf.WriteString("<ul style=\"margin: 0; padding-left: 18px; color: #a94442;\">")
			for _, finding := range row.Findings {
				buf.WriteString("<li>" + safeHTML(inventoryFindingLine(finding)) + "</li>")
			}
			buf.WriteString("</ul>")
		}
		buf.WriteString("</td>\n")
		buf.WriteString("</tr>\n")
	}
	buf.WriteString("</tbody>\n")
	buf.WriteString("</table>\n")
	buf.WriteString("</div>\n")

	buf.WriteString("<p style=\"font-size: 90%; color: #555;\">Legend: GET (default) = method inferred from a JavaScript call; ? = method unknown; route = client-side route; WS = WebSocket.</p>\n")
	buf.WriteString("</div>\n")
}

// writeEndpointInventoryTXT is called by TXTReport.Write; the HTML and JSON
// writers call their own renderers so each sink owns its escaping.
