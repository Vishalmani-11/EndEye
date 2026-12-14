package cli

import (
	"net/url"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/analysis"
	"github.com/Vishalmani-11/EndEye/internal/reporting"
)

// buildEndpointInventory maps the single EndpointView used by the terminal into
// the report-side inventory. It copies full values: no terminal truncation and
// no origin trimming. Query values are already absent from the view.
func buildEndpointInventory(view analysis.EndpointView, externalHosts []string) *reporting.EndpointInventory {
	rows := make([]reporting.EndpointInventoryRow, 0, len(view.Rows))
	for _, row := range view.Rows {
		out := reporting.EndpointInventoryRow{
			Method:           row.Method,
			MethodProvenance: row.MethodProvenance,
			Kind:             row.Kind,
			Inferred:         row.Inferred,
			Endpoint:         row.Endpoint,
			Sources:          make([]reporting.EndpointInventorySource, 0, len(row.SourceRefs)),
			ParamNames:       append([]string{}, row.ParamNames...),
			Leads:            make([]reporting.EndpointInventoryLead, 0, len(row.Leads)),
			Findings:         make([]reporting.EndpointInventoryFinding, 0, len(row.FindingRefs)),
		}
		for _, source := range row.SourceRefs {
			out.Sources = append(out.Sources, reporting.EndpointInventorySource{
				Type:   string(source.Type),
				File:   source.File,
				Line:   source.Line,
				Inline: source.Inline,
			})
		}
		for _, lead := range row.Leads {
			out.Leads = append(out.Leads, reporting.EndpointInventoryLead{
				Category: string(lead.Category),
				Basis:    string(lead.Basis),
				Name:     lead.Name,
				Reason:   lead.Reason,
			})
		}
		for _, finding := range row.FindingRefs {
			out.Findings = append(out.Findings, reporting.EndpointInventoryFinding{
				ID:     finding.ID,
				Module: finding.Module,
			})
		}
		rows = append(rows, out)
	}

	hosts := make([]string, 0, len(externalHosts))
	for _, host := range externalHosts {
		hosts = append(hosts, externalHostOnly(host))
	}

	summary := view.Summary
	return &reporting.EndpointInventory{
		Format: 1,
		Summary: reporting.EndpointInventorySummary{
			Endpoints:             summary.TotalEndpoints,
			Pages:                 summary.Pages,
			Forms:                 summary.Forms,
			JSDerived:             summary.JSDerived,
			ClientRoutes:          summary.ClientRoutes,
			WebSockets:            summary.WebSockets,
			PartialRoutes:         summary.PartialRoutes,
			QueryParamNames:       summary.QueryParamNames,
			Leads:                 summary.Leads,
			ExternalReferences:    summary.ExternalReferences,
			VendorSkipped:         summary.VendorSkipped,
			StaticAssetsNotListed: summary.StaticAssetsNotListed,
			UnattachedFindings:    summary.UnattachedFindings,
		},
		Rows:          rows,
		ExternalHosts: hosts,
		TotalRows:     len(rows),
	}
}

// externalHostOnly enforces the report rule that external references are host
// names only. The analysis counter already stores hosts, but reports re-check
// the boundary so a future caller cannot leak a path or query.
func externalHostOnly(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" {
		return parsed.Hostname()
	}
	if index := strings.IndexAny(raw, "/?#"); index >= 0 {
		raw = raw[:index]
	}
	return raw
}
