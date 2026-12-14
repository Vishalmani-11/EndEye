package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/analysis"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

func TestBuildEndpointInventoryMapsFullView(t *testing.T) {
	view := analysis.EndpointView{
		Summary: analysis.EndpointSummary{
			TotalEndpoints:        2,
			Pages:                 1,
			Forms:                 0,
			JSDerived:             1,
			ClientRoutes:          1,
			WebSockets:            0,
			PartialRoutes:         1,
			QueryParamNames:       2,
			Leads:                 2,
			ExternalReferences:    1,
			VendorSkipped:         1,
			StaticAssetsNotListed: 0,
			UnattachedFindings:    0,
		},
		Rows: []analysis.EndpointRow{
			{
				Method:           "GET (default)",
				Endpoint:         "https://example.test/api/search?lang&q",
				Sources:          []string{"js:fetch:/app.js:6", "+1 more"},
				ParamNames:       []string{"lang", "q"},
				MethodProvenance: "default",
				Kind:             "api-call",
				Inferred:         true,
				SourceRefs: []endpoint.EndpointSource{
					{Type: "js:fetch", File: "https://example.test/app.js", Line: 6},
					{Type: "js:axios", File: "https://example.test/app.js", Line: 9},
				},
				Leads: []endpoint.Lead{
					{Category: "xss-candidate", Basis: "param", Name: "lang", Reason: "unverified"},
					{Category: "input-handling-candidate", Basis: "param", Name: "q", Reason: "unverified"},
				},
			},
			{
				Method:           "route",
				Endpoint:         "#/login",
				MethodProvenance: "unknown",
				Kind:             "client-route",
				Inferred:         true,
				SourceRefs: []endpoint.EndpointSource{
					{Type: "js:client-route", File: "https://example.test/app.js", Line: 8},
				},
				FindingRefs: []analysis.EndpointFindingRef{{ID: "fnd_1", Module: "xss"}},
			},
		},
	}

	inv := buildEndpointInventory(view, []string{"cdn.example.net", "https://evil.example/lib/x?token=SECRET"})
	if inv == nil {
		t.Fatal("inventory is nil")
	}
	if inv.Format != 1 || inv.TotalRows != 2 || inv.Truncated {
		t.Fatalf("inventory metadata = %+v", inv)
	}
	if inv.Summary.Endpoints != 2 || inv.Summary.Leads != 2 || inv.Summary.ClientRoutes != 1 {
		t.Fatalf("summary = %+v", inv.Summary)
	}
	row := inv.Rows[0]
	if row.Endpoint != "https://example.test/api/search?lang&q" {
		t.Fatalf("endpoint = %q, want the full untrimmed view value", row.Endpoint)
	}
	if len(row.Sources) != 2 || row.Sources[0].File != "https://example.test/app.js" || row.Sources[1].Line != 9 {
		t.Fatalf("sources = %+v", row.Sources)
	}
	if len(row.ParamNames) != 2 || row.ParamNames[0] != "lang" {
		t.Fatalf("parameters = %+v", row.ParamNames)
	}
	if len(row.Leads) != 2 || row.Leads[0].Category != "xss-candidate" || row.Leads[0].Basis != "param" {
		t.Fatalf("leads = %+v", row.Leads)
	}
	if len(row.Findings) != 0 {
		t.Fatalf("first row findings = %+v", row.Findings)
	}
	if got := inv.Rows[1].Findings; len(got) != 1 || got[0].ID != "fnd_1" || got[0].Module != "xss" {
		t.Fatalf("route findings = %+v", got)
	}
	if len(inv.ExternalHosts) != 2 || inv.ExternalHosts[0] != "cdn.example.net" || inv.ExternalHosts[1] != "evil.example" {
		t.Fatalf("external hosts = %+v", inv.ExternalHosts)
	}

	data, err := json.Marshal(inv)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(data), "SECRET") || strings.Contains(string(data), "/lib/x") {
		t.Fatalf("inventory leaked an external path or query: %s", data)
	}
}

func TestExternalHostOnly(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"cdn.example.net", "cdn.example.net"},
		{"https://cdn.example.net/lib/x?token=SECRET", "cdn.example.net"},
		{"http://cdn.example.net:8080/path", "cdn.example.net"},
		{"cdn.example.net/some/path", "cdn.example.net"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := externalHostOnly(tt.raw); got != tt.want {
			t.Fatalf("externalHostOnly(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
}
