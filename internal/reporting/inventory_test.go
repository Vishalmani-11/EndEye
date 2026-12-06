package reporting

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xhtml "golang.org/x/net/html"
)

var updateInventoryGolden = flag.Bool("update-inventory-golden", false, "update endpoint inventory TXT golden file")

func sampleEndpointInventory() *EndpointInventory {
	rows := []EndpointInventoryRow{
		{
			Method:           "GET (default)",
			MethodProvenance: "default",
			Kind:             "api-call",
			Inferred:         true,
			Endpoint:         "https://example.test/api/search",
			Sources: []EndpointInventorySource{
				{Type: "js:fetch", File: "https://example.test/app.js", Line: 6},
			},
			ParamNames: []string{"lang", "q"},
			Leads: []EndpointInventoryLead{
				{Category: "xss-candidate", Basis: "param", Name: "lang", Reason: "input vector lang may reach an HTML sink; cross-site scripting is unverified"},
				{Category: "input-handling-candidate", Basis: "param", Name: "q", Reason: "input vector q needs input-validation review; input handling is unverified"},
			},
			Findings: []EndpointInventoryFinding{},
		},
		{
			Method:           "?",
			MethodProvenance: "unknown",
			Kind:             "api-call",
			Inferred:         true,
			Endpoint:         "https://example.test/api/items",
			Sources:          []EndpointInventorySource{{Type: "js:fetch", File: "https://example.test/app.js", Line: 3}},
			ParamNames:       []string{},
			Leads:            []EndpointInventoryLead{},
			Findings:         []EndpointInventoryFinding{},
		},
		{
			Method:           "POST",
			MethodProvenance: "observed",
			Kind:             "api-call",
			Inferred:         true,
			Endpoint:         "https://example.test/api/orders",
			Sources:          []EndpointInventorySource{{Type: "js:axios", File: "https://example.test/app.js", Line: 4}},
			ParamNames:       []string{},
			Leads: []EndpointInventoryLead{
				{Category: "csrf-candidate", Basis: "class", Name: "POST", Reason: "state-changing method POST was observed; anti-CSRF protection is unverified"},
			},
			Findings: []EndpointInventoryFinding{},
		},
		{
			Method:           "GET (default)",
			MethodProvenance: "default",
			Kind:             "api-call",
			Inferred:         true,
			Endpoint:         "/api/users/{id}",
			Sources:          []EndpointInventorySource{{Type: "js:fetch", File: "https://example.test/app.js", Line: 5}},
			ParamNames:       []string{},
			Leads: []EndpointInventoryLead{
				{Category: "access-control-candidate", Basis: "path", Name: "{id}", Reason: "identifier {id} may select an object; access control is unverified"},
			},
			Findings: []EndpointInventoryFinding{},
		},
		{
			Method:           "route",
			MethodProvenance: "unknown",
			Kind:             "client-route",
			Inferred:         true,
			Endpoint:         "#/login",
			Sources:          []EndpointInventorySource{{Type: "js:client-route", File: "https://example.test/app.js", Line: 8}},
			ParamNames:       []string{},
			Leads:            []EndpointInventoryLead{},
			Findings:         []EndpointInventoryFinding{},
		},
		{
			Method:           "GET (default)",
			MethodProvenance: "default",
			Kind:             "api-call",
			Inferred:         true,
			Endpoint:         "https://example.test/api/abs",
			Sources:          []EndpointInventorySource{{Type: "js:fetch", File: "https://example.test/app.js", Line: 9}},
			ParamNames:       []string{},
			Leads:            []EndpointInventoryLead{},
			Findings:         []EndpointInventoryFinding{},
		},
		{
			Method:           "GET",
			MethodProvenance: "observed",
			Kind:             "",
			Inferred:         false,
			Endpoint:         "https://example.test/observed",
			Sources:          []EndpointInventorySource{},
			ParamNames:       []string{},
			Leads:            []EndpointInventoryLead{},
			Findings: []EndpointInventoryFinding{
				{ID: "fnd_xss_observed", Module: "xss"},
			},
		},
	}
	return &EndpointInventory{
		Format: 1,
		Summary: EndpointInventorySummary{
			Endpoints:             7,
			Pages:                 1,
			Forms:                 0,
			JSDerived:             5,
			ClientRoutes:          1,
			WebSockets:            0,
			PartialRoutes:         1,
			QueryParamNames:       2,
			Leads:                 4,
			ExternalReferences:    1,
			VendorSkipped:         1,
			StaticAssetsNotListed: 0,
			UnattachedFindings:    0,
		},
		Rows:          rows,
		ExternalHosts: []string{"cdn.example.net"},
		TotalRows:     len(rows),
	}
}

func TestJSONReportEndpointInventory(t *testing.T) {
	report := NewJSONReport().
		SetTarget("https://example.test").
		SetEndpointInventory(sampleEndpointInventory())

	var buf bytes.Buffer
	if err := report.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var decoded struct {
		SchemaVersion     string             `json:"schema_version"`
		EndpointInventory *EndpointInventory `json:"endpoint_inventory"`
	}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON report: %v\n%s", err, buf.String())
	}
	if decoded.SchemaVersion != "1.0" {
		t.Fatalf("schema_version = %q, want existing 1.0", decoded.SchemaVersion)
	}
	inv := decoded.EndpointInventory
	if inv == nil {
		t.Fatal("endpoint_inventory missing")
	}
	if inv.Format != 1 {
		t.Fatalf("inventory format = %d, want 1", inv.Format)
	}
	if inv.Summary.Endpoints != len(inv.Rows) || inv.Summary.Leads != 4 || inv.Summary.ExternalReferences != len(inv.ExternalHosts) {
		t.Fatalf("inventory summary = %+v", inv.Summary)
	}
	if inv.TotalRows != 7 || inv.Truncated {
		t.Fatalf("truncation metadata = truncated:%v total:%d", inv.Truncated, inv.TotalRows)
	}
	if len(inv.Rows) != 7 {
		t.Fatalf("rows = %d, want 7", len(inv.Rows))
	}

	search := inv.Rows[0]
	if search.Method != "GET (default)" || search.MethodProvenance != "default" || search.Kind != "api-call" || !search.Inferred {
		t.Fatalf("search row = %+v", search)
	}
	if search.Endpoint != "https://example.test/api/search" {
		t.Fatalf("search endpoint = %q, want full origin", search.Endpoint)
	}
	if len(search.Sources) != 1 || search.Sources[0].File != "https://example.test/app.js" || search.Sources[0].Line != 6 {
		t.Fatalf("search sources = %+v", search.Sources)
	}
	if len(search.ParamNames) != 2 || search.ParamNames[0] != "lang" || search.ParamNames[1] != "q" {
		t.Fatalf("search parameters = %+v", search.ParamNames)
	}
	if len(search.Leads) != 2 || search.Leads[0].Category != "xss-candidate" || search.Leads[0].Basis != "param" || search.Leads[0].Name != "lang" || search.Leads[0].Reason == "" {
		t.Fatalf("search leads = %+v", search.Leads)
	}
	if search.Findings == nil {
		t.Fatal("empty findings list decoded as null, want []")
	}
	if inv.Rows[1].Sources == nil || inv.Rows[1].Leads == nil || inv.Rows[1].ParamNames == nil {
		t.Fatalf("empty lists decoded as null: %+v", inv.Rows[1])
	}

	if inv.Rows[1].Method != "?" || inv.Rows[1].MethodProvenance != "unknown" {
		t.Fatalf("unknown row = %+v", inv.Rows[1])
	}
	if inv.Rows[2].Method != "POST" || inv.Rows[3].Endpoint != "/api/users/{id}" || inv.Rows[4].Endpoint != "#/login" {
		t.Fatalf("representative rows = %+v", inv.Rows[:5])
	}
	if inv.Rows[5].Endpoint != "https://example.test/api/abs" {
		t.Fatalf("absolute row = %+v", inv.Rows[5])
	}
	if len(inv.Rows[6].Findings) != 1 || inv.Rows[6].Findings[0].ID != "fnd_xss_observed" || inv.Rows[6].Findings[0].Module != "xss" {
		t.Fatalf("observed findings = %+v", inv.Rows[6].Findings)
	}
	if len(inv.ExternalHosts) != 1 || inv.ExternalHosts[0] != "cdn.example.net" {
		t.Fatalf("external hosts = %+v", inv.ExternalHosts)
	}
	if strings.Contains(buf.String(), "hello") || strings.Contains(buf.String(), "SECRET") {
		t.Fatalf("inventory leaked a query value: %s", buf.String())
	}
}

func TestJSONReportEndpointInventoryOldConsumer(t *testing.T) {
	report := NewJSONReport().
		SetTarget("https://example.test").
		SetEndpointInventory(sampleEndpointInventory())

	var buf bytes.Buffer
	if err := report.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var old struct {
		SchemaVersion string `json:"schema_version"`
		Target        string `json:"target"`
		CrawlStats    map[string]int
		Findings      []map[string]interface{} `json:"findings"`
	}
	decoder := json.NewDecoder(bytes.NewReader(buf.Bytes()))
	if err := decoder.Decode(&old); err != nil {
		t.Fatalf("old consumer cannot decode report: %v", err)
	}
	if old.SchemaVersion != "1.0" || old.Target != "https://example.test" {
		t.Fatalf("old consumer decoded metadata = %+v", old)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if _, ok := raw["endpoint_inventory"]; !ok {
		t.Fatal("endpoint_inventory missing from additive JSON")
	}
}

func TestReportsWithoutInventoryDoNotContainTheSection(t *testing.T) {
	var jsonBuf, htmlBuf, txtBuf bytes.Buffer
	if err := NewJSONReport().SetTarget("https://example.test").Write(&jsonBuf); err != nil {
		t.Fatalf("JSON Write: %v", err)
	}
	if err := NewHTMLReport().SetTarget("https://example.test").Write(&htmlBuf); err != nil {
		t.Fatalf("HTML Write: %v", err)
	}
	if err := NewTXTReport().SetTarget("https://example.test").Write(&txtBuf); err != nil {
		t.Fatalf("TXT Write: %v", err)
	}
	if strings.Contains(jsonBuf.String(), "endpoint_inventory") {
		t.Fatalf("JSON without inventory contains the new key: %s", jsonBuf.String())
	}
	if strings.Contains(htmlBuf.String(), "Endpoint inventory") {
		t.Fatalf("HTML without inventory contains the new section: %s", htmlBuf.String())
	}
	if strings.Contains(txtBuf.String(), "ENDPOINT INVENTORY") {
		t.Fatalf("TXT without inventory contains the new section: %s", txtBuf.String())
	}
}

func TestEndpointInventorySummaryMatchesLists(t *testing.T) {
	inv := sampleEndpointInventory()
	if inv.Summary.Endpoints != len(inv.Rows) {
		t.Fatalf("Endpoints = %d, rows = %d", inv.Summary.Endpoints, len(inv.Rows))
	}
	leads := 0
	for _, row := range inv.Rows {
		leads += len(row.Leads)
	}
	if inv.Summary.Leads != leads {
		t.Fatalf("Leads = %d, row leads = %d", inv.Summary.Leads, leads)
	}
	if inv.Summary.ExternalReferences != len(inv.ExternalHosts) {
		t.Fatalf("ExternalReferences = %d, hosts = %d", inv.Summary.ExternalReferences, len(inv.ExternalHosts))
	}
}

func TestEndpointInventoryTruncation(t *testing.T) {
	inv := *sampleEndpointInventory()
	for i := 0; i < 5; i++ {
		inv.Rows = append(inv.Rows, EndpointInventoryRow{Method: "GET", Endpoint: "https://example.test/extra"})
	}
	capped := capEndpointInventory(inv, 2)
	if !capped.Truncated {
		t.Fatal("Truncated = false above the injected limit")
	}
	if capped.TotalRows != len(inv.Rows) {
		t.Fatalf("TotalRows = %d, want %d", capped.TotalRows, len(inv.Rows))
	}
	if len(capped.Rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(capped.Rows))
	}

	many := EndpointInventory{Rows: make([]EndpointInventoryRow, maxReportEndpointRows+1)}
	defaultCapped := capEndpointInventory(many, 0)
	if !defaultCapped.Truncated || defaultCapped.TotalRows != maxReportEndpointRows+1 {
		t.Fatalf("default cap metadata = truncated:%v total:%d", defaultCapped.Truncated, defaultCapped.TotalRows)
	}
	if len(defaultCapped.Rows) != maxReportEndpointRows {
		t.Fatalf("default cap rows = %d, want %d", len(defaultCapped.Rows), maxReportEndpointRows)
	}
}

func TestHTMLReportEndpointInventoryEscapesHostileValues(t *testing.T) {
	hostile := &EndpointInventory{
		Format: 1,
		Summary: EndpointInventorySummary{
			Endpoints: 2,
			Leads:     1,
		},
		Rows: []EndpointInventoryRow{
			{
				Method:           "GET\x1b[31m",
				MethodProvenance: "observed",
				Kind:             "page",
				Endpoint:         `https://example.test/"><script>alert(1)</script>`,
				Sources: []EndpointInventorySource{{
					Type: "js:fetch",
					File: `https://example.test/app.js"><script src="https://evil.example/x"></script>`,
					Line: 1,
				}},
				ParamNames: []string{`q" onmouseover="alert(1)`, "name\x1b[0m\u202e"},
				Leads: []EndpointInventoryLead{{
					Category: "xss-candidate",
					Basis:    "param",
					Name:     `<img src=x onerror=alert(1)>`,
					Reason:   "reason\x1b]8;;https://evil.example\x07link",
				}},
				Findings: []EndpointInventoryFinding{{
					ID:     `fnd_"><script>alert(1)</script>`,
					Module: `<b>module</b>`,
				}},
			},
			{
				Method:           "route",
				MethodProvenance: "unknown",
				Kind:             "client-route",
				Inferred:         true,
				Endpoint:         "#/\"><script>alert(2)</script>\x1b[0m\u202e",
				Sources:          []EndpointInventorySource{},
				ParamNames:       []string{},
				Leads:            []EndpointInventoryLead{},
				Findings:         []EndpointInventoryFinding{},
			},
		},
		ExternalHosts: []string{"cdn.example.net"},
		TotalRows:     2,
	}
	report := NewHTMLReport().
		SetTarget("https://example.test").
		SetEndpointInventory(hostile)

	var buf bytes.Buffer
	if err := report.Write(&buf); err != nil {
		t.Fatalf("Write: %v", err)
	}
	out := buf.String()
	if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\x07') || strings.ContainsRune(out, '\u202e') {
		t.Fatalf("HTML report retained a control character: %q", out)
	}
	if strings.Contains(out, `<script>alert(1)</script>`) || strings.Contains(out, `<img src=x onerror=alert(1)>`) {
		t.Fatalf("HTML report contains unescaped hostile markup: %s", out)
	}
	inventoryIndex := strings.Index(out, "<h2>Endpoint inventory</h2>")
	summaryIndex := strings.Index(out, "<h2>Finding Summary</h2>")
	if inventoryIndex < 0 || summaryIndex < 0 || inventoryIndex > summaryIndex {
		t.Fatalf("inventory section is not before the findings section")
	}

	doc, err := xhtml.Parse(strings.NewReader(out))
	if err != nil {
		t.Fatalf("HTML does not parse: %v", err)
	}
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode {
			if node.Data == "script" {
				t.Fatal("report contains a script element")
			}
			for _, attr := range node.Attr {
				if attr.Key == "src" || attr.Key == "href" {
					t.Fatalf("inventory report emitted a %s attribute: %q", attr.Key, attr.Val)
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
}

func TestTXTReportEndpointInventoryGolden(t *testing.T) {
	var buf bytes.Buffer
	writeEndpointInventoryTXT(&buf, sampleEndpointInventory())
	path := filepath.Join("testdata", "endpoint_inventory.txt")
	if *updateInventoryGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatalf("write golden: %v", err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if buf.String() != string(want) {
		t.Fatalf("golden mismatch:\ngot:\n%s\nwant:\n%s", buf.String(), want)
	}

	var full bytes.Buffer
	if err := NewTXTReport().SetEndpointInventory(sampleEndpointInventory()).Write(&full); err != nil {
		t.Fatalf("TXT Write: %v", err)
	}
	out := full.String()
	inventoryIndex := strings.Index(out, "ENDPOINT INVENTORY")
	findingsIndex := strings.Index(out, "INDIVIDUAL FINDINGS")
	if inventoryIndex < 0 || findingsIndex < 0 || inventoryIndex > findingsIndex {
		t.Fatal("TXT inventory section is not before individual findings")
	}
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("TXT report contains ESC: %q", out)
	}
}

func TestReportInventoriesDoNotLeakSecrets(t *testing.T) {
	var jsonBuf, htmlBuf, txtBuf bytes.Buffer
	if err := NewJSONReport().SetEndpointInventory(sampleEndpointInventory()).Write(&jsonBuf); err != nil {
		t.Fatalf("JSON Write: %v", err)
	}
	if err := NewHTMLReport().SetEndpointInventory(sampleEndpointInventory()).Write(&htmlBuf); err != nil {
		t.Fatalf("HTML Write: %v", err)
	}
	if err := NewTXTReport().SetEndpointInventory(sampleEndpointInventory()).Write(&txtBuf); err != nil {
		t.Fatalf("TXT Write: %v", err)
	}
	for name, out := range map[string]string{
		"JSON": jsonBuf.String(),
		"HTML": htmlBuf.String(),
		"TXT":  txtBuf.String(),
	} {
		for _, forbidden := range []string{"SECRET", "sessionid", "/lib/x", "\x1b", "cookie="} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("%s report leaked %q", name, forbidden)
			}
		}
	}
}
