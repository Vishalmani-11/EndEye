package integration

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/cli"
	"github.com/Vishalmani-11/EndEye/internal/reporting"
)

func TestEndpointInventoryReportsEndToEnd(t *testing.T) {
	var (
		mu  sync.Mutex
		log []string
	)
	record := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		log = append(log, r.Method+" "+r.URL.Path)
	}
	takeLog := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := append([]string(nil), log...)
		log = nil
		sort.Strings(out)
		return out
	}

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body>
				<a href="/observed?q=hello">observed</a>
				<script src="/app.js"></script>
			</body></html>`)
		case "/observed":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body>observed: `+r.URL.Query().Get("q")+`</body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, fmt.Sprintf(`fetch("/api/search?q=hello&lang=en");
				axios.post("/api/orders", body);
				fetch(`+"`"+`/api/users/${id}`+"`"+`);
				fetch("/api/items", {method: verb});
				const login = "#/login";
				fetch("%s/api/abs");
				fetch("https://cdn.example.net/lib/x?token=SECRET");`, server.URL))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	argsFor := func(extra ...string) []string {
		args := []string{
			"-u", server.URL + "/",
			"--scope", scopePath,
			"--depth", "1",
			"--threads", "1",
			"-V", "xss",
			"--no-color",
			"--quiet",
		}
		return append(args, extra...)
	}

	terminalRun := runCLIRealCrawl(t, argsFor())
	if terminalRun.code != cli.ExitClean && terminalRun.code != cli.ExitFindings {
		t.Fatalf("terminal exit = %d, stdout = %q stderr = %q", terminalRun.code, terminalRun.stdout, terminalRun.stderr)
	}
	terminalLog := takeLog()
	wantLog := []string{"GET /", "GET /app.js", "GET /observed"}
	if !reflect.DeepEqual(terminalLog, wantLog) {
		t.Fatalf("terminal request log = %v, want %v", terminalLog, wantLog)
	}
	if strings.ContainsRune(terminalRun.stdout, '\x1b') {
		t.Fatalf("terminal output contains ESC: %q", terminalRun.stdout)
	}

	section := endpointIntelligenceSection(terminalRun.stdout)
	if section == "" {
		t.Fatalf("ENDPOINT INTELLIGENCE section missing:\n%s", terminalRun.stdout)
	}
	terminalCounters := parseTerminalInventoryCounters(t, section)
	terminalOrder := terminalInventoryEndpoints(t, section)
	if len(terminalOrder) == 0 {
		t.Fatalf("terminal inventory has no rows:\n%s", section)
	}

	jsonDir := t.TempDir()
	jsonPath := filepath.Join(jsonDir, "results.json")
	jsonRun := runCLIRealCrawl(t, argsFor("-O", jsonPath))
	if jsonRun.code != terminalRun.code {
		t.Fatalf("JSON exit = %d, terminal exit = %d, stdout = %q stderr = %q", jsonRun.code, terminalRun.code, jsonRun.stdout, jsonRun.stderr)
	}
	if got := takeLog(); !reflect.DeepEqual(got, terminalLog) {
		t.Fatalf("JSON report changed the request log:\nterminal=%v\njson=%v", terminalLog, got)
	}

	jsonData, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("ReadFile JSON: %v", err)
	}
	if strings.ContainsRune(string(jsonData), '\x1b') {
		t.Fatalf("JSON report contains ESC: %q", jsonData)
	}
	for _, forbidden := range []string{"SECRET", "/lib/x", "token=", "cookie=", "hello"} {
		if strings.Contains(string(jsonData), forbidden) {
			t.Fatalf("JSON report leaked %q: %s", forbidden, jsonData)
		}
	}

	var report struct {
		SchemaVersion     string                       `json:"schema_version"`
		Target            string                       `json:"target"`
		EndpointInventory *reporting.EndpointInventory `json:"endpoint_inventory"`
		Findings          []struct {
			ID     string `json:"id"`
			Module string `json:"module"`
			URL    string `json:"url"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(jsonData, &report); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if report.SchemaVersion != "1.0" || report.Target != server.URL {
		t.Fatalf("report metadata = schema:%q target:%q", report.SchemaVersion, report.Target)
	}
	inv := report.EndpointInventory
	if inv == nil {
		t.Fatal("endpoint_inventory missing")
	}
	if inv.Format != 1 {
		t.Fatalf("inventory format = %d, want 1", inv.Format)
	}
	if inv.TotalRows != len(inv.Rows) || inv.Truncated {
		t.Fatalf("inventory metadata = truncated:%v total:%d rows:%d", inv.Truncated, inv.TotalRows, len(inv.Rows))
	}
	if len(inv.Rows) != len(terminalOrder) {
		t.Fatalf("report rows = %d, terminal rows = %d", len(inv.Rows), len(terminalOrder))
	}
	if got := reportEndpointOrder(inv, server.URL); !reflect.DeepEqual(got, terminalOrder) {
		t.Fatalf("report row order differs from terminal:\nreport=%v\nterminal=%v", got, terminalOrder)
	}

	checkSummary := []struct {
		terminal string
		got      int
	}{
		{"Endpoints", inv.Summary.Endpoints},
		{"Pages", inv.Summary.Pages},
		{"Forms", inv.Summary.Forms},
		{"JS-derived", inv.Summary.JSDerived},
		{"Client routes", inv.Summary.ClientRoutes},
		{"WebSockets", inv.Summary.WebSockets},
		{"Partial routes", inv.Summary.PartialRoutes},
		{"Query parameter names", inv.Summary.QueryParamNames},
		{"Leads", inv.Summary.Leads},
		{"External references", inv.Summary.ExternalReferences},
		{"Vendor files skipped", inv.Summary.VendorSkipped},
		{"Static assets not listed", inv.Summary.StaticAssetsNotListed},
		{"Unattached findings", inv.Summary.UnattachedFindings},
	}
	for _, check := range checkSummary {
		if check.got != terminalCounters[check.terminal] {
			t.Fatalf("%s: report=%d terminal=%d", check.terminal, check.got, terminalCounters[check.terminal])
		}
	}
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
	if len(inv.ExternalHosts) != 1 || inv.ExternalHosts[0] != "cdn.example.net" {
		t.Fatalf("external hosts = %+v, want host only", inv.ExternalHosts)
	}

	search := inventoryRow(t, inv, server.URL+"/api/search")
	if search.Method != "GET (default)" || search.MethodProvenance != "default" || search.Kind != "api-call" || !search.Inferred {
		t.Fatalf("search row = %+v", search)
	}
	if len(search.Sources) == 0 || search.Sources[0].File != server.URL+"/app.js" || search.Sources[0].Line <= 0 {
		t.Fatalf("search sources = %+v", search.Sources)
	}
	if len(search.ParamNames) != 2 || search.ParamNames[0] != "lang" || search.ParamNames[1] != "q" {
		t.Fatalf("search parameters = %+v, want names only", search.ParamNames)
	}
	if len(search.Leads) == 0 || search.Leads[0].Category == "" || search.Leads[0].Basis == "" || search.Leads[0].Name == "" || search.Leads[0].Reason == "" {
		t.Fatalf("search leads = %+v", search.Leads)
	}

	unknown := inventoryRow(t, inv, server.URL+"/api/items")
	if unknown.Method != "?" || unknown.MethodProvenance != "unknown" {
		t.Fatalf("unknown row = %+v", unknown)
	}
	orders := inventoryRow(t, inv, server.URL+"/api/orders")
	if orders.Method != "POST" || orders.MethodProvenance != "observed" {
		t.Fatalf("POST row = %+v", orders)
	}
	pattern := inventoryRow(t, inv, "/api/users/{id}")
	if pattern.Method != "GET (default)" {
		t.Fatalf("pattern row = %+v", pattern)
	}
	route := inventoryRow(t, inv, "#/login")
	if route.Method != "route" || route.Kind != "client-route" {
		t.Fatalf("route row = %+v", route)
	}
	absolute := inventoryRow(t, inv, server.URL+"/api/abs")
	if absolute.Method != "GET (default)" {
		t.Fatalf("absolute row = %+v", absolute)
	}

	observed := inventoryRow(t, inv, server.URL+"/observed?q")
	if len(observed.Findings) == 0 {
		t.Fatalf("observed row has no correlated findings: %+v", observed)
	}
	findingIDs := make(map[string]string, len(report.Findings))
	for _, finding := range report.Findings {
		findingIDs[finding.ID] = finding.Module
	}
	for _, ref := range observed.Findings {
		if ref.ID == "" || findingIDs[ref.ID] != ref.Module {
			t.Fatalf("row finding %+v does not join the top-level findings", ref)
		}
	}

	htmlDir := t.TempDir()
	htmlPath := filepath.Join(htmlDir, "results.html")
	htmlRun := runCLIRealCrawl(t, argsFor("-O", htmlPath))
	if htmlRun.code != terminalRun.code {
		t.Fatalf("HTML exit = %d, terminal exit = %d, stdout = %q stderr = %q", htmlRun.code, terminalRun.code, htmlRun.stdout, htmlRun.stderr)
	}
	if got := takeLog(); !reflect.DeepEqual(got, terminalLog) {
		t.Fatalf("HTML report changed the request log:\nterminal=%v\nhtml=%v", terminalLog, got)
	}
	htmlData, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("ReadFile HTML: %v", err)
	}
	htmlText := string(htmlData)
	for _, forbidden := range []string{"SECRET", "/lib/x", "token=", "cookie=", "hello", "\x1b"} {
		if strings.Contains(htmlText, forbidden) {
			t.Fatalf("HTML report leaked %q", forbidden)
		}
	}
	for _, want := range []string{
		"<h2>Endpoint inventory</h2>",
		"<th>METHOD</th>",
		"<th>ENDPOINT</th>",
		"<th>SOURCES</th>",
		"<th>PARAMETERS</th>",
		"<th>INVESTIGATION LEADS (not findings)</th>",
		"<th>FINDINGS</th>",
		"overflow-x: auto;",
		"GET (default) = method inferred from a JavaScript call",
	} {
		if !strings.Contains(htmlText, want) {
			t.Fatalf("HTML report missing %q", want)
		}
	}
	inventoryIndex := strings.Index(htmlText, "<h2>Endpoint inventory</h2>")
	findingsIndex := strings.Index(htmlText, "<h2>Finding Summary</h2>")
	if inventoryIndex < 0 || findingsIndex < 0 || inventoryIndex > findingsIndex {
		t.Fatal("HTML inventory section is not before the findings section")
	}

	txtDir := t.TempDir()
	txtPath := filepath.Join(txtDir, "results.txt")
	txtRun := runCLIRealCrawl(t, argsFor("-O", txtPath))
	if txtRun.code != terminalRun.code {
		t.Fatalf("TXT exit = %d, terminal exit = %d, stdout = %q stderr = %q", txtRun.code, terminalRun.code, txtRun.stdout, txtRun.stderr)
	}
	if got := takeLog(); !reflect.DeepEqual(got, terminalLog) {
		t.Fatalf("TXT report changed the request log:\nterminal=%v\ntxt=%v", terminalLog, got)
	}
	txtData, err := os.ReadFile(txtPath)
	if err != nil {
		t.Fatalf("ReadFile TXT: %v", err)
	}
	txtText := string(txtData)
	for _, forbidden := range []string{"SECRET", "/lib/x", "token=", "cookie=", "hello", "\x1b"} {
		if strings.Contains(txtText, forbidden) {
			t.Fatalf("TXT report leaked %q", forbidden)
		}
	}
	for _, want := range []string{
		"ENDPOINT INVENTORY",
		fmt.Sprintf("Endpoints: %d |", terminalCounters["Endpoints"]),
		fmt.Sprintf("Total rows: %d", len(terminalOrder)),
		"External hosts: cdn.example.net",
		"investigation leads (not findings):",
		"parameters: lang, q",
		"provenance=default kind=api-call inferred=yes",
		"INDIVIDUAL FINDINGS",
	} {
		if !strings.Contains(txtText, want) {
			t.Fatalf("TXT report missing %q", want)
		}
	}
	txtInventoryIndex := strings.Index(txtText, "ENDPOINT INVENTORY")
	txtFindingsIndex := strings.Index(txtText, "INDIVIDUAL FINDINGS")
	if txtInventoryIndex < 0 || txtFindingsIndex < 0 || txtInventoryIndex > txtFindingsIndex {
		t.Fatal("TXT inventory section is not before the individual findings")
	}

	for name, path := range map[string]string{"json": jsonPath, "html": htmlPath, "txt": txtPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s report mode = %o, want 600", name, info.Mode().Perm())
		}
		entries, err := os.ReadDir(filepath.Dir(path))
		if err != nil {
			t.Fatalf("ReadDir %s: %v", name, err)
		}
		if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
			t.Fatalf("%s report left temporary files: %v", name, entries)
		}
	}
}

func parseTerminalInventoryCounters(t *testing.T, section string) map[string]int {
	t.Helper()
	known := map[string]struct{}{
		"Endpoints": {}, "Pages": {}, "Forms": {}, "JS-derived": {},
		"Client routes": {}, "WebSockets": {}, "Partial routes": {},
		"Query parameter names": {}, "Leads": {}, "External references": {},
		"Vendor files skipped": {}, "Static assets not listed": {}, "Unattached findings": {},
	}
	out := make(map[string]int, len(known))
	for _, line := range strings.Split(section, "\n") {
		for _, part := range strings.Split(line, "|") {
			part = strings.TrimSpace(part)
			key, value, ok := strings.Cut(part, ":")
			if !ok {
				continue
			}
			key = strings.TrimSpace(key)
			if _, wanted := known[key]; !wanted {
				continue
			}
			number, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				t.Fatalf("counter %q is not an integer: %q", key, value)
			}
			out[key] = number
		}
	}
	if len(out) != len(known) {
		t.Fatalf("parsed %d terminal counters, want %d:\n%s", len(out), len(known), section)
	}
	return out
}

func terminalInventoryEndpoints(t *testing.T, section string) []string {
	t.Helper()
	prefixes := []string{"GET (default) ", "POST ", "GET ", "? ", "route ", "WS "}
	var out []string
	for _, line := range strings.Split(section, "\n") {
		for _, prefix := range prefixes {
			if strings.HasPrefix(line, prefix) {
				out = append(out, strings.TrimPrefix(line, prefix))
				break
			}
		}
	}
	return out
}

func reportEndpointOrder(inv *reporting.EndpointInventory, origin string) []string {
	out := make([]string, 0, len(inv.Rows))
	for _, row := range inv.Rows {
		endpoint := row.Endpoint
		if strings.HasPrefix(endpoint, origin) {
			endpoint = strings.TrimPrefix(endpoint, origin)
			if endpoint == "" {
				endpoint = "/"
			}
		}
		out = append(out, endpoint)
	}
	return out
}

func inventoryRow(t *testing.T, inv *reporting.EndpointInventory, endpoint string) reporting.EndpointInventoryRow {
	t.Helper()
	for _, row := range inv.Rows {
		if row.Endpoint == endpoint {
			return row
		}
	}
	t.Fatalf("inventory row %q not found in %+v", endpoint, inv.Rows)
	return reporting.EndpointInventoryRow{}
}
