package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/analysis"
	"github.com/Vishalmani-11/EndEye/internal/cli"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

type inferredCapture struct {
	crawl    cli.CrawlResult
	result   analysis.Result
	snapshot endpoint.Snapshot
}

type inferredRun struct {
	code    int
	stdout  string
	stderr  string
	capture inferredCapture
}

func runInferredScan(t *testing.T, args []string) inferredRun {
	t.Helper()
	var stdout, stderr bytes.Buffer
	var capture inferredCapture
	runner := cli.Runner{
		Version:   "test-version",
		LookupEnv: func(string) (string, bool) { return "", false },
		Stdout:    &stdout,
		Stderr:    &stderr,
		RealScan: func(crawl cli.CrawlResult, result analysis.Result, snapshot endpoint.Snapshot) {
			capture = inferredCapture{crawl: crawl, result: result, snapshot: snapshot}
		},
	}
	code := runner.Run(context.Background(), args)
	return inferredRun{code: code, stdout: stdout.String(), stderr: stderr.String(), capture: capture}
}

func TestInferredEndpointsEndToEnd(t *testing.T) {
	var (
		mu     sync.Mutex
		log    []string
		benign atomic.Bool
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
				<a href="/page">page</a>
				<a href="/observed">observed</a>
				<script src="/app.js"></script>
				<script src="/jquery.min.js"></script>
			</body></html>`)
		case "/page", "/observed":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body>plain page</body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			if benign.Load() {
				_, _ = io.WriteString(w, `const benign = 1;`)
				return
			}
			_, _ = io.WriteString(w, fmt.Sprintf(`fetch("/observed");
				axios.get("/observed");
				fetch("/api/items", {method: verb});
				axios.post("/api/orders", body);
				fetch(`+"`"+`/api/users/${id}`+"`"+`);
				fetch("/api/search?q=hello&lang=en");
				window.location.href = "/page";
				const login = "#/login";
				fetch("%s/api/abs");
				fetch("https://cdn.example.net/lib/x?token=SECRET");
				fetch("//cdn2.example.net/y");`, server.URL))
		case "/jquery.min.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, `$.ajax("/vendor/hidden");`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	args := func(threads string) []string {
		return []string{"-u", server.URL + "/", "--scope", scopePath, "--depth", "1", "--threads", threads}
	}

	full := runInferredScan(t, args("1"))
	if full.code != cli.ExitClean && full.code != cli.ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", full.code, full.stdout, full.stderr)
	}
	fullLog := takeLog()
	wantLog := []string{
		"GET /",
		"GET /app.js",
		"GET /jquery.min.js",
		"GET /observed",
		"GET /page",
	}
	if !reflect.DeepEqual(fullLog, wantLog) {
		t.Fatalf("request log = %v, want %v", fullLog, wantLog)
	}

	// The same fixture with a route-free script must issue the same requests:
	// inferred routes never enter the crawler frontier.
	benign.Store(true)
	benignRun := runInferredScan(t, args("1"))
	if benignRun.code != cli.ExitClean && benignRun.code != cli.ExitFindings {
		t.Fatalf("benign exit = %d, stderr = %q", benignRun.code, benignRun.stderr)
	}
	benignLog := takeLog()
	benign.Store(false)
	if !reflect.DeepEqual(fullLog, benignLog) {
		t.Fatalf("JS routes changed requests:\nfull=%v\nbenign=%v", fullLog, benignLog)
	}
	for _, entry := range fullLog {
		if strings.HasPrefix(entry, "POST ") || strings.Contains(entry, "/api/") || strings.Contains(entry, "/vendor/") {
			t.Fatalf("unexpected request %q", entry)
		}
	}

	// A second full run with a different worker count must derive the same
	// structural result; timestamps are intentionally excluded.
	threaded := runInferredScan(t, args("4"))
	takeLog()
	if !reflect.DeepEqual(inferredSignatures(full.capture.snapshot), inferredSignatures(threaded.capture.snapshot)) {
		t.Fatalf("inferred endpoints differ across thread counts")
	}
	if !reflect.DeepEqual(full.capture.result.ExternalHosts, threaded.capture.result.ExternalHosts) ||
		full.capture.result.JSDerivedEndpoints != threaded.capture.result.JSDerivedEndpoints ||
		!reflect.DeepEqual(full.capture.result.QueryParameterNames, threaded.capture.result.QueryParameterNames) {
		t.Fatal("derived counters differ across thread counts")
	}

	result := full.capture.result
	snapshot := full.capture.snapshot
	if result.Endpoints != 3 || snapshot.Len() != 3 {
		t.Fatalf("observed endpoints = %d/%d, want 3", result.Endpoints, snapshot.Len())
	}

	observed := make(map[string]endpoint.Endpoint)
	for _, item := range snapshot.All() {
		observed[item.URL] = item
	}
	merged, ok := observed[server.URL+"/observed"]
	if !ok {
		t.Fatalf("observed /observed missing: %+v", snapshot.All())
	}
	if merged.Inferred || merged.Source != endpoint.SourceHTML || len(merged.Sources) != 2 {
		t.Fatalf("observed+JS merge = %+v", merged)
	}
	types := []endpoint.Source{merged.Sources[0].Type, merged.Sources[1].Type}
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	if want := []endpoint.Source{"js:axios", "js:fetch"}; !reflect.DeepEqual(types, want) {
		t.Fatalf("merged sources = %v, want %v", types, want)
	}

	inferred := make(map[string]endpoint.Endpoint)
	for _, item := range snapshot.Inferred() {
		if err := item.Validate(); err != nil {
			t.Fatalf("inferred endpoint failed validation: %+v: %v", item, err)
		}
		if item.Requestable() {
			t.Fatalf("inferred endpoint is requestable: %+v", item)
		}
		inferred[item.Pattern] = item
	}
	if _, ok := inferred["/observed"]; ok {
		t.Fatal("promoted /observed still appears inferred")
	}
	if got := inferred["/api/items"]; got.Method != "" || got.MethodProvenance != endpoint.MethodProvenanceUnknown {
		t.Fatalf("unknown method = %+v", got)
	}
	if got := inferred["/api/users/{id}"]; !got.Partial || got.MethodProvenance != endpoint.MethodProvenanceDefault || got.Method != endpoint.MethodGET {
		t.Fatalf("template endpoint = %+v", got)
	}
	if got := inferred["/api/orders"]; got.Method != endpoint.MethodPOST || got.MethodProvenance != endpoint.MethodProvenanceObserved {
		t.Fatalf("axios POST = %+v", got)
	}
	if got := inferred["/api/abs"]; got.URL != server.URL+"/api/abs" || got.Kind != endpoint.EndpointKindAPICall || got.Inferred != true {
		t.Fatalf("absolute first-party endpoint = %+v", got)
	}
	if got := inferred["/page"]; got.Kind != endpoint.EndpointKindAPIString {
		t.Fatalf("crawled route inference = %+v", got)
	}
	clientRoute := inferred["#/login"]
	if clientRoute.Kind != endpoint.EndpointKindClientRoute || clientRoute.URL != server.URL+"/" {
		t.Fatalf("client route = %+v", clientRoute)
	}
	if root, ok := observed[server.URL+"/"]; !ok || root.Inferred {
		t.Fatalf("root page missing or inferred: %+v", root)
	}
	if _, ok := inferred["/"]; ok {
		t.Fatal("client route merged into /")
	}

	if want := []string{"cdn.example.net", "cdn2.example.net"}; !reflect.DeepEqual(result.ExternalHosts, want) {
		t.Fatalf("ExternalHosts = %v, want %v", result.ExternalHosts, want)
	}
	if _, ok := inferred["/y"]; ok {
		t.Fatal("protocol-relative external endpoint was derived")
	}

	if result.JSDerivedEndpoints != len(result.InferredEndpoints) {
		t.Fatalf("JSDerivedEndpoints = %d, list = %d", result.JSDerivedEndpoints, len(result.InferredEndpoints))
	}
	if result.JSDerivedEndpoints != 9 {
		t.Fatalf("JSDerivedEndpoints = %d, want 9", result.JSDerivedEndpoints)
	}
	if result.ClientRoutes != countInferredKinds(result.InferredEndpoints, endpoint.EndpointKindClientRoute) ||
		result.WebSockets != countInferredKinds(result.InferredEndpoints, endpoint.EndpointKindWebSocket) {
		t.Fatalf("kind counters do not match lists: %+v", result)
	}
	if result.ClientRoutes != 1 || result.WebSockets != 0 || result.PartialRoutes != 1 {
		t.Fatalf("kind counters = %+v", result)
	}
	if result.ExternalReferences != len(result.ExternalHosts) || result.ExternalReferences != 2 {
		t.Fatalf("ExternalReferences = %d", result.ExternalReferences)
	}
	if result.VendorFilesSkipped != 1 || result.ExternalScripts != 2 || result.InlineScripts != 0 {
		t.Fatalf("file counters = %+v", result)
	}
	if result.JavaScriptFiles != result.ExternalScripts+result.InlineScripts {
		t.Fatalf("script split does not sum: %+v", result)
	}
	if want := []string{"lang", "q"}; !reflect.DeepEqual(result.QueryParameterNames, want) {
		t.Fatalf("QueryParameterNames = %v, want %v", result.QueryParameterNames, want)
	}

	encoded, err := json.Marshal(struct {
		Result   analysis.Result
		Observed []endpoint.Endpoint
		Inferred []endpoint.Endpoint
	}{result, snapshot.All(), snapshot.Inferred()})
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"SECRET", "/lib/x", "cdn2.example.net/y", "/vendor/hidden", "hello"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("final snapshot/result leaked %q", forbidden)
		}
	}
	// Step 5 intentionally displays inferred endpoints in the terminal
	// inventory. Secrets, external hosts/paths, and inferred metadata still
	// must not leak, and inferred paths must not leak outside the inventory.
	inventory := endpointIntelligenceSection(full.stdout)
	outsideInventory := strings.Replace(full.stdout, inventory, "", 1)
	for _, forbidden := range []string{"Inferred", "cdn.example.net", "cdn2.example.net", "SECRET"} {
		if strings.Contains(full.stdout+full.stderr, forbidden) {
			t.Fatalf("terminal output leaked %q:\nstdout=%s\nstderr=%s", forbidden, full.stdout, full.stderr)
		}
	}
	if strings.Contains(outsideInventory+full.stderr, "/api/") {
		t.Fatalf("inferred path leaked outside the inventory:\nstdout=%s\nstderr=%s", full.stdout, full.stderr)
	}
}

func inferredSignatures(snapshot endpoint.Snapshot) []string {
	items := snapshot.Inferred()
	out := make([]string, 0, len(items))
	for _, item := range items {
		var sources []string
		for _, source := range item.Sources {
			sources = append(sources, fmt.Sprintf("%s|%s|%d|%t", source.Type, source.File, source.Line, source.Inline))
		}
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s|%t|%v",
			item.Kind, item.URL, item.Method, item.MethodProvenance, item.Pattern, item.Partial, sources))
	}
	sort.Strings(out)
	return out
}

func countInferredKinds(items []endpoint.Endpoint, kind endpoint.EndpointKind) int {
	count := 0
	for _, item := range items {
		if item.Kind == kind {
			count++
		}
	}
	return count
}
