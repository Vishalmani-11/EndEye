package analysis

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/observation"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

func inferredTestInput(t *testing.T) core.ScanInput {
	t.Helper()
	manager, err := scope.NewImplicitManager("https://example.com/", false)
	if err != nil {
		t.Fatalf("scope manager: %v", err)
	}
	page := endpoint.Endpoint{
		URL:          "https://example.com/page",
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: analysisTime,
	}
	app := observation.Script{
		URL:        "https://example.com/app.js",
		SourceURL:  page.URL,
		Source:     `fetch("/api/users"); fetch("/api/items", {method: "POST"}); fetch("/api/dynamic", {method: verb}); axios.post("/api/orders", body); fetch(` + "`" + `/api/users/${id}` + "`" + `); fetch("/api/search?q=hello&lang=en"); window.location.href = "/account"; const h = "#/login"; new WebSocket("/socket"); new EventSource("/events"); fetch("https://example.com/api/abs"); fetch("https://cdn.example.net/lib/x?token=SECRET"); fetch("//cdn2.example.net/y");`,
		Discovered: analysisTime,
	}
	vendor := observation.Script{
		URL:        "https://example.com/assets/jquery.min.js",
		SourceURL:  page.URL,
		Source:     `$.ajax("/vendor/hidden");`,
		Discovered: analysisTime,
	}
	return core.ScanInput{
		Target:    "https://example.com/",
		Endpoints: endpoint.NewSnapshot([]endpoint.Endpoint{page}),
		Scripts:   []observation.Script{app, vendor},
		Scope:     manager,
		Clock:     analysisClock{now: analysisTime},
	}
}

func TestAnalyzeDerivesInferredEndpoints(t *testing.T) {
	engine, err := New(nil, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Analyze(context.Background(), inferredTestInput(t))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}

	byPattern := make(map[string]endpoint.Endpoint)
	for _, item := range result.InferredEndpoints {
		if err := item.Validate(); err != nil {
			t.Fatalf("inferred endpoint failed validation: %+v: %v", item, err)
		}
		if item.Requestable() {
			t.Fatalf("inferred endpoint is requestable: %+v", item)
		}
		if item.Inferred != true || item.StatusCode != 0 || item.Source != endpoint.SourceJS {
			t.Fatalf("inferred flags wrong: %+v", item)
		}
		byPattern[item.Pattern] = item
	}

	defaulted := byPattern["/api/users"]
	if defaulted.Method != endpoint.MethodGET || defaulted.MethodProvenance != endpoint.MethodProvenanceDefault || defaulted.Kind != endpoint.EndpointKindAPICall {
		t.Fatalf("default-method fetch = %+v", defaulted)
	}
	unknown := byPattern["/api/dynamic"]
	if unknown.Method != "" || unknown.MethodProvenance != endpoint.MethodProvenanceUnknown || unknown.Kind != endpoint.EndpointKindAPICall {
		t.Fatalf("unknown-method fetch = %+v", unknown)
	}
	post := byPattern["/api/items"]
	if post.Method != endpoint.MethodPOST || post.MethodProvenance != endpoint.MethodProvenanceObserved {
		t.Fatalf("fetch POST = %+v", post)
	}
	axios := byPattern["/api/orders"]
	if axios.Method != endpoint.MethodPOST || axios.MethodProvenance != endpoint.MethodProvenanceObserved {
		t.Fatalf("axios POST = %+v", axios)
	}
	template := byPattern["/api/users/{id}"]
	if !template.Partial || template.URL != "https://example.com/" || template.MethodProvenance != endpoint.MethodProvenanceDefault {
		t.Fatalf("template endpoint = %+v", template)
	}
	search := byPattern["/api/search"]
	if got := parameterNames(search.Parameters); !reflect.DeepEqual(got, []string{"lang", "q"}) {
		t.Fatalf("search parameters = %v", got)
	}
	clientRoute := byPattern["#/login"]
	if clientRoute.Kind != endpoint.EndpointKindClientRoute || clientRoute.URL != "https://example.com/" {
		t.Fatalf("client route = %+v", clientRoute)
	}
	navigation := byPattern["/account"]
	if navigation.Kind != endpoint.EndpointKindAPIString {
		t.Fatalf("navigation = %+v", navigation)
	}
	if socket := byPattern["/socket"]; socket.Kind != endpoint.EndpointKindWebSocket {
		t.Fatalf("websocket = %+v", socket)
	}
	events := byPattern["/events"]
	if events.Kind != endpoint.EndpointKindWebSocket || len(events.Sources) != 1 || events.Sources[0].Type != endpoint.Source("js:eventsource") {
		t.Fatalf("eventsource = %+v", events)
	}
	absolute := byPattern["/api/abs"]
	if absolute.URL != "https://example.com/api/abs" || absolute.Kind != endpoint.EndpointKindAPICall {
		t.Fatalf("absolute first-party = %+v", absolute)
	}
	if _, ok := byPattern["/vendor/hidden"]; ok {
		t.Fatal("vendor file produced an inferred endpoint")
	}
	if _, ok := byPattern["/lib/x"]; ok {
		t.Fatal("external endpoint was derived")
	}

	if want := []string{"cdn.example.net", "cdn2.example.net"}; !reflect.DeepEqual(result.ExternalHosts, want) {
		t.Fatalf("ExternalHosts = %v, want %v", result.ExternalHosts, want)
	}
	if result.JSDerivedEndpoints != len(result.InferredEndpoints) {
		t.Fatalf("JSDerivedEndpoints = %d, endpoints = %d", result.JSDerivedEndpoints, len(result.InferredEndpoints))
	}
	if result.ClientRoutes != 1 || result.WebSockets != 2 || result.PartialRoutes != 1 {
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

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, forbidden := range []string{"SECRET", "/lib/x", "cdn2.example.net/y", "token"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("result leaked %q: %s", forbidden, text)
		}
	}

	again, err := engine.Analyze(context.Background(), inferredTestInput(t))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result, again) {
		t.Fatal("inferred analysis is not deterministic")
	}
}

func parameterNames(items []endpoint.Parameter) []string {
	names := make([]string, 0, len(items))
	for _, item := range items {
		names = append(names, item.Name)
	}
	return names
}
