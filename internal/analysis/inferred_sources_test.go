package analysis

import (
	"context"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/observation"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

func TestInferredSourceTypesAreValid(t *testing.T) {
	manager, err := scope.NewImplicitManager("https://example.com/", false)
	if err != nil {
		t.Fatalf("scope manager: %v", err)
	}
	page := endpoint.Endpoint{
		URL:          "https://example.com/",
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: analysisTime,
	}
	script := observation.Script{
		URL:       "https://example.com/app.js",
		SourceURL: page.URL,
		Source: `fetch("/api/fetch");
			const xhr = new XMLHttpRequest(); xhr.open("GET", "/api/xhr");
			axios.get("/api/axios");
			$.get("/api/jquery");
			$http.get("/api/angular");
			new WebSocket("/ws");
			new EventSource("/events");
			window.location.href = "/nav";
			const routes = [{path: "router", component: RouterComponent}];
			const hash = "#/hash";`,
		Discovered: analysisTime,
	}
	engine, err := New(nil, analysisClock{now: analysisTime})
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Analyze(context.Background(), core.ScanInput{
		Target:    "https://example.com/",
		Endpoints: endpoint.NewSnapshot([]endpoint.Endpoint{page}),
		Scripts:   []observation.Script{script},
		Scope:     manager,
		Clock:     analysisClock{now: analysisTime},
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}

	got := make(map[endpoint.Source]bool)
	for _, item := range result.InferredEndpoints {
		if len(item.Sources) == 0 {
			t.Fatalf("inferred endpoint has no sources: %+v", item)
		}
		for _, source := range item.Sources {
			if !source.Type.Valid() {
				t.Errorf("produced source type %q is not valid", source.Type)
			}
			got[source.Type] = true
		}
	}
	want := []endpoint.Source{
		"js:fetch",
		"js:xhr",
		"js:axios",
		"js:jquery",
		"js:angular",
		"js:websocket",
		"js:eventsource",
		"js:navigation",
		"js:router",
		"js:client-route",
	}
	for _, source := range want {
		if !got[source] {
			t.Errorf("derivation did not produce source type %q", source)
		}
	}
	if len(result.InferredEndpoints) != len(want) {
		t.Fatalf("inferred endpoints = %d, want %d", len(result.InferredEndpoints), len(want))
	}
}
