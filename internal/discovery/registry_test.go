package discovery

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

func observedFixture(url string) endpoint.Endpoint {
	return endpoint.Endpoint{
		URL:          url,
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: testTime,
		StatusCode:   200,
		ContentType:  "text/html",
		Sources: []endpoint.EndpointSource{{
			Type: endpoint.SourceHTML,
			File: url,
		}},
	}
}

func inferredCall(url, pattern string, method endpoint.Method, provenance endpoint.MethodProvenance, file string, line int) endpoint.Endpoint {
	return endpoint.Endpoint{
		URL:              url,
		Method:           method,
		Source:           endpoint.SourceJS,
		AuthContext:      endpoint.AuthAnonymous,
		DiscoveredAt:     testTime,
		Kind:             endpoint.EndpointKindAPICall,
		MethodProvenance: provenance,
		Pattern:          pattern,
		Inferred:         true,
		Sources: []endpoint.EndpointSource{{
			Type: endpoint.SourceJS,
			File: file,
			Line: line,
		}},
	}
}

func TestRegistryClientRouteDoesNotMergeWithObserved(t *testing.T) {
	root := observedFixture("https://example.com/")
	route := endpoint.Endpoint{
		URL:              "https://example.com/",
		Method:           endpoint.MethodGET,
		Source:           endpoint.SourceJS,
		AuthContext:      endpoint.AuthAnonymous,
		DiscoveredAt:     testTime,
		Kind:             endpoint.EndpointKindClientRoute,
		MethodProvenance: endpoint.MethodProvenanceDefault,
		Pattern:          "#/login",
		Inferred:         true,
		Sources: []endpoint.EndpointSource{{
			Type: endpoint.SourceJS,
			File: "https://example.com/app.js",
			Line: 4,
		}},
	}

	tests := []struct {
		name string
		add  []endpoint.Endpoint
	}{
		{name: "observed first", add: []endpoint.Endpoint{root, route}},
		{name: "inferred first", add: []endpoint.Endpoint{route, root}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewRegistry()
			for _, e := range tt.add {
				if err := r.Add(e); err != nil {
					t.Fatal(err)
				}
			}
			if r.Len() != 1 {
				t.Fatalf("Len() = %d, want 1 observed endpoint", r.Len())
			}
			all := r.All()
			if len(all) != 1 || all[0].Inferred || all[0].Sources[0].Type != endpoint.SourceHTML {
				t.Fatalf("client route leaked into observed endpoints: %+v", all)
			}
			inferred := r.Snapshot().Inferred()
			if len(inferred) != 1 || inferred[0].Pattern != "#/login" || inferred[0].Kind != endpoint.EndpointKindClientRoute {
				t.Fatalf("client route not kept separate: %+v", inferred)
			}
		})
	}
}

func TestRegistryInferredKeyIncludesOrigin(t *testing.T) {
	pattern := "/api/users/{id}"
	tests := []struct {
		name string
		add  []endpoint.Endpoint
		want int
	}{
		{
			name: "same pattern on two hosts stays two endpoints",
			add: []endpoint.Endpoint{
				inferredCall("https://a.example/", pattern, endpoint.MethodGET, endpoint.MethodProvenanceDefault, "https://a.example/app.js", 1),
				inferredCall("https://b.example/", pattern, endpoint.MethodGET, endpoint.MethodProvenanceDefault, "https://b.example/app.js", 1),
			},
			want: 2,
		},
		{
			name: "same pattern on one host stays one endpoint",
			add: []endpoint.Endpoint{
				inferredCall("https://a.example/", pattern, endpoint.MethodGET, endpoint.MethodProvenanceDefault, "https://a.example/app.js", 1),
				inferredCall("https://a.example/", pattern, endpoint.MethodGET, endpoint.MethodProvenanceDefault, "https://a.example/other.js", 2),
			},
			want: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewRegistry()
			for _, e := range tt.add {
				if err := r.Add(e); err != nil {
					t.Fatal(err)
				}
			}
			if got := len(r.Snapshot().Inferred()); got != tt.want {
				t.Fatalf("Inferred() length = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestRegistryInferredDedupAndSources(t *testing.T) {
	first := inferredCall("https://example.com/api/users", "", endpoint.MethodGET, endpoint.MethodProvenanceObserved, "https://example.com/app.js", 20)
	second := inferredCall("https://example.com/api/users", "", endpoint.MethodGET, endpoint.MethodProvenanceObserved, "https://example.com/app.js", 10)
	duplicate := second

	tests := []struct {
		name string
		add  []endpoint.Endpoint
	}{
		{name: "forward", add: []endpoint.Endpoint{first, second, duplicate}},
		{name: "reverse", add: []endpoint.Endpoint{duplicate, second, first}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewRegistry()
			for _, e := range tt.add {
				if err := r.Add(e); err != nil {
					t.Fatal(err)
				}
			}
			if r.Len() != 0 {
				t.Fatalf("Len() = %d, inferred endpoint leaked into observed view", r.Len())
			}
			inferred := r.Snapshot().Inferred()
			if len(inferred) != 1 {
				t.Fatalf("Inferred() length = %d, want 1", len(inferred))
			}
			sources := inferred[0].Sources
			if len(sources) != 2 {
				t.Fatalf("Sources = %+v, want two deduplicated sources", sources)
			}
			if sources[0].Line != 10 || sources[1].Line != 20 {
				t.Fatalf("Sources are not deterministically sorted: %+v", sources)
			}
		})
	}
}

func TestRegistryObservedAndInferredPromotion(t *testing.T) {
	observed := observedFixture("https://example.com/api/users")
	inferred := inferredCall("https://example.com/api/users", "", endpoint.MethodGET, endpoint.MethodProvenanceObserved, "https://example.com/app.js", 7)

	tests := []struct {
		name string
		add  []endpoint.Endpoint
	}{
		{name: "observed first", add: []endpoint.Endpoint{observed, inferred}},
		{name: "inferred first", add: []endpoint.Endpoint{inferred, observed}},
	}
	results := make(map[string][]endpoint.Endpoint)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewRegistry()
			for _, e := range tt.add {
				if err := r.Add(e); err != nil {
					t.Fatal(err)
				}
			}
			if r.Len() != 1 {
				t.Fatalf("Len() = %d, want 1", r.Len())
			}
			if got := r.Snapshot().Inferred(); len(got) != 0 {
				t.Fatalf("promoted endpoint still inferred: %+v", got)
			}
			all := r.All()
			if len(all) != 1 || all[0].Inferred {
				t.Fatalf("All() = %+v, want one observed endpoint", all)
			}
			if all[0].StatusCode != observed.StatusCode || all[0].ContentType != observed.ContentType {
				t.Fatalf("observed fields changed: %+v", all[0])
			}
			if len(all[0].Sources) != 2 {
				t.Fatalf("Sources = %+v, want observed plus JS", all[0].Sources)
			}
			if all[0].Sources[0].Type != endpoint.SourceHTML || all[0].Sources[1].Type != endpoint.SourceJS {
				t.Fatalf("Sources not merged deterministically: %+v", all[0].Sources)
			}
			results[tt.name] = all
		})
	}
	if !reflect.DeepEqual(results["observed first"], results["inferred first"]) {
		t.Fatalf("order changed the registry:\n observed first %+v\n inferred first %+v", results["observed first"], results["inferred first"])
	}
}

func TestRegistryPatternStaysRaw(t *testing.T) {
	pattern := inferredCall("https://example.com/", "/api/users/{id}", endpoint.MethodGET, endpoint.MethodProvenanceDefault, "https://example.com/app.js", 3)
	concrete := inferredCall("https://example.com/api/users/42", "", endpoint.MethodGET, endpoint.MethodProvenanceDefault, "https://example.com/app.js", 9)
	r := NewRegistry()
	for _, e := range []endpoint.Endpoint{concrete, pattern} {
		if err := r.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	inferred := r.Snapshot().Inferred()
	if len(inferred) != 2 {
		t.Fatalf("Inferred() length = %d, want pattern and concrete kept separate", len(inferred))
	}
	var found bool
	for _, e := range inferred {
		if e.Pattern == "/api/users/{id}" {
			found = true
		}
	}
	if !found {
		t.Fatalf("raw pattern missing: %+v", inferred)
	}
	data, err := json.Marshal(inferred)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"/api/users/{id}"`)) {
		t.Fatalf("pattern was escaped or rewritten: %s", data)
	}
}

func TestRegistryUnknownMethodStaysUnknown(t *testing.T) {
	e := inferredCall("https://example.com/api/search", "", "", endpoint.MethodProvenanceUnknown, "https://example.com/app.js", 5)
	r := NewRegistry()
	if err := r.Add(e); err != nil {
		t.Fatal(err)
	}
	inferred := r.Snapshot().Inferred()
	if len(inferred) != 1 {
		t.Fatalf("Inferred() length = %d, want 1", len(inferred))
	}
	if inferred[0].Method != "" || inferred[0].MethodProvenance != endpoint.MethodProvenanceUnknown {
		t.Fatalf("unknown method was invented: %+v", inferred[0])
	}
	if inferred[0].Requestable() {
		t.Fatal("unknown inferred endpoint is requestable")
	}
}

func TestRegistryReturnsDeepCopies(t *testing.T) {
	r := NewRegistry()
	if err := r.Add(observedFixture("https://example.com/")); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(inferredCall("https://example.com/api", "", endpoint.MethodGET, endpoint.MethodProvenanceObserved, "https://example.com/app.js", 1)); err != nil {
		t.Fatal(err)
	}

	all := r.All()
	all[0].Sources[0].File = "mutated.html"
	if got := r.All()[0].Sources[0].File; got != "https://example.com/" {
		t.Fatalf("All() shared storage: %q", got)
	}

	snapshot := r.Snapshot()
	inferred := snapshot.Inferred()
	inferred[0].Sources[0].File = "mutated.js"
	inferred[0].Pattern = "mutated"
	again := snapshot.Inferred()
	if again[0].Sources[0].File != "https://example.com/app.js" || again[0].Pattern != "" {
		t.Fatalf("Inferred() shared storage: %+v", again[0])
	}
}

func TestRegistrySnapshotObservedViewUnchanged(t *testing.T) {
	r := NewRegistry()
	observed := []endpoint.Endpoint{
		observedFixture("https://example.com/"),
		observedFixture("https://example.com/login"),
	}
	for _, e := range observed {
		if err := r.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	before := r.Snapshot()
	if err := r.Add(inferredCall("https://example.com/api/secret", "", endpoint.MethodPOST, endpoint.MethodProvenanceObserved, "https://example.com/app.js", 2)); err != nil {
		t.Fatal(err)
	}
	after := r.Snapshot()
	if !reflect.DeepEqual(before.All(), after.All()) {
		t.Fatalf("observed view changed:\n before %+v\n after %+v", before.All(), after.All())
	}
	if before.Len() != after.Len() || after.Len() != len(observed) {
		t.Fatalf("Len() changed: before %d after %d want %d", before.Len(), after.Len(), len(observed))
	}
	if len(after.Inferred()) != 1 {
		t.Fatalf("Inferred() length = %d, want 1", len(after.Inferred()))
	}
}
