package endpoint

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestMethodRequestable(t *testing.T) {
	tests := []struct {
		method Method
		want   bool
	}{
		{MethodGET, true},
		{MethodHEAD, true},
		{MethodOPTIONS, true},
		{MethodPOST, false},
		{MethodPUT, false},
		{MethodPATCH, false},
		{MethodDELETE, false},
		{Method("TRACE"), false},
	}
	for _, tt := range tests {
		t.Run(string(tt.method), func(t *testing.T) {
			if got := tt.method.Requestable(); got != tt.want {
				t.Fatalf("Requestable() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHardRuleSafeMethodsOnly(t *testing.T) {
	for _, m := range []Method{MethodGET, MethodHEAD, MethodOPTIONS} {
		if !m.Requestable() {
			t.Fatalf("%s must be requestable", m)
		}
	}
	for _, m := range []Method{MethodPOST, MethodPUT, MethodPATCH, MethodDELETE} {
		if m.Requestable() {
			t.Fatalf("%s must never be requestable", m)
		}
	}
}

func TestEndpointValidate(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	valid := Endpoint{
		URL:          "https://example.com/a?x=1",
		Method:       MethodGET,
		Source:       SourceHTML,
		AuthContext:  AuthAnonymous,
		DiscoveredAt: now,
		StatusCode:   200,
		Parameters: []Parameter{
			{Name: "x", Location: LocationQuery, Type: TypeString},
		},
		Forms: []Form{{
			Action: "/submit",
			Method: MethodPOST,
			Parameters: []Parameter{
				{Name: "csrf", Location: LocationBody, Type: TypeString},
			},
		}},
		Classes: []Class{ClassPage},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid endpoint rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Endpoint)
	}{
		{name: "unnormalized URL", mutate: func(e *Endpoint) { e.URL = "https://EXAMPLE.com/a?x=1" }},
		{name: "bad method", mutate: func(e *Endpoint) { e.Method = Method("TRACE") }},
		{name: "bad source", mutate: func(e *Endpoint) { e.Source = Source("guess") }},
		{name: "bad auth context", mutate: func(e *Endpoint) { e.AuthContext = AuthContext("nobody") }},
		{name: "zero time", mutate: func(e *Endpoint) { e.DiscoveredAt = time.Time{} }},
		{name: "bad status", mutate: func(e *Endpoint) { e.StatusCode = 700 }},
		{name: "duplicate parameter", mutate: func(e *Endpoint) {
			e.Parameters = append(e.Parameters, e.Parameters[0])
		}},
		{name: "bad parameter", mutate: func(e *Endpoint) { e.Parameters[0].Type = ParameterType("float") }},
		{name: "bad form method", mutate: func(e *Endpoint) { e.Forms[0].Method = Method("SUBMIT") }},
		{name: "bad class", mutate: func(e *Endpoint) { e.Classes[0] = Class("weird") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clone := valid
			clone.Parameters = append([]Parameter(nil), valid.Parameters...)
			clone.Forms = append([]Form(nil), valid.Forms...)
			clone.Forms[0].Parameters = append([]Parameter(nil), valid.Forms[0].Parameters...)
			clone.Classes = append([]Class(nil), valid.Classes...)
			tt.mutate(&clone)
			if err := clone.Validate(); err == nil {
				t.Fatal("invalid endpoint accepted")
			}
		})
	}
}

func TestSnapshotIsDeepCopy(t *testing.T) {
	original := []Endpoint{{
		URL:          "https://example.com/",
		Method:       MethodGET,
		Source:       SourceHTML,
		AuthContext:  AuthAnonymous,
		DiscoveredAt: time.Now(),
		Parameters:   []Parameter{{Name: "x", Location: LocationQuery, Type: TypeString}},
		Forms: []Form{{
			Action:     "/go",
			Method:     MethodPOST,
			Parameters: []Parameter{{Name: "y", Location: LocationBody, Type: TypeString}},
		}},
		Classes: []Class{ClassPage},
	}}
	snapshot := NewSnapshot(original)
	original[0].URL = "https://evil.example/"
	original[0].Parameters[0].Name = "mutated"
	original[0].Forms[0].Parameters[0].Name = "mutated"
	original[0].Classes[0] = ClassUnknown

	got, ok := snapshot.At(0)
	if !ok {
		t.Fatal("endpoint missing")
	}
	if got.URL != "https://example.com/" {
		t.Fatalf("URL mutated: %q", got.URL)
	}
	if got.Parameters[0].Name != "x" || got.Forms[0].Parameters[0].Name != "y" || got.Classes[0] != ClassPage {
		t.Fatal("nested slices were not copied")
	}

	all := snapshot.All()
	all[0].Parameters[0].Name = "changed again"
	again, _ := snapshot.At(0)
	if again.Parameters[0].Name != "x" {
		t.Fatal("All returned shared storage")
	}
}

var endpointTestTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func inferredClientRoute() Endpoint {
	return Endpoint{
		URL:              "https://example.com/",
		Source:           SourceJS,
		AuthContext:      AuthAnonymous,
		DiscoveredAt:     endpointTestTime,
		Kind:             EndpointKindClientRoute,
		MethodProvenance: MethodProvenanceUnknown,
		Pattern:          "#/login",
		Inferred:         true,
		Sources: []EndpointSource{{
			Type: SourceJS,
			File: "https://example.com/app.js",
			Line: 12,
		}},
	}
}

func TestEndpointValidateInferred(t *testing.T) {
	valid := inferredClientRoute()
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid inferred endpoint rejected: %v", err)
	}
	if valid.Requestable() {
		t.Fatal("inferred endpoint must never be requestable")
	}

	tests := []struct {
		name    string
		mutate  func(*Endpoint)
		wantErr bool
	}{
		{name: "unknown empty method is valid", mutate: func(*Endpoint) {}},
		{name: "known observed method is valid", mutate: func(e *Endpoint) {
			e.Method = MethodGET
			e.MethodProvenance = MethodProvenanceObserved
			e.Kind = EndpointKindAPICall
			e.Pattern = ""
		}},
		{name: "non-inferred empty method is invalid", mutate: func(e *Endpoint) {
			e.Inferred = false
			e.Source = SourceHTML
			e.Kind = ""
			e.MethodProvenance = ""
			e.Pattern = ""
		}, wantErr: true},
		{name: "inferred status code is invalid", mutate: func(e *Endpoint) { e.StatusCode = 200 }, wantErr: true},
		{name: "inferred bad kind is invalid", mutate: func(e *Endpoint) { e.Kind = EndpointKind("route") }, wantErr: true},
		{name: "inferred source must be javascript", mutate: func(e *Endpoint) { e.Source = SourceHTML }, wantErr: true},
		{name: "unknown provenance with method is invalid", mutate: func(e *Endpoint) { e.Method = MethodGET }, wantErr: true},
		{name: "inferred empty provenance is invalid", mutate: func(e *Endpoint) { e.MethodProvenance = "" }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clone := valid
			clone.Sources = append([]EndpointSource(nil), valid.Sources...)
			tt.mutate(&clone)
			err := clone.Validate()
			if tt.wantErr && err == nil {
				t.Fatal("invalid inferred endpoint accepted")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("valid inferred endpoint rejected: %v", err)
			}
		})
	}
}

func TestObservedEndpointJSONUnchanged(t *testing.T) {
	e := Endpoint{
		URL:          "https://example.com/a",
		Method:       MethodGET,
		Source:       SourceHTML,
		AuthContext:  AuthAnonymous,
		DiscoveredAt: endpointTestTime,
	}
	got, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"url":"https://example.com/a","method":"GET","source":"html","auth_context":"anonymous","discovered_at":"2026-12-02T12:00:00Z"}`
	if string(got) != want {
		t.Fatalf("observed JSON changed:\n got %s\nwant %s", got, want)
	}
}

func TestSnapshotSeparatesInferredEndpoints(t *testing.T) {
	observed := Endpoint{
		URL:          "https://example.com/",
		Method:       MethodGET,
		Source:       SourceHTML,
		AuthContext:  AuthAnonymous,
		DiscoveredAt: endpointTestTime,
		StatusCode:   200,
	}
	other := inferredClientRoute()
	other.Pattern = "#/admin"
	other.Sources = []EndpointSource{{Type: SourceJS, File: "https://example.com/b.js", Line: 3}}
	snapshot := NewSnapshot([]Endpoint{observed, inferredClientRoute(), other})

	if snapshot.Len() != 1 {
		t.Fatalf("Len() = %d, want 1 observed endpoint", snapshot.Len())
	}
	all := snapshot.All()
	if len(all) != 1 || all[0].URL != observed.URL || all[0].Inferred {
		t.Fatalf("All() = %+v, want only the observed endpoint", all)
	}
	if _, ok := snapshot.At(1); ok {
		t.Fatal("At(1) exposed an inferred endpoint")
	}
	inferred := snapshot.Inferred()
	if len(inferred) != 2 {
		t.Fatalf("Inferred() length = %d, want 2", len(inferred))
	}
	if inferred[0].Pattern != "#/admin" || inferred[1].Pattern != "#/login" {
		t.Fatalf("Inferred() is not deterministically sorted: %q, %q", inferred[0].Pattern, inferred[1].Pattern)
	}

	withObservations := snapshot.WithObservations([]Observation{{URL: observed.URL, Method: MethodGET, Text: "note"}})
	if len(withObservations.Inferred()) != 2 {
		t.Fatal("WithObservations dropped inferred endpoints")
	}

	inferred[0].Sources[0].File = "mutated.js"
	inferred[0].Pattern = "mutated"
	again := snapshot.Inferred()
	if again[0].Sources[0].File != "https://example.com/b.js" || again[0].Pattern != "#/admin" {
		t.Fatal("Inferred() returned shared storage")
	}
}

func TestObservedOnlyConsumersUnaffected(t *testing.T) {
	observed := []Endpoint{{
		URL:          "https://example.com/a",
		Method:       MethodGET,
		Source:       SourceHTML,
		AuthContext:  AuthAnonymous,
		DiscoveredAt: endpointTestTime,
		StatusCode:   200,
	}}
	withInferred := append(append([]Endpoint(nil), observed...), inferredClientRoute())
	before := NewSnapshot(observed)
	after := NewSnapshot(withInferred)
	if !reflect.DeepEqual(before.All(), after.All()) {
		t.Fatalf("observed view changed:\n before %+v\n after %+v", before.All(), after.All())
	}
	if before.Len() != after.Len() {
		t.Fatalf("Len() changed: %d != %d", before.Len(), after.Len())
	}
}
