package endpoint

import (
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
