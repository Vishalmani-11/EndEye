// Package discovery extracts endpoints, links, forms, and parameters from
// crawled HTML and maintains a deduplicated endpoint registry.
package discovery

import (
	"errors"
	"sync"

	"endeye/internal/endpoint"
)

// Registry is a concurrency-safe, deduplicated collection of endpoints. The
// key is method, normalized URL, and auth context, so the same URL observed
// under different identities remains distinct in later milestones.
type Registry struct {
	mu    sync.Mutex
	byKey map[string]endpoint.Endpoint
	order []string
}

// NewRegistry creates an empty endpoint registry.
func NewRegistry() *Registry {
	return &Registry{byKey: make(map[string]endpoint.Endpoint)}
}

// Add validates and inserts an endpoint. Duplicate endpoints are merged so
// parameters, forms, classes, and observations discovered from multiple
// sources are retained.
func (r *Registry) Add(e endpoint.Endpoint) error {
	if r == nil {
		return errors.New("endpoint registry is nil")
	}
	if err := e.Validate(); err != nil {
		return err
	}
	key := endpointKey(e)

	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.byKey[key]; ok {
		merged := mergeEndpoint(existing, e)
		if err := merged.Validate(); err != nil {
			return err
		}
		r.byKey[key] = merged
		return nil
	}
	r.byKey[key] = cloneEndpoint(e)
	r.order = append(r.order, key)
	return nil
}

// Len returns the number of unique endpoints.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byKey)
}

// All returns deep copies of every endpoint in discovery order.
func (r *Registry) All() []endpoint.Endpoint {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]endpoint.Endpoint, 0, len(r.order))
	for _, key := range r.order {
		out = append(out, cloneEndpoint(r.byKey[key]))
	}
	return out
}

// Snapshot returns an immutable-by-copy view of the registry.
func (r *Registry) Snapshot() endpoint.Snapshot {
	return endpoint.NewSnapshot(r.All())
}

func endpointKey(e endpoint.Endpoint) string {
	return string(e.Method) + "\x00" + e.URL + "\x00" + string(e.AuthContext)
}

func mergeEndpoint(existing, incoming endpoint.Endpoint) endpoint.Endpoint {
	merged := cloneEndpoint(existing)
	merged.Parameters = mergeParameters(merged.Parameters, incoming.Parameters)
	merged.Forms = mergeForms(merged.Forms, incoming.Forms)
	merged.Classes = mergeClasses(merged.Classes, incoming.Classes)
	merged.Observations = mergeStrings(merged.Observations, incoming.Observations)
	if merged.ContentType == "" {
		merged.ContentType = incoming.ContentType
	}
	if merged.StatusCode == 0 {
		merged.StatusCode = incoming.StatusCode
	}
	return merged
}

func mergeParameters(existing, incoming []endpoint.Parameter) []endpoint.Parameter {
	out := append([]endpoint.Parameter(nil), existing...)
	seen := make(map[string]struct{}, len(out))
	for _, p := range out {
		seen[parameterKey(p)] = struct{}{}
	}
	for _, p := range incoming {
		key := parameterKey(p)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

func parameterKey(p endpoint.Parameter) string {
	return string(p.Location) + "\x00" + p.Name
}

func mergeForms(existing, incoming []endpoint.Form) []endpoint.Form {
	out := append([]endpoint.Form(nil), existing...)
	index := make(map[string]int, len(out))
	for i, f := range out {
		index[formKey(f)] = i
	}
	for _, f := range incoming {
		key := formKey(f)
		if i, ok := index[key]; ok {
			out[i].Parameters = mergeParameters(out[i].Parameters, f.Parameters)
			continue
		}
		index[key] = len(out)
		out = append(out, f)
	}
	return out
}

func formKey(f endpoint.Form) string {
	return f.Action + "\x00" + string(f.Method) + "\x00" + f.Enctype
}

func mergeClasses(existing, incoming []endpoint.Class) []endpoint.Class {
	out := append([]endpoint.Class(nil), existing...)
	seen := make(map[endpoint.Class]struct{}, len(out))
	for _, c := range out {
		seen[c] = struct{}{}
	}
	for _, c := range incoming {
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out
}

func mergeStrings(existing, incoming []string) []string {
	out := append([]string(nil), existing...)
	seen := make(map[string]struct{}, len(out))
	for _, s := range out {
		seen[s] = struct{}{}
	}
	for _, s := range incoming {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func cloneEndpoint(e endpoint.Endpoint) endpoint.Endpoint {
	clone := e
	clone.Parameters = append([]endpoint.Parameter(nil), e.Parameters...)
	clone.Observations = append([]string(nil), e.Observations...)
	clone.Classes = append([]endpoint.Class(nil), e.Classes...)
	if e.Forms != nil {
		clone.Forms = make([]endpoint.Form, len(e.Forms))
		for i, f := range e.Forms {
			clone.Forms[i] = f
			clone.Forms[i].Parameters = append([]endpoint.Parameter(nil), f.Parameters...)
		}
	}
	return clone
}
