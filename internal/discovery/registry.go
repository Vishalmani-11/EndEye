// Package discovery extracts endpoints, links, forms, and parameters from
// crawled HTML and maintains a deduplicated endpoint registry.
package discovery

import (
	"errors"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

// Registry is a concurrency-safe, deduplicated collection of endpoints. The
// observed key is method, normalized URL, and auth context, so the same URL
// observed under different identities remains distinct in later milestones.
// Inferred endpoints use a separate key and are never returned by Len or All.
type Registry struct {
	mu            sync.Mutex
	byKey         map[string]endpoint.Endpoint
	order         []string
	inferredByKey map[string]endpoint.Endpoint
	inferredOrder []string
}

// NewRegistry creates an empty endpoint registry.
func NewRegistry() *Registry {
	return &Registry{
		byKey:         make(map[string]endpoint.Endpoint),
		inferredByKey: make(map[string]endpoint.Endpoint),
	}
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

	r.mu.Lock()
	defer r.mu.Unlock()
	if e.Inferred {
		return r.addInferredLocked(e)
	}
	return r.addObservedLocked(e)
}

func (r *Registry) addObservedLocked(e endpoint.Endpoint) error {
	e = r.promoteInferredLocked(e)
	key := endpointKey(e)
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

func (r *Registry) addInferredLocked(e endpoint.Endpoint) error {
	if key := r.matchingObservedKeyLocked(e); key != "" {
		observed := r.byKey[key]
		observed.Sources = mergeSources(observed.Sources, e.Sources)
		if err := observed.Validate(); err != nil {
			return err
		}
		r.byKey[key] = observed
		return nil
	}
	key := inferredKey(e)
	if existing, ok := r.inferredByKey[key]; ok {
		merged := mergeInferredEndpoint(existing, e)
		if err := merged.Validate(); err != nil {
			return err
		}
		r.inferredByKey[key] = merged
		return nil
	}
	r.inferredByKey[key] = cloneEndpoint(e)
	r.inferredOrder = append(r.inferredOrder, key)
	return nil
}

// promoteInferredLocked removes inferred entries that a newly observed
// endpoint proves real, appending their sources to the observed record.
func (r *Registry) promoteInferredLocked(observed endpoint.Endpoint) endpoint.Endpoint {
	if len(r.inferredByKey) == 0 {
		return observed
	}
	kept := r.inferredOrder[:0]
	for _, key := range r.inferredOrder {
		inferred, ok := r.inferredByKey[key]
		if !ok {
			continue
		}
		if inferredMatchesObserved(inferred, observed) {
			observed.Sources = mergeSources(observed.Sources, inferred.Sources)
			delete(r.inferredByKey, key)
			continue
		}
		kept = append(kept, key)
	}
	r.inferredOrder = kept
	return observed
}

func (r *Registry) matchingObservedKeyLocked(inferred endpoint.Endpoint) string {
	if !inferredCanPromote(inferred) {
		return ""
	}
	key := endpointKey(inferred)
	if _, ok := r.byKey[key]; ok {
		return key
	}
	return ""
}

func inferredMatchesObserved(inferred, observed endpoint.Endpoint) bool {
	if !inferredCanPromote(inferred) {
		return false
	}
	return inferred.Method == observed.Method &&
		inferred.URL == observed.URL &&
		inferred.AuthContext == observed.AuthContext
}

func inferredCanPromote(e endpoint.Endpoint) bool {
	if !e.Inferred || e.Kind != endpoint.EndpointKindAPICall {
		return false
	}
	if e.Partial || (e.Pattern != "" && strings.Contains(e.Pattern, "{")) {
		return false
	}
	switch e.MethodProvenance {
	case endpoint.MethodProvenanceObserved, endpoint.MethodProvenanceDefault:
		return e.Method.Valid()
	default:
		return false
	}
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

// All returns deep copies of every observed endpoint in discovery order.
func (r *Registry) All() []endpoint.Endpoint {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.allLocked()
}

func (r *Registry) allLocked() []endpoint.Endpoint {
	out := make([]endpoint.Endpoint, 0, len(r.order))
	for _, key := range r.order {
		out = append(out, cloneEndpoint(r.byKey[key]))
	}
	return out
}

func (r *Registry) inferredLocked() []endpoint.Endpoint {
	out := make([]endpoint.Endpoint, 0, len(r.inferredOrder))
	for _, key := range r.inferredOrder {
		out = append(out, cloneEndpoint(r.inferredByKey[key]))
	}
	return out
}

// Snapshot returns an immutable-by-copy view of the registry. Observed and
// inferred endpoints are separated so existing Snapshot consumers are
// unaffected.
func (r *Registry) Snapshot() endpoint.Snapshot {
	if r == nil {
		return endpoint.Snapshot{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return endpoint.NewSnapshot(r.allLocked()).WithInferred(r.inferredLocked())
}

func endpointKey(e endpoint.Endpoint) string {
	return string(e.Method) + "\x00" + e.URL + "\x00" + string(e.AuthContext)
}

// inferredKey is deliberately disjoint from endpointKey. Client routes and
// pattern endpoints are identified by their raw pattern because NormalizeURL
// clears fragments and escapes braces. Concrete paths use the normalized URL.
// The origin keeps the same pattern on different hosts distinct.
func inferredKey(e endpoint.Endpoint) string {
	identity := e.URL
	if e.Pattern != "" {
		identity = "pattern:" + e.Pattern
	}
	partial := "0"
	if e.Partial {
		partial = "1"
	}
	return "inferred\x00" + string(e.Kind) + "\x00" + string(e.Method) + "\x00" +
		string(e.MethodProvenance) + "\x00" + inferredOrigin(e.URL) + "\x00" +
		identity + "\x00" + string(e.AuthContext) + "\x00" + partial
}

func inferredOrigin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func mergeEndpoint(existing, incoming endpoint.Endpoint) endpoint.Endpoint {
	merged := cloneEndpoint(existing)
	merged.Parameters = mergeParameters(merged.Parameters, incoming.Parameters)
	merged.Forms = mergeForms(merged.Forms, incoming.Forms)
	merged.Classes = mergeClasses(merged.Classes, incoming.Classes)
	merged.Observations = mergeStrings(merged.Observations, incoming.Observations)
	merged.Sources = mergeSources(merged.Sources, incoming.Sources)
	if merged.ContentType == "" {
		merged.ContentType = incoming.ContentType
	}
	if merged.StatusCode == 0 {
		merged.StatusCode = incoming.StatusCode
	}
	return merged
}

func mergeInferredEndpoint(existing, incoming endpoint.Endpoint) endpoint.Endpoint {
	merged := cloneEndpoint(existing)
	merged.Parameters = mergeParameters(merged.Parameters, incoming.Parameters)
	merged.Classes = mergeClasses(merged.Classes, incoming.Classes)
	merged.Observations = mergeStrings(merged.Observations, incoming.Observations)
	merged.Sources = mergeSources(merged.Sources, incoming.Sources)
	return merged
}

// mergeSources deduplicates source references and sorts them deterministically,
// so the registry result never depends on discovery order.
func mergeSources(existing, incoming []endpoint.EndpointSource) []endpoint.EndpointSource {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	seen := make(map[endpoint.EndpointSource]struct{}, len(existing)+len(incoming))
	out := make([]endpoint.EndpointSource, 0, len(existing)+len(incoming))
	for _, source := range existing {
		if _, ok := seen[source]; ok {
			continue
		}
		seen[source] = struct{}{}
		out = append(out, source)
	}
	for _, source := range incoming {
		if _, ok := seen[source]; ok {
			continue
		}
		seen[source] = struct{}{}
		out = append(out, source)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return !out[i].Inline && out[j].Inline
	})
	return out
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
	clone.Sources = append([]endpoint.EndpointSource(nil), e.Sources...)
	if e.Forms != nil {
		clone.Forms = make([]endpoint.Form, len(e.Forms))
		for i, f := range e.Forms {
			clone.Forms[i] = f
			clone.Forms[i].Parameters = append([]endpoint.Parameter(nil), f.Parameters...)
		}
	}
	return clone
}
