package endpoint

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Method is an HTTP method. EndEye may record state-changing form methods,
// but it only ever sends Requestable methods.
type Method string

const (
	MethodGET     Method = "GET"
	MethodHEAD    Method = "HEAD"
	MethodOPTIONS Method = "OPTIONS"
	MethodPOST    Method = "POST"
	MethodPUT     Method = "PUT"
	MethodPATCH   Method = "PATCH"
	MethodDELETE  Method = "DELETE"
)

// Valid reports whether m is a method understood by EndEye.
func (m Method) Valid() bool {
	switch m {
	case MethodGET, MethodHEAD, MethodOPTIONS, MethodPOST, MethodPUT, MethodPATCH, MethodDELETE:
		return true
	default:
		return false
	}
}

// Requestable reports whether EndEye is allowed to send this method. This is
// the single policy point for hard rule 2; state-changing methods may be
// represented as discovered endpoints/forms but must never be requested.
func (m Method) Requestable() bool {
	switch m {
	case MethodGET, MethodHEAD, MethodOPTIONS:
		return true
	default:
		return false
	}
}

// Source identifies how an endpoint was discovered.
type Source string

const (
	SourceHTML   Source = "html"
	SourceForm   Source = "form"
	SourceJS     Source = "javascript"
	SourceHeader Source = "header"
	SourceManual Source = "manual"
)

// Valid reports whether s is a known source.
func (s Source) Valid() bool {
	switch s {
	case SourceHTML, SourceForm, SourceJS, SourceHeader, SourceManual:
		return true
	default:
		return false
	}
}

// AuthContext identifies the identity that observed an endpoint.
type AuthContext string

const (
	AuthAnonymous AuthContext = "anonymous"
	AuthA         AuthContext = "auth_a"
	AuthB         AuthContext = "auth_b"
)

// Valid reports whether a is a known auth context.
func (a AuthContext) Valid() bool {
	switch a {
	case AuthAnonymous, AuthA, AuthB:
		return true
	default:
		return false
	}
}

// ParameterLocation is where an input vector is carried.
type ParameterLocation string

const (
	LocationQuery  ParameterLocation = "query"
	LocationPath   ParameterLocation = "path"
	LocationHeader ParameterLocation = "header"
	LocationCookie ParameterLocation = "cookie"
	LocationBody   ParameterLocation = "body"
)

// Valid reports whether l is a known parameter location.
func (l ParameterLocation) Valid() bool {
	switch l {
	case LocationQuery, LocationPath, LocationHeader, LocationCookie, LocationBody:
		return true
	default:
		return false
	}
}

// ParameterType is the best-effort type inferred for an input vector.
type ParameterType string

const (
	TypeString  ParameterType = "string"
	TypeInteger ParameterType = "integer"
	TypeBoolean ParameterType = "boolean"
	TypeEnum    ParameterType = "enum"
	TypeFile    ParameterType = "file"
	TypeUnknown ParameterType = "unknown"
)

// Valid reports whether t is a known parameter type.
func (t ParameterType) Valid() bool {
	switch t {
	case TypeString, TypeInteger, TypeBoolean, TypeEnum, TypeFile, TypeUnknown:
		return true
	default:
		return false
	}
}

// Parameter is one discovered input vector.
type Parameter struct {
	Name     string            `json:"name"`
	Location ParameterLocation `json:"location"`
	Type     ParameterType     `json:"type"`
	// Hidden records an HTML hidden input. It is metadata only; values are
	// never stored. Analyzers use it for passive anti-CSRF observations.
	Hidden bool `json:"hidden,omitempty"`
	// ValueLength records the length of a hidden input value without storing
	// the value itself. It is used for structural anti-CSRF token recognition.
	ValueLength int `json:"value_length,omitempty"`
	// ValueLooksRandom records a high-entropy shape (letters, digits, and
	// sufficient length) without storing the value. It is a token indicator,
	// not proof that the value is a secret.
	ValueLooksRandom bool `json:"value_looks_random,omitempty"`
}

// Validate checks a parameter's required fields.
func (p Parameter) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("endpoint parameter name is required")
	}
	if !p.Location.Valid() {
		return errors.New("endpoint parameter location is invalid")
	}
	if !p.Type.Valid() {
		return errors.New("endpoint parameter type is invalid")
	}
	return nil
}

// Form is a discovered HTML form. Forms are analysis inputs only; EndEye
// never submits them.
type Form struct {
	Action     string      `json:"action"`
	Method     Method      `json:"method"`
	Enctype    string      `json:"enctype,omitempty"`
	Parameters []Parameter `json:"parameters,omitempty"`
}

// Validate checks a form.
func (f Form) Validate() error {
	if !f.Method.Valid() {
		return errors.New("form method is invalid")
	}
	for _, p := range f.Parameters {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("form parameter: %w", err)
		}
	}
	return nil
}

// Class is a coarse endpoint classification used by analyzers.
type Class string

const (
	ClassPage     Class = "page"
	ClassAPI      Class = "api"
	ClassForm     Class = "form"
	ClassStatic   Class = "static"
	ClassRedirect Class = "redirect"
	ClassUnknown  Class = "unknown"
)

// Valid reports whether c is a known endpoint class.
func (c Class) Valid() bool {
	switch c {
	case ClassPage, ClassAPI, ClassForm, ClassStatic, ClassRedirect, ClassUnknown:
		return true
	default:
		return false
	}
}

// Endpoint is a discovered URL and its input vectors.
type Endpoint struct {
	URL          string      `json:"url"`
	Method       Method      `json:"method"`
	Source       Source      `json:"source"`
	Parameters   []Parameter `json:"parameters,omitempty"`
	ContentType  string      `json:"content_type,omitempty"`
	StatusCode   int         `json:"status_code,omitempty"`
	AuthContext  AuthContext `json:"auth_context"`
	DiscoveredAt time.Time   `json:"discovered_at"`
	Forms        []Form      `json:"forms,omitempty"`
	Observations []string    `json:"observations,omitempty"`
	Classes      []Class     `json:"classes,omitempty"`
}

// Validate enforces the endpoint invariants used by the registry and modules.
func (e Endpoint) Validate() error {
	normalized, err := NormalizeURL(e.URL)
	if err != nil {
		return err
	}
	if normalized != e.URL {
		return errors.New("endpoint URL is not normalized")
	}
	if !e.Method.Valid() {
		return errors.New("endpoint method is invalid")
	}
	if !e.Source.Valid() {
		return errors.New("endpoint source is invalid")
	}
	if !e.AuthContext.Valid() {
		return errors.New("endpoint auth context is invalid")
	}
	if e.DiscoveredAt.IsZero() {
		return errors.New("endpoint discovered time is required")
	}
	if e.StatusCode < 0 || e.StatusCode > 599 {
		return errors.New("endpoint status code is invalid")
	}
	seen := make(map[string]struct{}, len(e.Parameters))
	for _, p := range e.Parameters {
		if err := p.Validate(); err != nil {
			return err
		}
		key := string(p.Location) + "\x00" + p.Name
		if _, ok := seen[key]; ok {
			return errors.New("duplicate endpoint parameter")
		}
		seen[key] = struct{}{}
	}
	for _, f := range e.Forms {
		if err := f.Validate(); err != nil {
			return err
		}
	}
	for _, c := range e.Classes {
		if !c.Valid() {
			return errors.New("endpoint class is invalid")
		}
	}
	return nil
}

// Snapshot is an immutable-by-copy view of discovered endpoints. Modules
// receive a Snapshot rather than a mutable registry.
type Snapshot struct {
	items []Endpoint
}

// Observation is a non-finding fact discovered during analysis, such as a
// same-origin redirect or an encoded reflection. Analyzers record these through
// core.ScanInput.Observe instead of creating findings.
type Observation struct {
	URL    string
	Method Method
	Text   string
}

// NewSnapshot makes a deep copy of endpoints.
func NewSnapshot(endpoints []Endpoint) Snapshot {
	items := make([]Endpoint, len(endpoints))
	for i := range endpoints {
		items[i] = cloneEndpoint(endpoints[i])
	}
	return Snapshot{items: items}
}

// Len returns the number of endpoints.
func (s Snapshot) Len() int { return len(s.items) }

// At returns a deep copy of the endpoint at index i.
func (s Snapshot) At(i int) (Endpoint, bool) {
	if i < 0 || i >= len(s.items) {
		return Endpoint{}, false
	}
	return cloneEndpoint(s.items[i]), true
}

// All returns a deep copy of every endpoint.
func (s Snapshot) All() []Endpoint {
	out := make([]Endpoint, len(s.items))
	for i := range s.items {
		out[i] = cloneEndpoint(s.items[i])
	}
	return out
}

// WithObservations returns a new snapshot with analysis observations attached
// to matching endpoints. It never mutates the receiver or shares slices with
// it. Observations for URLs that were not discovered are ignored.
func (s Snapshot) WithObservations(observations []Observation) Snapshot {
	out := Snapshot{items: make([]Endpoint, len(s.items))}
	index := make(map[string]int, len(s.items))
	for i := range s.items {
		out.items[i] = cloneEndpoint(s.items[i])
		index[observationKey(out.items[i].URL, out.items[i].Method)] = i
	}
	for _, obs := range observations {
		text := strings.TrimSpace(obs.Text)
		if text == "" {
			continue
		}
		idx, ok := index[observationKey(obs.URL, obs.Method)]
		if !ok {
			continue
		}
		if containsString(out.items[idx].Observations, text) {
			continue
		}
		out.items[idx].Observations = append(out.items[idx].Observations, text)
	}
	return out
}

func observationKey(rawURL string, method Method) string {
	return rawURL + "\x00" + string(method)
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func cloneEndpoint(e Endpoint) Endpoint {
	clone := e
	clone.Parameters = append([]Parameter(nil), e.Parameters...)
	clone.Observations = append([]string(nil), e.Observations...)
	clone.Classes = append([]Class(nil), e.Classes...)
	if e.Forms != nil {
		clone.Forms = make([]Form, len(e.Forms))
		for i, f := range e.Forms {
			clone.Forms[i] = f
			clone.Forms[i].Parameters = append([]Parameter(nil), f.Parameters...)
		}
	}
	return clone
}
