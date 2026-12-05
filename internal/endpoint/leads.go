package endpoint

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode"
)

// LeadCategory classifies an attack-surface lead. A lead is a place worth
// investigating. It is not a finding: it carries no status, severity,
// confidence or validation result and never affects the exit code.
type LeadCategory string

const (
	LeadXSS           LeadCategory = "xss-candidate"
	LeadInputHandling LeadCategory = "input-handling-candidate"
	LeadRedirect      LeadCategory = "redirect-candidate"
	LeadSSRF          LeadCategory = "ssrf-candidate"
	LeadAccessControl LeadCategory = "access-control-candidate"
	LeadCSRF          LeadCategory = "csrf-candidate"
	LeadUpload        LeadCategory = "upload-candidate"
	LeadAuth          LeadCategory = "auth-candidate"
)

// LeadBasis records which part of an endpoint produced a lead.
type LeadBasis string

const (
	BasisParam LeadBasis = "param"
	BasisPath  LeadBasis = "path"
	BasisForm  LeadBasis = "form"
	BasisClass LeadBasis = "class"
)

// Lead is an attack-surface lead. Name is a parameter, path segment or form
// field name only; values are never stored. Reason is a fixed template plus the
// name. Rendering sanitizes target-controlled strings; this package does not.
type Lead struct {
	Category LeadCategory
	Basis    LeadBasis
	Name     string
	Reason   string
}

// Fixed reason templates, one per category. Each contains exactly one %s for
// the lead name. Values are never interpolated.
const (
	reasonXSS           = "input vector %s may reach an HTML sink; cross-site scripting is unverified"
	reasonInputHandling = "input vector %s needs input-validation review; input handling is unverified"
	reasonRedirect      = "parameter %s may control a redirect destination; redirect behavior is unverified"
	reasonSSRF          = "parameter %s may control a server-side request; SSRF is unverified"
	reasonAccessControl = "identifier %s may select an object; access control is unverified"
	reasonCSRF          = "state-changing method %s was observed; anti-CSRF protection is unverified"
	reasonUpload        = "upload vector %s was observed; upload handling is unverified"
	reasonAuth          = "authentication vector %s was observed; authentication behavior is unverified"
)

// redirectParameterNames is the canonical redirect-parameter set. It mirrors
// internal/modules/redirect.redirectParameter; leads_parity_test.go keeps the
// two in sync. Names are compared after normalizeLeadName.
var redirectParameterNames = []string{
	"back",
	"callback",
	"continue",
	"destination",
	"forward",
	"goto",
	"next",
	"redir",
	"redirect",
	"redirecturi",
	"redirecturl",
	"return",
	"returnto",
	"returnurl",
	"target",
	"url",
}

// ssrfParameterNames is the canonical SSRF-parameter set. "url" and "callback"
// deliberately appear in both this list and redirectParameterNames: a
// URL-valued parameter can control a redirect destination and a server-side
// fetch, and neither use is assumed.
var ssrfParameterNames = []string{
	"callback",
	"domain",
	"feed",
	"fetch",
	"host",
	"imageurl",
	"proxy",
	"source",
	"src",
	"uri",
	"url",
	"webhook",
}

// Class markers for upload and authentication endpoints. The crawler currently
// emits only page and form classes; these values let a future producer mark
// upload/auth endpoints without changing the lead rules.
const (
	leadClassUpload         Class = "upload"
	leadClassAuth           Class = "auth"
	leadClassAuthentication Class = "authentication"
)

// leadTypePassword marks a password input when a producer can retain the HTML
// input type. The current crawler maps password inputs to TypeString, so
// passwordLike also recognizes password-shaped names.
const leadTypePassword ParameterType = "password"

// RedirectParameterNames returns a sorted copy of the canonical redirect
// parameter names. Callers may modify the result.
func RedirectParameterNames() []string {
	return sortedCopy(redirectParameterNames)
}

// SSRFParameterNames returns a sorted copy of the canonical SSRF parameter
// names. Callers may modify the result.
func SSRFParameterNames() []string {
	return sortedCopy(ssrfParameterNames)
}

func sortedCopy(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

// LeadsFor classifies one endpoint into deterministic, deduplicated leads.
// Observed and inferred endpoints use the same rules. Inferred endpoints use
// their Pattern for path segments. LeadsFor performs no I/O and mutates no
// package state.
func LeadsFor(e Endpoint) []Lead {
	if hasLeadClass(e, ClassStatic) {
		return nil
	}

	builder := leadBuilder{seen: make(map[string]struct{})}
	for _, param := range e.Parameters {
		switch param.Location {
		case LocationQuery:
			builder.addQueryName(param.Name)
			if param.Type == TypeFile {
				builder.add(LeadUpload, BasisParam, param.Name, reasonUpload)
			}
			if passwordLike(param) {
				builder.add(LeadAuth, BasisParam, param.Name, reasonAuth)
			}
		case LocationBody:
			builder.addInput(param, BasisParam)
		}
	}
	for _, name := range urlQueryNames(e.URL) {
		builder.addQueryName(name)
	}

	csrfMethod := ""
	if observedStateChanging(e) {
		csrfMethod = string(e.Method)
		builder.add(LeadCSRF, BasisClass, csrfMethod, reasonCSRF)
	}
	for _, form := range e.Forms {
		for _, param := range form.Parameters {
			builder.addInput(param, BasisForm)
		}
		if isMultipartForm(form.Enctype) {
			builder.add(LeadUpload, BasisForm, "multipart/form-data", reasonUpload)
		}
		if stateChanging(form.Method) && string(form.Method) != csrfMethod {
			builder.add(LeadCSRF, BasisForm, string(form.Method), reasonCSRF)
		}
	}

	for _, class := range e.Classes {
		switch class {
		case leadClassUpload:
			builder.add(LeadUpload, BasisClass, string(class), reasonUpload)
		case leadClassAuth, leadClassAuthentication:
			builder.add(LeadAuth, BasisClass, string(class), reasonAuth)
		}
	}

	for _, segment := range leadPathSegments(e) {
		if isNumericSegment(segment) || isUUID(segment) || isPlaceholder(segment) {
			builder.add(LeadAccessControl, BasisPath, segment, reasonAccessControl)
		}
	}
	return builder.result()
}

// addQueryName classifies a query parameter name. Every query parameter is an
// input-handling and XSS candidate; the name-based rules add the rest.
func (b *leadBuilder) addQueryName(name string) {
	if name == "" {
		return
	}
	b.add(LeadXSS, BasisParam, name, reasonXSS)
	b.add(LeadInputHandling, BasisParam, name, reasonInputHandling)
	b.addNameRules(name, BasisParam)
}

// addInput classifies a body/form field. Query parameters are handled by
// addQueryName because every query parameter is an input candidate.
func (b *leadBuilder) addInput(param Parameter, basis LeadBasis) {
	if param.Name == "" {
		return
	}
	if textLike(param) {
		b.add(LeadXSS, basis, param.Name, reasonXSS)
		b.add(LeadInputHandling, basis, param.Name, reasonInputHandling)
	}
	b.addNameRules(param.Name, basis)
	if param.Type == TypeFile {
		b.add(LeadUpload, basis, param.Name, reasonUpload)
	}
	if passwordLike(param) {
		b.add(LeadAuth, basis, param.Name, reasonAuth)
	}
}

func (b *leadBuilder) addNameRules(name string, basis LeadBasis) {
	if nameInList(name, redirectParameterNames) {
		b.add(LeadRedirect, basis, name, reasonRedirect)
	}
	if nameInList(name, ssrfParameterNames) {
		b.add(LeadSSRF, basis, name, reasonSSRF)
	}
	if idLikeName(name) {
		b.add(LeadAccessControl, basis, name, reasonAccessControl)
	}
}

type leadBuilder struct {
	seen  map[string]struct{}
	leads []Lead
}

func (b *leadBuilder) add(category LeadCategory, basis LeadBasis, name, reasonFormat string) {
	if name == "" {
		return
	}
	key := string(category) + "\x00" + string(basis) + "\x00" + name
	if _, exists := b.seen[key]; exists {
		return
	}
	b.seen[key] = struct{}{}
	b.leads = append(b.leads, Lead{
		Category: category,
		Basis:    basis,
		Name:     name,
		Reason:   fmt.Sprintf(reasonFormat, name),
	})
}

func (b *leadBuilder) result() []Lead {
	if len(b.leads) == 0 {
		return nil
	}
	sort.SliceStable(b.leads, func(i, j int) bool {
		if b.leads[i].Category != b.leads[j].Category {
			return b.leads[i].Category < b.leads[j].Category
		}
		if b.leads[i].Basis != b.leads[j].Basis {
			return b.leads[i].Basis < b.leads[j].Basis
		}
		return b.leads[i].Name < b.leads[j].Name
	})
	return b.leads
}

func hasLeadClass(e Endpoint, target Class) bool {
	for _, class := range e.Classes {
		if class == target {
			return true
		}
	}
	return false
}

func textLike(param Parameter) bool {
	if param.Hidden {
		return false
	}
	// Fields whose names spell out "password" keep their auth-only behavior.
	// Short aliases stay text-like so the auth lead is additional, not a
	// replacement for input handling.
	if strings.Contains(normalizeLeadName(param.Name), "password") {
		return false
	}
	return param.Type == TypeString
}

func passwordLike(param Parameter) bool {
	if param.Type == leadTypePassword {
		return true
	}
	normalized := normalizeLeadName(param.Name)
	if normalized == "" {
		return false
	}
	for _, marker := range []string{"password", "passwd", "passphrase", "passwort"} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	switch normalized {
	case "pwd", "pass", "passw", "userpass", "loginpass", "userpwd", "loginpwd":
		return true
	default:
		return false
	}
}

func isMultipartForm(enctype string) bool {
	return strings.Contains(strings.ToLower(enctype), "multipart/form-data")
}

func stateChanging(method Method) bool {
	switch method {
	case MethodPOST, MethodPUT, MethodPATCH, MethodDELETE:
		return true
	default:
		return false
	}
}

// observedStateChanging reports whether a state-changing method was actually
// observed. Inferred endpoints need observed provenance; observed endpoints
// carry no provenance or explicitly observed provenance. Default and unknown
// provenance never qualify.
func observedStateChanging(e Endpoint) bool {
	if !stateChanging(e.Method) {
		return false
	}
	if e.Inferred {
		return e.MethodProvenance == MethodProvenanceObserved
	}
	switch e.MethodProvenance {
	case "", MethodProvenanceObserved:
		return true
	default:
		return false
	}
}

func normalizeLeadName(name string) string {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "-", "")
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, ".", "")
	return normalized
}

func nameInList(name string, list []string) bool {
	normalized := normalizeLeadName(name)
	if normalized == "" {
		return false
	}
	for _, candidate := range list {
		if normalized == candidate {
			return true
		}
	}
	return false
}

// idLikeName matches whole id-like names and camelCase/separator boundaries.
// It never matches a bare substring: valid, paid, grid, android, video, uuidv
// and void stay clean.
func idLikeName(name string) bool {
	normalized := normalizeLeadName(name)
	switch normalized {
	case "id", "uid", "uuid", "guid":
		return true
	}

	runes := []rune(strings.TrimSpace(name))
	if len(runes) < 3 {
		return false
	}
	if unicode.ToLower(runes[len(runes)-1]) != 'd' || unicode.ToLower(runes[len(runes)-2]) != 'i' {
		return false
	}
	before := runes[len(runes)-3]
	if before == '_' || before == '-' || before == '.' {
		return true
	}
	return runes[len(runes)-2] == 'I' && unicode.IsLower(before)
}

func urlQueryNames(rawURL string) []string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(parsed.Query()))
	for name := range parsed.Query() {
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// leadPathSegments uses the Pattern for inferred endpoints and the URL path
// otherwise. A hash route keeps the segments after "#".
func leadPathSegments(e Endpoint) []string {
	raw := e.URL
	if e.Inferred && e.Pattern != "" {
		raw = e.Pattern
		if strings.HasPrefix(raw, "#") {
			raw = strings.TrimPrefix(raw, "#")
		}
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Path != "" {
		raw = parsed.Path
	}
	var segments []string
	for _, segment := range strings.Split(raw, "/") {
		if segment == "" {
			continue
		}
		segments = append(segments, segment)
	}
	return segments
}

func isNumericSegment(segment string) bool {
	if len(segment) < 1 || len(segment) > 18 {
		return false
	}
	for i := 0; i < len(segment); i++ {
		if segment[i] < '0' || segment[i] > '9' {
			return false
		}
	}
	return true
}

func isUUID(segment string) bool {
	if len(segment) != 36 {
		return false
	}
	for i := 0; i < len(segment); i++ {
		switch i {
		case 8, 13, 18, 23:
			if segment[i] != '-' {
				return false
			}
		default:
			if !isHexDigit(segment[i]) {
				return false
			}
		}
	}
	return true
}

func isHexDigit(c byte) bool {
	switch {
	case c >= '0' && c <= '9':
		return true
	case c >= 'a' && c <= 'f':
		return true
	case c >= 'A' && c <= 'F':
		return true
	default:
		return false
	}
}

func isPlaceholder(segment string) bool {
	if len(segment) < 3 || segment[0] != '{' || segment[len(segment)-1] != '}' {
		return false
	}
	return strings.TrimSpace(segment[1:len(segment)-1]) != ""
}
