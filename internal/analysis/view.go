package analysis

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/redact"
)

// EndpointView is the deterministic, terminal-ready endpoint inventory. It is
// derived from an already-complete snapshot and never performs I/O. Rows are
// leads and observations, not findings: the view never mutates the findings it
// correlates and never adds fields to them.
type EndpointView struct {
	Summary EndpointSummary
	Rows    []EndpointRow
}

// EndpointSummary counts the inventory. Every counter is derived from the same
// included endpoint list or row list used to render the table.
type EndpointSummary struct {
	TotalEndpoints        int
	Pages                 int
	Forms                 int
	JSDerived             int
	ClientRoutes          int
	WebSockets            int
	QueryParamNames       int
	Leads                 int
	ExternalReferences    int
	VendorSkipped         int
	PartialRoutes         int
	StaticAssetsNotListed int
	UnattachedFindings    int
}

// EndpointFindingRef is one finding correlated to a row. It is a reference,
// not a copy: ID is the deterministic finding identifier and Module is the
// producing module. Reports use the ID to join a row to the full finding.
type EndpointFindingRef struct {
	ID     string
	Module string
}

// EndpointRow is one displayed endpoint. Method and Endpoint are display forms
// only; they never contain query values. ParamNames and Leads carry names, not
// values. Findings is a module-to-count correlation, not a copy of a finding.
//
// MethodProvenance, Kind, Inferred, SourceRefs and FindingRefs are additive
// report fields. They expose full values without changing any display string:
// the terminal continues to consume Method, Endpoint, Sources, ParamNames,
// Leads and Findings exactly as before.
type EndpointRow struct {
	Method     string
	Endpoint   string
	Sources    []string
	ParamNames []string
	Leads      []endpoint.Lead
	Findings   map[string]int

	MethodProvenance string
	Kind             string
	Inferred         bool
	SourceRefs       []endpoint.EndpointSource
	FindingRefs      []EndpointFindingRef
}

type viewRow struct {
	endpoint endpoint.Endpoint
	row      EndpointRow
}

// BuildEndpointView derives the terminal inventory. It reads snapshot, found
// and r without mutating them. Static observed endpoints are counted but never
// listed. Findings are correlated only to concrete observed rows: a script
// file, a client route, an inferred pattern, or an unknown URL never receives
// a finding merely because it shares a file or an origin.
func BuildEndpointView(snapshot endpoint.Snapshot, found []findings.Finding, r Result) EndpointView {
	observed := snapshot.All()
	inferred := snapshot.Inferred()

	included := make([]endpoint.Endpoint, 0, len(observed)+len(inferred))
	staticAssets := 0
	for _, e := range observed {
		if hasEndpointClass(e, endpoint.ClassStatic) {
			staticAssets++
			continue
		}
		included = append(included, e)
	}
	included = append(included, inferred...)

	built := make([]viewRow, 0, len(included))
	for _, e := range included {
		built = append(built, viewRow{
			endpoint: e,
			row: EndpointRow{
				Method:           endpointMethodDisplay(e),
				Endpoint:         endpointDisplay(e),
				Sources:          endpointSourcesDisplay(e.Sources),
				ParamNames:       endpointParamNames(e),
				Leads:            endpoint.LeadsFor(e),
				MethodProvenance: endpointMethodProvenance(e),
				Kind:             endpointReportKind(e),
				Inferred:         e.Inferred,
				SourceRefs:       endpointReportSources(e.Sources),
			},
		})
	}
	sort.SliceStable(built, func(i, j int) bool { return viewRowLess(built[i], built[j]) })

	rows := make([]EndpointRow, len(built))
	endpoints := make([]endpoint.Endpoint, len(built))
	for i := range built {
		rows[i] = built[i].row
		endpoints[i] = built[i].endpoint
	}
	unattached := attachFindings(endpoints, rows, found)

	return EndpointView{
		Summary: summarizeEndpoints(included, rows, staticAssets, unattached, r),
		Rows:    rows,
	}
}

func viewRowLess(a, b viewRow) bool {
	if len(a.row.Leads) != len(b.row.Leads) {
		return len(a.row.Leads) > len(b.row.Leads)
	}
	if a.row.Endpoint != b.row.Endpoint {
		return a.row.Endpoint < b.row.Endpoint
	}
	if a.row.Method != b.row.Method {
		return a.row.Method < b.row.Method
	}
	if a.endpoint.Inferred != b.endpoint.Inferred {
		return !a.endpoint.Inferred
	}
	if a.endpoint.URL != b.endpoint.URL {
		return a.endpoint.URL < b.endpoint.URL
	}
	if a.endpoint.Kind != b.endpoint.Kind {
		return a.endpoint.Kind < b.endpoint.Kind
	}
	if a.endpoint.Pattern != b.endpoint.Pattern {
		return a.endpoint.Pattern < b.endpoint.Pattern
	}
	if a.endpoint.AuthContext != b.endpoint.AuthContext {
		return a.endpoint.AuthContext < b.endpoint.AuthContext
	}
	if left, right := strings.Join(a.row.Sources, "\x00"), strings.Join(b.row.Sources, "\x00"); left != right {
		return left < right
	}
	return strings.Join(a.row.ParamNames, "\x00") < strings.Join(b.row.ParamNames, "\x00")
}

func summarizeEndpoints(included []endpoint.Endpoint, rows []EndpointRow, staticAssets int, unattached int, r Result) EndpointSummary {
	summary := EndpointSummary{
		TotalEndpoints:        len(rows),
		Forms:                 r.Forms,
		ExternalReferences:    len(r.ExternalHosts),
		VendorSkipped:         r.VendorFilesSkipped,
		StaticAssetsNotListed: staticAssets,
		UnattachedFindings:    unattached,
	}
	queryNames := make(map[string]struct{})
	for _, e := range included {
		if e.Inferred {
			switch e.Kind {
			case endpoint.EndpointKindAPICall, endpoint.EndpointKindAPIString:
				summary.JSDerived++
			case endpoint.EndpointKindClientRoute:
				summary.ClientRoutes++
			case endpoint.EndpointKindWebSocket:
				summary.WebSockets++
			}
			if e.Partial {
				summary.PartialRoutes++
			}
		} else {
			if isObservedPage(e) {
				summary.Pages++
			}
			if hasJSSource(e) {
				summary.JSDerived++
			}
		}
		for _, param := range e.Parameters {
			if param.Location == endpoint.LocationQuery && param.Name != "" {
				queryNames[param.Name] = struct{}{}
			}
		}
		for _, name := range redact.URLQueryKeys(e.URL) {
			if name != "" {
				queryNames[name] = struct{}{}
			}
		}
	}
	summary.QueryParamNames = len(queryNames)
	for _, row := range rows {
		summary.Leads += len(row.Leads)
	}
	return summary
}

// isObservedPage treats an observed endpoint as a page when it carries the page
// class, the page kind, or no kind at all (the crawler leaves observed page
// kinds empty). Form actions are not pages.
func isObservedPage(e endpoint.Endpoint) bool {
	if hasEndpointClass(e, endpoint.ClassPage) || e.Kind == endpoint.EndpointKindPage {
		return true
	}
	return e.Kind == "" && !hasEndpointClass(e, endpoint.ClassForm)
}

func hasEndpointClass(e endpoint.Endpoint, target endpoint.Class) bool {
	for _, class := range e.Classes {
		if class == target {
			return true
		}
	}
	return false
}

func hasJSSource(e endpoint.Endpoint) bool {
	for _, source := range e.Sources {
		if strings.HasPrefix(string(source.Type), "js:") {
			return true
		}
	}
	return false
}

func endpointMethodDisplay(e endpoint.Endpoint) string {
	switch e.Kind {
	case endpoint.EndpointKindClientRoute:
		return "route"
	case endpoint.EndpointKindWebSocket:
		return "WS"
	}
	switch e.MethodProvenance {
	case endpoint.MethodProvenanceDefault:
		return "GET (default)"
	case endpoint.MethodProvenanceUnknown:
		return "?"
	}
	if e.Method == "" {
		return "?"
	}
	return string(e.Method)
}

// endpointMethodProvenance returns the report provenance. Observed endpoints
// do not carry a provenance field, so their method is observed by definition.
func endpointMethodProvenance(e endpoint.Endpoint) string {
	if e.MethodProvenance != "" {
		return string(e.MethodProvenance)
	}
	return string(endpoint.MethodProvenanceObserved)
}

// endpointReportKind returns the report classification. The crawler leaves the
// Kind of observed pages and form actions empty, so derive the same classes the
// page/form counters use; inferred endpoints always carry their Kind.
func endpointReportKind(e endpoint.Endpoint) string {
	if e.Kind != "" {
		return string(e.Kind)
	}
	if hasEndpointClass(e, endpoint.ClassForm) {
		return string(endpoint.EndpointKindFormAction)
	}
	if isObservedPage(e) {
		return string(endpoint.EndpointKindPage)
	}
	return ""
}

func endpointDisplay(e endpoint.Endpoint) string {
	// A placeholder pattern and a hash route cannot be normalized to a concrete
	// URL, so their raw pattern is the only honest display form. Concrete
	// inferred paths use their absolute URL, which keeps first-party absolute
	// references visible.
	if e.Inferred && e.Pattern != "" && (strings.HasPrefix(e.Pattern, "#") || strings.Contains(e.Pattern, "{")) {
		return e.Pattern
	}
	display := redact.URLPath(e.URL)
	keys := redact.URLQueryKeys(e.URL)
	names := keys[:0]
	for _, key := range keys {
		if key != "" {
			names = append(names, key)
		}
	}
	if len(names) > 0 {
		display += "?" + strings.Join(names, "&")
	}
	return display
}

func endpointParamNames(e endpoint.Endpoint) []string {
	seen := make(map[string]struct{}, len(e.Parameters))
	for _, param := range e.Parameters {
		if param.Name != "" {
			seen[param.Name] = struct{}{}
		}
	}
	for _, name := range redact.URLQueryKeys(e.URL) {
		if name != "" {
			seen[name] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func endpointSourcesDisplay(sources []endpoint.EndpointSource) []string {
	if len(sources) == 0 {
		return nil
	}
	sorted := endpointSourcesSorted(sources)
	first := endpointSourceDisplay(sorted[0])
	if len(sorted) == 1 {
		return []string{first}
	}
	return []string{first, fmt.Sprintf("+%d more", len(sorted)-1)}
}

// endpointReportSources returns full source references for reports. File keeps
// its origin and path but loses query and fragment values, so a script URL
// cache-buster or token can never reach a report.
func endpointReportSources(sources []endpoint.EndpointSource) []endpoint.EndpointSource {
	sorted := endpointSourcesSorted(sources)
	for i := range sorted {
		if sorted[i].File != "" {
			sorted[i].File = redact.URLPath(sorted[i].File)
		}
	}
	return sorted
}

// endpointSourcesSorted returns a deterministic copy of every source. The
// terminal compacts this list; reports consume it in full.
func endpointSourcesSorted(sources []endpoint.EndpointSource) []endpoint.EndpointSource {
	if len(sources) == 0 {
		return nil
	}
	sorted := append([]endpoint.EndpointSource(nil), sources...)
	sort.SliceStable(sorted, func(i, j int) bool { return endpointSourceLess(sorted[i], sorted[j]) })
	return sorted
}

func endpointSourceLess(a, b endpoint.EndpointSource) bool {
	if a.Type != b.Type {
		return a.Type < b.Type
	}
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	return !a.Inline && b.Inline
}

func endpointSourceDisplay(source endpoint.EndpointSource) string {
	line := ""
	if source.Line > 0 {
		line = fmt.Sprintf(":%d", source.Line)
	}
	if source.Inline {
		return "inline:" + endpointSourcePagePath(source.File) + line
	}
	file := endpointSourceFile(source.File)
	kind := string(source.Type)
	if kind == "" {
		kind = "unknown"
	}
	return kind + ":" + file + line
}

// endpointSourcePagePath returns only the page path for an inline script source.
// The full page URL is not a file name, and the terminal already shows the
// origin in the endpoint column. Query values are always discarded.
func endpointSourcePagePath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return endpointSourceFile(raw)
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return path
}

func endpointSourceFile(raw string) string {
	if raw == "" {
		return ""
	}
	display := redact.URLPath(raw)
	if display == "[invalid-url]" {
		return raw
	}
	return display
}

// attachFindings joins findings to every observed row with the same method and
// normalized URL path. Inferred rows, script files, and static assets never
// receive findings. The return value counts findings that matched no row.
func attachFindings(endpoints []endpoint.Endpoint, rows []EndpointRow, found []findings.Finding) int {
	byKey := make(map[string][]int, len(rows))
	for i, e := range endpoints {
		if e.Inferred {
			continue
		}
		key := findingRowKey(e.Method, e.URL)
		byKey[key] = append(byKey[key], i)
	}
	unattached := 0
	for _, finding := range found {
		indices, ok := byKey[findingRowKey(finding.Method, finding.URL)]
		if !ok {
			unattached++
			continue
		}
		for _, index := range indices {
			if rows[index].Findings == nil {
				rows[index].Findings = make(map[string]int)
			}
			rows[index].Findings[finding.Module]++
			rows[index].FindingRefs = append(rows[index].FindingRefs, EndpointFindingRef{
				ID:     finding.ID,
				Module: finding.Module,
			})
		}
	}
	return unattached
}

func findingRowKey(method endpoint.Method, rawURL string) string {
	return string(method) + "\x00" + redact.URLPath(rawURL)
}
