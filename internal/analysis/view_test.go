package analysis

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/redact"
)

var viewTime = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func viewFinding(t *testing.T, module, title, rawURL string, method endpoint.Method, parameter string) findings.Finding {
	t.Helper()
	finding, err := findings.New(findings.Params{
		Module:     module,
		Title:      title,
		URL:        rawURL,
		Method:     method,
		Parameter:  parameter,
		Status:     findings.StatusPotential,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceMedium,
		Evidence: findings.Evidence{
			Summary:  "observed fact",
			Location: "response body",
		},
		Timestamp: viewTime,
	})
	if err != nil {
		t.Fatalf("findings.New: %v", err)
	}
	return finding
}

func viewFixture(t *testing.T) (endpoint.Snapshot, []findings.Finding, Result) {
	t.Helper()
	observed := []endpoint.Endpoint{
		{
			URL:          "https://example.com/page?q=hello&token=SECRET",
			Method:       endpoint.MethodGET,
			Source:       endpoint.SourceHTML,
			AuthContext:  endpoint.AuthAnonymous,
			DiscoveredAt: viewTime,
			Classes:      []endpoint.Class{endpoint.ClassPage},
			Parameters: []endpoint.Parameter{
				{Name: "q", Location: endpoint.LocationQuery, Type: endpoint.TypeString},
				{Name: "token", Location: endpoint.LocationQuery, Type: endpoint.TypeString},
			},
		},
		{
			URL:          "https://example.com/save",
			Method:       endpoint.MethodPOST,
			Source:       endpoint.SourceForm,
			AuthContext:  endpoint.AuthAnonymous,
			DiscoveredAt: viewTime,
			Classes:      []endpoint.Class{endpoint.ClassForm},
			Parameters: []endpoint.Parameter{
				{Name: "title", Location: endpoint.LocationBody, Type: endpoint.TypeString},
			},
			Forms: []endpoint.Form{{
				Action:  "https://example.com/save",
				Method:  endpoint.MethodPOST,
				Enctype: "application/x-www-form-urlencoded",
				Parameters: []endpoint.Parameter{
					{Name: "title", Location: endpoint.LocationBody, Type: endpoint.TypeString},
				},
			}},
		},
		{
			URL:          "https://example.com/observed",
			Method:       endpoint.MethodGET,
			Source:       endpoint.SourceHTML,
			AuthContext:  endpoint.AuthAnonymous,
			DiscoveredAt: viewTime,
			Classes:      []endpoint.Class{endpoint.ClassPage},
			Sources: []endpoint.EndpointSource{
				{Type: "js:fetch", File: "https://example.com/app.js", Line: 1},
				{Type: "js:axios", File: "https://example.com/app.js", Line: 2},
			},
		},
		{
			URL:          "https://example.com/style.css?v=SECRET",
			Method:       endpoint.MethodGET,
			Source:       endpoint.SourceHTML,
			AuthContext:  endpoint.AuthAnonymous,
			DiscoveredAt: viewTime,
			Classes:      []endpoint.Class{endpoint.ClassStatic},
		},
	}
	inferred := []endpoint.Endpoint{
		{
			URL:              "https://example.com/",
			Method:           endpoint.MethodGET,
			Source:           endpoint.SourceJS,
			AuthContext:      endpoint.AuthAnonymous,
			DiscoveredAt:     viewTime,
			Kind:             endpoint.EndpointKindAPICall,
			MethodProvenance: endpoint.MethodProvenanceDefault,
			Pattern:          "/api/users/{id}",
			Partial:          true,
			Inferred:         true,
			Sources:          []endpoint.EndpointSource{{Type: "js:fetch", File: "https://example.com/app.js", Line: 3}},
		},
		{
			URL:              "https://example.com/api/dynamic",
			Source:           endpoint.SourceJS,
			AuthContext:      endpoint.AuthAnonymous,
			DiscoveredAt:     viewTime,
			Kind:             endpoint.EndpointKindAPICall,
			MethodProvenance: endpoint.MethodProvenanceUnknown,
			Pattern:          "/api/dynamic",
			Inferred:         true,
			Sources:          []endpoint.EndpointSource{{Type: "js:fetch", File: "https://example.com/app.js", Line: 4}},
		},
		{
			URL:              "https://example.com/docs",
			Source:           endpoint.SourceJS,
			AuthContext:      endpoint.AuthAnonymous,
			DiscoveredAt:     viewTime,
			Kind:             endpoint.EndpointKindAPIString,
			MethodProvenance: endpoint.MethodProvenanceUnknown,
			Pattern:          "/docs",
			Inferred:         true,
			Sources:          []endpoint.EndpointSource{{Type: "js:navigation", File: "https://example.com/app.js", Line: 5}},
		},
		{
			URL:              "https://example.com/",
			Source:           endpoint.SourceJS,
			AuthContext:      endpoint.AuthAnonymous,
			DiscoveredAt:     viewTime,
			Kind:             endpoint.EndpointKindClientRoute,
			MethodProvenance: endpoint.MethodProvenanceUnknown,
			Pattern:          "#/login",
			Inferred:         true,
			Sources:          []endpoint.EndpointSource{{Type: "js:client-route", File: "https://example.com/app.js", Line: 6}},
		},
		{
			URL:              "https://example.com/socket",
			Source:           endpoint.SourceJS,
			AuthContext:      endpoint.AuthAnonymous,
			DiscoveredAt:     viewTime,
			Kind:             endpoint.EndpointKindWebSocket,
			MethodProvenance: endpoint.MethodProvenanceUnknown,
			Pattern:          "/socket",
			Inferred:         true,
			Sources:          []endpoint.EndpointSource{{Type: "js:websocket", File: "https://example.com/app.js", Line: 7}},
		},
		{
			URL:              "https://example.com/api/abs",
			Method:           endpoint.MethodGET,
			Source:           endpoint.SourceJS,
			AuthContext:      endpoint.AuthAnonymous,
			DiscoveredAt:     viewTime,
			Kind:             endpoint.EndpointKindAPICall,
			MethodProvenance: endpoint.MethodProvenanceDefault,
			Pattern:          "/api/abs",
			Inferred:         true,
			Sources:          []endpoint.EndpointSource{{Type: "js:fetch", File: "https://example.com/app.js", Line: 8}},
		},
		{
			URL:              "https://example.com/api/search",
			Method:           endpoint.MethodGET,
			Source:           endpoint.SourceJS,
			AuthContext:      endpoint.AuthAnonymous,
			DiscoveredAt:     viewTime,
			Kind:             endpoint.EndpointKindAPICall,
			MethodProvenance: endpoint.MethodProvenanceDefault,
			Pattern:          "/api/search",
			Inferred:         true,
			Sources:          []endpoint.EndpointSource{{Type: "js:fetch", File: "https://example.com/app.js", Line: 9}},
			Parameters: []endpoint.Parameter{
				{Name: "lang", Location: endpoint.LocationQuery, Type: endpoint.TypeString},
				{Name: "q", Location: endpoint.LocationQuery, Type: endpoint.TypeString},
			},
		},
	}
	found := []findings.Finding{
		viewFinding(t, "csrf", "State-changing form", "https://example.com/save", endpoint.MethodPOST, ""),
		viewFinding(t, "xss", "Wrong method for the form", "https://example.com/save", endpoint.MethodGET, ""),
		viewFinding(t, "xss", "Reflected input", "https://example.com/page?q=hello", endpoint.MethodGET, "q"),
		viewFinding(t, "xss", "Stored input candidate", "https://example.com/page?q=hello", endpoint.MethodGET, "token"),
		viewFinding(t, "redirect", "Redirect parameter", "https://example.com/page?q=hello", endpoint.MethodGET, "q"),
		viewFinding(t, "xss", "DOM flow", "https://example.com/app.js", endpoint.MethodGET, ""),
		viewFinding(t, "gdpr", "No matching row", "https://example.com/missing", endpoint.MethodGET, ""),
	}
	result := Result{
		Forms:              1,
		ExternalHosts:      []string{"cdn.example.net"},
		VendorFilesSkipped: 2,
	}
	return endpoint.NewSnapshot(append(observed, inferred...)), found, result
}

func TestBuildEndpointViewCountsAndCorrelation(t *testing.T) {
	snapshot, found, result := viewFixture(t)
	view := BuildEndpointView(snapshot, found, result)

	if view.Summary.TotalEndpoints != len(view.Rows) {
		t.Fatalf("TotalEndpoints = %d, rows = %d", view.Summary.TotalEndpoints, len(view.Rows))
	}
	if view.Summary.Pages != 2 {
		t.Fatalf("Pages = %d, want 2", view.Summary.Pages)
	}
	if view.Summary.Forms != 1 {
		t.Fatalf("Forms = %d, want 1", view.Summary.Forms)
	}
	if view.Summary.JSDerived != 6 {
		t.Fatalf("JSDerived = %d, want 6", view.Summary.JSDerived)
	}
	if view.Summary.ClientRoutes != 1 || view.Summary.WebSockets != 1 {
		t.Fatalf("kind counters = %+v", view.Summary)
	}
	if view.Summary.PartialRoutes != 1 {
		t.Fatalf("PartialRoutes = %d, want 1", view.Summary.PartialRoutes)
	}
	if view.Summary.QueryParamNames != 3 {
		t.Fatalf("QueryParamNames = %d, want 3", view.Summary.QueryParamNames)
	}
	if view.Summary.ExternalReferences != 1 || view.Summary.VendorSkipped != 2 {
		t.Fatalf("external/vendor counters = %+v", view.Summary)
	}
	if view.Summary.StaticAssetsNotListed != 1 {
		t.Fatalf("StaticAssetsNotListed = %d, want 1", view.Summary.StaticAssetsNotListed)
	}
	if view.Summary.UnattachedFindings != 3 {
		t.Fatalf("UnattachedFindings = %d, want 3", view.Summary.UnattachedFindings)
	}

	leadTotal := 0
	for _, row := range view.Rows {
		leadTotal += len(row.Leads)
		if strings.Contains(row.Endpoint, "style.css") {
			t.Fatalf("static asset was listed: %+v", row)
		}
		for _, forbidden := range []string{"SECRET", "hello"} {
			if strings.Contains(row.Method, forbidden) ||
				strings.Contains(row.Endpoint, forbidden) ||
				strings.Contains(strings.Join(row.Sources, " "), forbidden) ||
				strings.Contains(strings.Join(row.ParamNames, " "), forbidden) {
				t.Fatalf("display string leaked %q: %+v", forbidden, row)
			}
			for _, lead := range row.Leads {
				if strings.Contains(lead.Name, forbidden) || strings.Contains(lead.Reason, forbidden) {
					t.Fatalf("lead leaked %q: %+v", forbidden, lead)
				}
			}
		}
	}
	if view.Summary.Leads != leadTotal {
		t.Fatalf("Leads = %d, row sum = %d", view.Summary.Leads, leadTotal)
	}

	byEndpoint := make(map[string]EndpointRow, len(view.Rows))
	for _, row := range view.Rows {
		byEndpoint[row.Endpoint] = row
	}
	if row := byEndpoint["/api/users/{id}"]; row.Method != "GET (default)" {
		t.Fatalf("pattern row = %+v", row)
	}
	if row := byEndpoint["https://example.com/api/dynamic"]; row.Method != "?" {
		t.Fatalf("unknown method row = %+v", row)
	}
	if row := byEndpoint["https://example.com/docs"]; row.Method != "?" {
		t.Fatalf("api-string row = %+v", row)
	}
	if row := byEndpoint["#/login"]; row.Method != "route" {
		t.Fatalf("client route row = %+v", row)
	}
	if row := byEndpoint["https://example.com/socket"]; row.Method != "WS" {
		t.Fatalf("websocket row = %+v", row)
	}
	if row := byEndpoint["https://example.com/api/abs"]; row.Method != "GET (default)" {
		t.Fatalf("absolute first-party row = %+v", row)
	}
	if row := byEndpoint["https://example.com/page?q&token"]; row.Method != "GET" {
		t.Fatalf("observed query display = %+v", row)
	}

	if row := byEndpoint["#/login"]; len(row.Findings) != 0 {
		t.Fatalf("DOM finding attached to a client route: %+v", row.Findings)
	}
	if row := byEndpoint["/api/users/{id}"]; len(row.Findings) != 0 {
		t.Fatalf("finding attached to an inferred pattern: %+v", row.Findings)
	}

	pageRow := byEndpoint["https://example.com/page?q&token"]
	if pageRow.Findings["xss"] != 2 || pageRow.Findings["redirect"] != 1 {
		t.Fatalf("page findings = %+v, want xss:2 redirect:1", pageRow.Findings)
	}
	if row := byEndpoint["https://example.com/save"]; len(row.Findings) != 1 || row.Findings["csrf"] != 1 {
		t.Fatalf("form findings = %+v, want csrf:1 only", row.Findings)
	}
	if _, ok := byEndpoint["https://example.com/app.js"]; ok {
		t.Fatal("script file was listed as an endpoint")
	}

	for i := 1; i < len(view.Rows); i++ {
		previous, current := view.Rows[i-1], view.Rows[i]
		if len(previous.Leads) < len(current.Leads) {
			t.Fatalf("rows are not sorted by lead count: %+v then %+v", previous, current)
		}
		if len(previous.Leads) == len(current.Leads) {
			if previous.Endpoint > current.Endpoint {
				t.Fatalf("equal-lead rows are not sorted by endpoint: %+v then %+v", previous, current)
			}
			if previous.Endpoint == current.Endpoint && previous.Method > current.Method {
				t.Fatalf("equal-endpoint rows are not sorted by method: %+v then %+v", previous, current)
			}
		}
	}
}

func TestBuildEndpointViewSummaryMatchesLists(t *testing.T) {
	snapshot, found, result := viewFixture(t)
	view := BuildEndpointView(snapshot, found, result)

	observed := snapshot.All()
	inferred := snapshot.Inferred()
	included := make([]endpoint.Endpoint, 0, len(observed)+len(inferred))
	want := EndpointSummary{
		Forms:              result.Forms,
		ExternalReferences: len(result.ExternalHosts),
		VendorSkipped:      result.VendorFilesSkipped,
	}
	for _, e := range observed {
		if hasEndpointClass(e, endpoint.ClassStatic) {
			want.StaticAssetsNotListed++
			continue
		}
		included = append(included, e)
	}
	included = append(included, inferred...)
	want.TotalEndpoints = len(included)

	queryNames := make(map[string]struct{})
	for _, e := range included {
		if e.Inferred {
			switch e.Kind {
			case endpoint.EndpointKindAPICall, endpoint.EndpointKindAPIString:
				want.JSDerived++
			case endpoint.EndpointKindClientRoute:
				want.ClientRoutes++
			case endpoint.EndpointKindWebSocket:
				want.WebSockets++
			}
			if e.Partial {
				want.PartialRoutes++
			}
		} else {
			if isObservedPage(e) {
				want.Pages++
			}
			if hasJSSource(e) {
				want.JSDerived++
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
		want.Leads += len(endpoint.LeadsFor(e))
	}
	want.QueryParamNames = len(queryNames)

	observedKeys := make(map[string]struct{}, len(observed))
	for _, e := range observed {
		if hasEndpointClass(e, endpoint.ClassStatic) {
			continue
		}
		observedKeys[findingRowKey(e.Method, e.URL)] = struct{}{}
	}
	for _, finding := range found {
		if _, ok := observedKeys[findingRowKey(finding.Method, finding.URL)]; !ok {
			want.UnattachedFindings++
		}
	}

	// One subtest per counter makes a mismatch identify the exact filter that
	// diverged. TotalEndpoints and Leads are checked against the rendered rows;
	// the remaining counters are checked against the same included endpoint and
	// finding lists the view summarizes.
	checks := []struct {
		name string
		got  int
		want int
	}{
		{"TotalEndpoints", view.Summary.TotalEndpoints, len(view.Rows)},
		{"Pages", view.Summary.Pages, want.Pages},
		{"Forms", view.Summary.Forms, result.Forms},
		{"JSDerived", view.Summary.JSDerived, want.JSDerived},
		{"ClientRoutes", view.Summary.ClientRoutes, want.ClientRoutes},
		{"WebSockets", view.Summary.WebSockets, want.WebSockets},
		{"QueryParamNames", view.Summary.QueryParamNames, want.QueryParamNames},
		{"Leads", view.Summary.Leads, want.Leads},
		{"ExternalReferences", view.Summary.ExternalReferences, len(result.ExternalHosts)},
		{"VendorSkipped", view.Summary.VendorSkipped, result.VendorFilesSkipped},
		{"PartialRoutes", view.Summary.PartialRoutes, want.PartialRoutes},
		{"StaticAssetsNotListed", view.Summary.StaticAssetsNotListed, want.StaticAssetsNotListed},
		{"UnattachedFindings", view.Summary.UnattachedFindings, want.UnattachedFindings},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			if check.got != check.want {
				t.Fatalf("%s = %d, want %d", check.name, check.got, check.want)
			}
		})
	}
	if len(view.Rows) != want.TotalEndpoints {
		t.Fatalf("rows = %d, included endpoints = %d", len(view.Rows), want.TotalEndpoints)
	}
}

func TestBuildEndpointViewPagesIncludesEmptyKind(t *testing.T) {
	observed := []endpoint.Endpoint{
		{
			URL:          "https://example.com/empty-kind",
			Method:       endpoint.MethodGET,
			Source:       endpoint.SourceHTML,
			AuthContext:  endpoint.AuthAnonymous,
			DiscoveredAt: viewTime,
		},
		{
			URL:          "https://example.com/page-with-form",
			Method:       endpoint.MethodGET,
			Source:       endpoint.SourceHTML,
			AuthContext:  endpoint.AuthAnonymous,
			DiscoveredAt: viewTime,
			Classes:      []endpoint.Class{endpoint.ClassPage, endpoint.ClassForm},
		},
		{
			URL:          "https://example.com/action",
			Method:       endpoint.MethodPOST,
			Source:       endpoint.SourceForm,
			AuthContext:  endpoint.AuthAnonymous,
			DiscoveredAt: viewTime,
			Classes:      []endpoint.Class{endpoint.ClassForm},
		},
	}
	view := BuildEndpointView(endpoint.NewSnapshot(observed), nil, Result{Forms: 1})
	if view.Summary.Pages != 2 {
		t.Fatalf("Pages = %d, want 2 (empty-kind page and page with form, not the form action)", view.Summary.Pages)
	}
}

func TestBuildEndpointViewFormsUsesResultCounter(t *testing.T) {
	observed := []endpoint.Endpoint{{
		URL:          "https://example.com/action",
		Method:       endpoint.MethodPOST,
		Source:       endpoint.SourceForm,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: viewTime,
		Classes:      []endpoint.Class{endpoint.ClassForm},
	}}
	view := BuildEndpointView(endpoint.NewSnapshot(observed), nil, Result{Forms: 7})
	if view.Summary.Forms != 7 {
		t.Fatalf("Forms = %d, want the analysis result counter 7", view.Summary.Forms)
	}
}

func TestBuildEndpointViewJSDerivedExcludesRoutesAndWebSockets(t *testing.T) {
	snapshot, found, result := viewFixture(t)
	// The view must derive this counter from the included endpoints, not copy
	// the older result counter that also counts routes and WebSockets.
	result.JSDerivedEndpoints = 99
	view := BuildEndpointView(snapshot, found, result)

	inferred := snapshot.Inferred()
	want := 0
	for _, e := range inferred {
		if e.Kind == endpoint.EndpointKindAPICall || e.Kind == endpoint.EndpointKindAPIString {
			want++
		}
	}
	for _, e := range snapshot.All() {
		if hasJSSource(e) {
			want++
		}
	}
	if view.Summary.JSDerived != want {
		t.Fatalf("JSDerived = %d, want %d", view.Summary.JSDerived, want)
	}
	if view.Summary.ClientRoutes != 1 || view.Summary.WebSockets != 1 {
		t.Fatalf("routes/websockets = %+v", view.Summary)
	}
}

func TestBuildEndpointViewDoesNotMutateInputs(t *testing.T) {
	snapshot, found, result := viewFixture(t)
	beforeObserved := snapshot.All()
	beforeInferred := snapshot.Inferred()
	beforeFound := make([]findings.Finding, len(found))
	for i := range found {
		beforeFound[i] = found[i]
		if found[i].Evidence.Details == nil {
			continue
		}
		beforeFound[i].Evidence.Details = make(map[string]string, len(found[i].Evidence.Details))
		for key, value := range found[i].Evidence.Details {
			beforeFound[i].Evidence.Details[key] = value
		}
	}
	beforeHosts := append([]string(nil), result.ExternalHosts...)

	_ = BuildEndpointView(snapshot, found, result)

	if !reflect.DeepEqual(snapshot.All(), beforeObserved) {
		t.Fatal("observed snapshot was mutated")
	}
	if !reflect.DeepEqual(snapshot.Inferred(), beforeInferred) {
		t.Fatal("inferred snapshot was mutated")
	}
	if !reflect.DeepEqual(found, beforeFound) {
		t.Fatal("findings were mutated")
	}
	if !reflect.DeepEqual(result.ExternalHosts, beforeHosts) {
		t.Fatal("analysis result was mutated")
	}
}

func TestBuildEndpointViewIsDeterministic(t *testing.T) {
	snapshot, found, result := viewFixture(t)
	first := BuildEndpointView(snapshot, found, result)
	for i := 0; i < 20; i++ {
		again := BuildEndpointView(snapshot, found, result)
		if !reflect.DeepEqual(first, again) {
			t.Fatalf("view changed on run %d:\nfirst=%+v\nagain=%+v", i, first, again)
		}
	}
}

func TestBuildEndpointViewAdditiveReportFields(t *testing.T) {
	snapshot, found, result := viewFixture(t)
	view := BuildEndpointView(snapshot, found, result)

	byEndpoint := make(map[string]EndpointRow, len(view.Rows))
	for _, row := range view.Rows {
		byEndpoint[row.Endpoint] = row
	}

	observed := byEndpoint["https://example.com/observed"]
	if observed.MethodProvenance != "observed" || observed.Kind != "page" || observed.Inferred {
		t.Fatalf("observed row report fields = %+v", observed)
	}
	if len(observed.SourceRefs) != 2 {
		t.Fatalf("observed SourceRefs = %+v, want two full sources", observed.SourceRefs)
	}
	if got := observed.SourceRefs[0]; got.Type != "js:axios" || got.File != "https://example.com/app.js" || got.Line != 2 {
		t.Fatalf("first full source = %+v", got)
	}

	pattern := byEndpoint["/api/users/{id}"]
	if pattern.MethodProvenance != "default" || pattern.Kind != "api-call" || !pattern.Inferred {
		t.Fatalf("pattern row report fields = %+v", pattern)
	}
	if len(pattern.SourceRefs) != 1 || pattern.SourceRefs[0].File != "https://example.com/app.js" || pattern.SourceRefs[0].Line != 3 {
		t.Fatalf("pattern full source = %+v", pattern.SourceRefs)
	}

	unknown := byEndpoint["https://example.com/api/dynamic"]
	if unknown.MethodProvenance != "unknown" || unknown.Method != "?" {
		t.Fatalf("unknown row = %+v", unknown)
	}

	route := byEndpoint["#/login"]
	if route.MethodProvenance != "unknown" || route.Kind != "client-route" || !route.Inferred {
		t.Fatalf("route row report fields = %+v", route)
	}
	if len(route.FindingRefs) != 0 || len(route.Findings) != 0 {
		t.Fatalf("route row received findings: %+v", route)
	}

	page := byEndpoint["https://example.com/page?q&token"]
	if len(page.FindingRefs) != 3 {
		t.Fatalf("page FindingRefs = %+v, want three references", page.FindingRefs)
	}
	wantIDs := make(map[string]string, len(found))
	for _, finding := range found {
		wantIDs[finding.ID] = finding.Module
	}
	for _, ref := range page.FindingRefs {
		if ref.ID == "" {
			t.Fatalf("empty finding ID in %+v", page.FindingRefs)
		}
		if wantIDs[ref.ID] != ref.Module {
			t.Fatalf("finding ref %+v does not match a finding", ref)
		}
	}
	if len(view.Rows) > 0 {
		before := view.Rows[0]
		again := BuildEndpointView(snapshot, found, result)
		if !reflect.DeepEqual(before, again.Rows[0]) {
			t.Fatal("additive row fields are not deterministic")
		}
	}
}

func TestBuildEndpointViewSourceRefsStripQueryValues(t *testing.T) {
	e := endpoint.Endpoint{
		URL:              "https://example.com/",
		Source:           endpoint.SourceJS,
		AuthContext:      endpoint.AuthAnonymous,
		DiscoveredAt:     viewTime,
		Kind:             endpoint.EndpointKindAPICall,
		MethodProvenance: endpoint.MethodProvenanceDefault,
		Method:           endpoint.MethodGET,
		Pattern:          "/api/secret",
		Inferred:         true,
		Sources: []endpoint.EndpointSource{{
			Type: "js:fetch",
			File: "https://example.com/app.js?token=SECRET#frag",
			Line: 4,
		}},
	}
	view := BuildEndpointView(endpoint.NewSnapshot([]endpoint.Endpoint{e}), nil, Result{})
	if len(view.Rows) != 1 || len(view.Rows[0].SourceRefs) != 1 {
		t.Fatalf("rows = %+v", view.Rows)
	}
	got := view.Rows[0].SourceRefs[0].File
	if got != "https://example.com/app.js" {
		t.Fatalf("report source file = %q, want path without query or fragment", got)
	}
	if strings.Contains(got, "SECRET") || strings.Contains(got, "token") || strings.Contains(got, "frag") {
		t.Fatalf("report source file leaked query data: %q", got)
	}
}

func TestBuildEndpointViewInlineSource(t *testing.T) {
	e := endpoint.Endpoint{
		URL:              "https://example.com/",
		Source:           endpoint.SourceJS,
		AuthContext:      endpoint.AuthAnonymous,
		DiscoveredAt:     viewTime,
		Kind:             endpoint.EndpointKindAPICall,
		MethodProvenance: endpoint.MethodProvenanceDefault,
		Method:           endpoint.MethodGET,
		Pattern:          "/inline",
		Inferred:         true,
		Sources:          []endpoint.EndpointSource{{Type: "js:fetch", File: "https://example.com/page", Line: 7, Inline: true}},
	}
	view := BuildEndpointView(endpoint.NewSnapshot([]endpoint.Endpoint{e}), nil, Result{})
	if len(view.Rows) != 1 || len(view.Rows[0].Sources) != 1 {
		t.Fatalf("rows = %+v", view.Rows)
	}
	if got, want := view.Rows[0].Sources[0], "inline:/page:7"; got != want {
		t.Fatalf("inline source = %q, want %q", got, want)
	}
}
