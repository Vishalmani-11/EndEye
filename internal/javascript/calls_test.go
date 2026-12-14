package javascript

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/observation"
)

func TestTokenizerRegexLiteralDoesNotSwallowCode(t *testing.T) {
	// The regex body deliberately contains a double quote, a single quote, a
	// backtick and escaped slashes. The following statements are on the same
	// line so a string-scanning mistake would swallow them.
	source := "const re = /[\"'\x60]\\/api\\//; const route = \"/kept\"; fetch(\"/api/after\", {method: \"POST\"});"
	report := AnalyzeSource(source)
	if !hasRoute(report.Routes, "/kept") {
		t.Fatalf("route after regex was swallowed: %+v", report.Routes)
	}
	if !hasRoute(report.Routes, "/api/after") {
		t.Fatalf("call after regex was swallowed: %+v", report.Routes)
	}
	if hasRoute(report.Routes, "/api") {
		t.Fatalf("regex body produced a false route: %+v", report.Routes)
	}
	if !hasMethod(report.Methods, "POST", "/api/after") {
		t.Fatalf("method after regex was swallowed: %+v", report.Methods)
	}
}

func TestTokenizerStatementRegexLiteralDoesNotSwallowCode(t *testing.T) {
	// A regex may begin a statement after a control-flow condition. The same
	// quote, backtick and slash body must not become a string token.
	source := "if (ok) /[\"'\x60]\\/api\\//.test(value); const route = \"/kept\"; fetch(\"/api/after\");"
	report := AnalyzeSource(source)
	if !hasRoute(report.Routes, "/kept") {
		t.Fatalf("route after statement regex was swallowed: %+v", report.Routes)
	}
	if !hasRoute(report.Routes, "/api/after") {
		t.Fatalf("call after statement regex was swallowed: %+v", report.Routes)
	}
	if hasRoute(report.Routes, "/api") {
		t.Fatalf("statement regex body produced a false route: %+v", report.Routes)
	}
	if !hasMethod(report.Methods, "GET", "/api/after") {
		t.Fatalf("method after statement regex was swallowed: %+v", report.Methods)
	}
}

func TestTokenizerDivisionDoesNotBecomeRegex(t *testing.T) {
	tests := []struct {
		name   string
		source string
	}{
		{
			name:   "single division",
			source: `const ratio = a / b; const route = "/kept"; fetch("/api/after");`,
		},
		{
			name:   "chained division",
			source: `const ratio = a / b / c; const route = "/kept"; fetch("/api/after");`,
		},
		{
			name:   "call result division",
			source: `const ratio = fn() / b / c; const route = "/kept"; fetch("/api/after");`,
		},
		{
			name:   "index result division",
			source: `const ratio = arr[0] / b / c; const route = "/kept"; fetch("/api/after");`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := AnalyzeSource(tt.source)
			if !hasRoute(report.Routes, "/kept") || !hasRoute(report.Routes, "/api/after") {
				t.Fatalf("division swallowed following code: %+v", report.Routes)
			}
			if !hasMethod(report.Methods, "GET", "/api/after") {
				t.Fatalf("division swallowed the fetch call: %+v", report.Methods)
			}
		})
	}
}

func TestExtractCallsByKindAndProvenance(t *testing.T) {
	tests := []struct {
		name       string
		source     string
		kind       string
		method     string
		provenance string
		pattern    string
		partial    bool
	}{
		{
			name:       "fetch observed",
			source:     `fetch("/api/users", {method: "POST"});`,
			kind:       CallKindFetch,
			method:     "POST",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "fetch default",
			source:     `fetch("/api/users");`,
			kind:       CallKindFetch,
			method:     "GET",
			provenance: MethodProvenanceDefault,
			pattern:    "/api/users",
		},
		{
			name:       "fetch unknown method",
			source:     `fetch("/api/users", {method: verb});`,
			kind:       CallKindFetch,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/api/users",
		},
		{
			name:       "xhr observed",
			source:     `const xhr = new XMLHttpRequest(); xhr.open("PUT", "/api/item");`,
			kind:       CallKindXHR,
			method:     "PUT",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/item",
		},
		{
			name:       "xhr unknown",
			source:     `const xhr = new XMLHttpRequest(); xhr.open(verb, "/api/item");`,
			kind:       CallKindXHR,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/api/item",
		},
		{
			name:       "axios get",
			source:     `axios.get("/api/users");`,
			kind:       CallKindAxios,
			method:     "GET",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "axios post",
			source:     `axios.post("/api/users", body);`,
			kind:       CallKindAxios,
			method:     "POST",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "axios put",
			source:     `axios.put("/api/users/1");`,
			kind:       CallKindAxios,
			method:     "PUT",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users/1",
		},
		{
			name:       "axios delete",
			source:     `axios.delete("/api/users/1");`,
			kind:       CallKindAxios,
			method:     "DELETE",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users/1",
		},
		{
			name:       "axios patch",
			source:     `axios.patch("/api/users/1", body);`,
			kind:       CallKindAxios,
			method:     "PATCH",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users/1",
		},
		{
			name:       "axios request config",
			source:     `axios.request({url: "/api/search", method: "PATCH"});`,
			kind:       CallKindAxios,
			method:     "PATCH",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/search",
		},
		{
			name:       "axios config",
			source:     `axios({url: "/api/search", method: "POST"});`,
			kind:       CallKindAxios,
			method:     "POST",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/search",
		},
		{
			name:       "axios config without method",
			source:     `axios({url: "/api/search"});`,
			kind:       CallKindAxios,
			method:     "GET",
			provenance: MethodProvenanceDefault,
			pattern:    "/api/search",
		},
		{
			name:       "jquery ajax method",
			source:     `$.ajax({url: "/api/users", method: "POST"});`,
			kind:       CallKindJQuery,
			method:     "POST",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "jquery ajax type",
			source:     `jQuery.ajax({url: "/api/users", type: "DELETE"});`,
			kind:       CallKindJQuery,
			method:     "DELETE",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "jquery get",
			source:     `$.get("/api/users");`,
			kind:       CallKindJQuery,
			method:     "GET",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "jquery post",
			source:     `$.post("/api/users");`,
			kind:       CallKindJQuery,
			method:     "POST",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "jquery getJSON",
			source:     `$.getJSON("/api/users");`,
			kind:       CallKindJQuery,
			method:     "GET",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "angular http get",
			source:     `this.http.get("/api/users");`,
			kind:       CallKindAngular,
			method:     "GET",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "angular http post",
			source:     `this.http.post("/api/users", body);`,
			kind:       CallKindAngular,
			method:     "POST",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "angular http service get",
			source:     `$http.get("/api/users");`,
			kind:       CallKindAngular,
			method:     "GET",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "angular http service post",
			source:     `$http.post("/api/users");`,
			kind:       CallKindAngular,
			method:     "POST",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "angular http service config",
			source:     `$http({url: "/api/users", method: "PUT"});`,
			kind:       CallKindAngular,
			method:     "PUT",
			provenance: MethodProvenanceObserved,
			pattern:    "/api/users",
		},
		{
			name:       "websocket",
			source:     `new WebSocket("/ws");`,
			kind:       CallKindWebSocket,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/ws",
		},
		{
			name:       "eventsource",
			source:     `new EventSource("/events");`,
			kind:       CallKindEventSource,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/events",
		},
		{
			name:       "window open",
			source:     `window.open("/next");`,
			kind:       CallKindNavigation,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/next",
		},
		{
			name:       "location href",
			source:     `location.href = "/next";`,
			kind:       CallKindNavigation,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/next",
		},
		{
			name:       "location assign",
			source:     `location.assign("/next");`,
			kind:       CallKindNavigation,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/next",
		},
		{
			name:       "location replace",
			source:     `location.replace("/next");`,
			kind:       CallKindNavigation,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/next",
		},
		{
			name:       "router component",
			source:     `const routes = [{path: "users", component: UsersComponent}];`,
			kind:       CallKindRouter,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/users",
		},
		{
			name:       "router load children",
			source:     `const routes = [{path: "lazy", loadChildren: () => import("./lazy")}];`,
			kind:       CallKindRouter,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/lazy",
		},
		{
			name:       "router children",
			source:     `const routes = [{path: "admin", children: []}];`,
			kind:       CallKindRouter,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/admin",
		},
		{
			name:       "router redirect",
			source:     `const routes = [{path: "old", redirectTo: "/new"}];`,
			kind:       CallKindRouter,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "/old",
		},
		{
			name:       "hash route",
			source:     `const route = "#/x";`,
			kind:       CallKindClientRoute,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "#/x",
		},
		{
			name:       "hashbang route",
			source:     `const route = "#!/x";`,
			kind:       CallKindClientRoute,
			method:     "",
			provenance: MethodProvenanceUnknown,
			pattern:    "#!/x",
		},
		{
			name:       "const base concat",
			source:     `const base = "/api"; fetch(base + "/users");`,
			kind:       CallKindFetch,
			method:     "GET",
			provenance: MethodProvenanceDefault,
			pattern:    "/api/users",
		},
		{
			name:       "template unresolved",
			source:     "fetch(`/api/users/${id}`);",
			kind:       CallKindFetch,
			method:     "GET",
			provenance: MethodProvenanceDefault,
			pattern:    "/api/users/{id}",
			partial:    true,
		},
		{
			name:       "template const base",
			source:     "const base = \"/api\"; fetch(`${base}/users`);",
			kind:       CallKindFetch,
			method:     "GET",
			provenance: MethodProvenanceDefault,
			pattern:    "/api/users",
		},
		{
			name:       "concat unresolved",
			source:     `fetch("/api/users/" + id);`,
			kind:       CallKindFetch,
			method:     "GET",
			provenance: MethodProvenanceDefault,
			pattern:    "/api/users/{id}",
			partial:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := AnalyzeSource(tt.source)
			call := findCall(report.Calls, tt.kind, tt.pattern)
			if call == nil {
				t.Fatalf("call %s %q missing: %+v", tt.kind, tt.pattern, report.Calls)
			}
			if call.Method != tt.method {
				t.Fatalf("method = %q, want %q (%+v)", call.Method, tt.method, call)
			}
			if call.MethodProvenance != tt.provenance {
				t.Fatalf("provenance = %q, want %q (%+v)", call.MethodProvenance, tt.provenance, call)
			}
			if call.Partial != tt.partial {
				t.Fatalf("partial = %v, want %v (%+v)", call.Partial, tt.partial, call)
			}
			if call.Line <= 0 {
				t.Fatalf("line = %d, want positive (%+v)", call.Line, call)
			}
			if call.URL == "" || !call.Inline {
				t.Fatalf("inline metadata = url %q inline %v", call.URL, call.Inline)
			}
		})
	}
}

func TestFetchMethodProvenanceGaps(t *testing.T) {
	tests := []struct {
		name       string
		call       string
		kind       string
		method     string
		provenance string
	}{
		{"nonliteral method", `fetch(u, {method: m});`, CallKindFetch, "", MethodProvenanceUnknown},
		{"call expression method", `fetch(u, {method: getMethod()});`, CallKindFetch, "", MethodProvenanceUnknown},
		{"concatenated method", `fetch(u, {method: "PO" + "ST"});`, CallKindFetch, "", MethodProvenanceUnknown},
		{"shorthand method", `fetch(u, {method});`, CallKindFetch, "", MethodProvenanceUnknown},
		{"computed method", `fetch(u, {["method"]: "POST"});`, CallKindFetch, "", MethodProvenanceUnknown},
		{"spread only", `fetch(u, {...defaults});`, CallKindFetch, "", MethodProvenanceUnknown},
		{"spread with literal method", `fetch(u, {...defaults, method: "post"});`, CallKindFetch, "POST", MethodProvenanceObserved},
		{"no method", `fetch(u, {headers: h});`, CallKindFetch, "GET", MethodProvenanceDefault},
		{"nested method", `fetch(u, {headers: {method: "POST"}});`, CallKindFetch, "GET", MethodProvenanceDefault},
		{"quoted method", `fetch(u, {"method": "put"});`, CallKindFetch, "PUT", MethodProvenanceObserved},
		{"non-object options", `fetch(u, opts);`, CallKindFetch, "", MethodProvenanceUnknown},
		{"no options", `fetch(u);`, CallKindFetch, "GET", MethodProvenanceDefault},
		{"unterminated object", `fetch(u, {method: "post"`, CallKindFetch, "", MethodProvenanceUnknown},
		{"unknown literal method", `fetch(u, {method: "FOO"});`, CallKindFetch, "", MethodProvenanceUnknown},
		{"jquery get", `$.get(u);`, CallKindJQuery, "GET", MethodProvenanceObserved},
		{"jquery getJSON", `$.getJSON(u);`, CallKindJQuery, "GET", MethodProvenanceObserved},
		{"jquery post", `$.post(u);`, CallKindJQuery, "POST", MethodProvenanceObserved},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := `const u = "/api/users";` + tt.call
			report := AnalyzeSource(source)
			call := findCall(report.Calls, tt.kind, "/api/users")
			if call == nil {
				t.Fatalf("%s call missing: %+v", tt.kind, report.Calls)
			}
			if call.Method != tt.method || call.MethodProvenance != tt.provenance {
				t.Fatalf("method = %q/%q, want %q/%q (%+v)",
					call.Method, call.MethodProvenance, tt.method, tt.provenance, call)
			}
		})
	}
}

func TestMethodProvenanceObjectCallers(t *testing.T) {
	tests := []struct {
		name       string
		call       string
		kind       string
		method     string
		provenance string
	}{
		{"axios literal", `axios({url: u, method: "post"});`, CallKindAxios, "POST", MethodProvenanceObserved},
		{"axios nonliteral", `axios({url: u, method: m});`, CallKindAxios, "", MethodProvenanceUnknown},
		{"axios computed", `axios({url: u, ["method"]: "POST"});`, CallKindAxios, "", MethodProvenanceUnknown},
		{"axios shorthand", `axios({url: u, method});`, CallKindAxios, "", MethodProvenanceUnknown},
		{"axios spread", `axios({url: u, ...defaults});`, CallKindAxios, "", MethodProvenanceUnknown},
		{"axios spread literal", `axios({url: u, ...defaults, method: "post"});`, CallKindAxios, "POST", MethodProvenanceObserved},
		{"axios no method", `axios({url: u});`, CallKindAxios, "GET", MethodProvenanceDefault},
		{"axios nested method", `axios({url: u, headers: {method: "POST"}});`, CallKindAxios, "GET", MethodProvenanceDefault},
		{"axios quoted", `axios({url: u, "method": "put"});`, CallKindAxios, "PUT", MethodProvenanceObserved},
		{"axios unterminated", `axios({url: u, method: "post"`, CallKindAxios, "", MethodProvenanceUnknown},
		{"axios unknown literal", `axios({url: u, method: "FOO"});`, CallKindAxios, "", MethodProvenanceUnknown},

		{"axios request literal", `axios.request({url: u, method: "patch"});`, CallKindAxios, "PATCH", MethodProvenanceObserved},
		{"axios request spread", `axios.request({url: u, ...defaults});`, CallKindAxios, "", MethodProvenanceUnknown},
		{"axios request spread literal", `axios.request({url: u, ...defaults, method: "delete"});`, CallKindAxios, "DELETE", MethodProvenanceObserved},
		{"axios request no method", `axios.request({url: u});`, CallKindAxios, "GET", MethodProvenanceDefault},
		{"axios request nested", `axios.request({url: u, headers: {method: "POST"}});`, CallKindAxios, "GET", MethodProvenanceDefault},
		{"axios request computed", `axios.request({url: u, ["method"]: "POST"});`, CallKindAxios, "", MethodProvenanceUnknown},
		{"axios request unterminated", `axios.request({url: u, method: "post"`, CallKindAxios, "", MethodProvenanceUnknown},

		{"jquery method", `$.ajax({url: u, method: "post"});`, CallKindJQuery, "POST", MethodProvenanceObserved},
		{"jquery type", `$.ajax({url: u, type: "put"});`, CallKindJQuery, "PUT", MethodProvenanceObserved},
		{"jquery nonliteral", `$.ajax({url: u, method: m});`, CallKindJQuery, "", MethodProvenanceUnknown},
		{"jquery spread", `$.ajax({url: u, ...defaults});`, CallKindJQuery, "", MethodProvenanceUnknown},
		{"jquery spread method", `$.ajax({url: u, ...defaults, method: "post"});`, CallKindJQuery, "POST", MethodProvenanceObserved},
		{"jquery spread type", `$.ajax({url: u, ...defaults, type: "put"});`, CallKindJQuery, "PUT", MethodProvenanceObserved},
		{"jquery no method", `$.ajax({url: u});`, CallKindJQuery, "GET", MethodProvenanceDefault},
		{"jquery nested type", `$.ajax({url: u, headers: {type: "POST"}});`, CallKindJQuery, "GET", MethodProvenanceDefault},
		{"jquery computed", `$.ajax({url: u, ["method"]: "POST"});`, CallKindJQuery, "", MethodProvenanceUnknown},
		{"jquery shorthand method", `$.ajax({url: u, method});`, CallKindJQuery, "", MethodProvenanceUnknown},
		{"jquery shorthand type", `$.ajax({url: u, type});`, CallKindJQuery, "", MethodProvenanceUnknown},
		{"jquery quoted", `$.ajax({url: u, "type": "delete"});`, CallKindJQuery, "DELETE", MethodProvenanceObserved},
		{"jquery unterminated", `$.ajax({url: u, method: "post"`, CallKindJQuery, "", MethodProvenanceUnknown},
		{"jquery unknown literal", `$.ajax({url: u, type: "FOO"});`, CallKindJQuery, "", MethodProvenanceUnknown},

		{"http literal", `$http({url: u, method: "post"});`, CallKindAngular, "POST", MethodProvenanceObserved},
		{"http nonliteral", `$http({url: u, method: m});`, CallKindAngular, "", MethodProvenanceUnknown},
		{"http spread", `$http({url: u, ...defaults});`, CallKindAngular, "", MethodProvenanceUnknown},
		{"http spread literal", `$http({url: u, ...defaults, method: "put"});`, CallKindAngular, "PUT", MethodProvenanceObserved},
		{"http no method", `$http({url: u});`, CallKindAngular, "GET", MethodProvenanceDefault},
		{"http nested method", `$http({url: u, headers: {method: "POST"}});`, CallKindAngular, "GET", MethodProvenanceDefault},
		{"http computed", `$http({url: u, ["method"]: "POST"});`, CallKindAngular, "", MethodProvenanceUnknown},
		{"http shorthand", `$http({url: u, method});`, CallKindAngular, "", MethodProvenanceUnknown},
		{"http unterminated", `$http({url: u, method: "post"`, CallKindAngular, "", MethodProvenanceUnknown},
		{"http unknown literal", `$http({url: u, method: "FOO"});`, CallKindAngular, "", MethodProvenanceUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := `const u = "/api/users";` + tt.call
			report := AnalyzeSource(source)
			call := findCall(report.Calls, tt.kind, "/api/users")
			if call == nil {
				t.Fatalf("%s call missing: %+v", tt.kind, report.Calls)
			}
			if call.Method != tt.method || call.MethodProvenance != tt.provenance {
				t.Fatalf("method = %q/%q, want %q/%q (%+v)",
					call.Method, call.MethodProvenance, tt.method, tt.provenance, call)
			}
		})
	}
}

func TestExtractCallsRouterRequiresMarker(t *testing.T) {
	source := `
const routes = [
  {path: "no-marker"},
  {path: "with-component", component: UsersComponent},
  {path: "with-children", children: []},
  {path: "with-lazy", loadChildren: () => import("./lazy")},
  {path: "with-redirect", redirectTo: "/login"},
  {path: "with-param/:id", component: UserComponent},
];`
	report := AnalyzeSource(source)
	for _, want := range []string{"/with-component", "/with-children", "/with-lazy", "/with-redirect", "/with-param/{id}"} {
		if findCall(report.Calls, CallKindRouter, want) == nil {
			t.Fatalf("router call %q missing: %+v", want, report.Calls)
		}
	}
	if findCall(report.Calls, CallKindRouter, "/no-marker") != nil {
		t.Fatalf("router path without a marker was accepted: %+v", report.Calls)
	}
	for _, call := range report.Calls {
		if call.Kind == CallKindRouter && strings.HasSuffix(call.Pattern, "/no-marker") {
			t.Fatalf("unmarked router path accepted: %+v", call)
		}
	}
	if call := findCall(report.Calls, CallKindRouter, "/with-param/{id}"); call == nil || !call.Partial {
		t.Fatalf("router parameter was not marked partial: %+v", call)
	}
}

func TestExtractCallsTemplateAndBaseResolution(t *testing.T) {
	source := "const base = \"/api\";\n" +
		"fetch(base);\n" +
		"fetch(base + \"/users\");\n" +
		"fetch(base + \"/\" + id);\n" +
		"fetch(`${base}/items`);\n" +
		"fetch(`${base}/${item}`);\n"
	report := AnalyzeSource(source)
	tests := []struct {
		pattern string
		partial bool
	}{
		{"/api", false},
		{"/api/users", false},
		{"/api/{id}", true},
		{"/api/items", false},
		{"/api/{item}", true},
	}
	for _, tt := range tests {
		call := findCall(report.Calls, CallKindFetch, tt.pattern)
		if call == nil {
			t.Fatalf("fetch call %q missing: %+v", tt.pattern, report.Calls)
		}
		if call.Partial != tt.partial {
			t.Fatalf("call %q partial = %v, want %v", tt.pattern, call.Partial, tt.partial)
		}
		if call.Method != "GET" || call.MethodProvenance != MethodProvenanceDefault {
			t.Fatalf("call %q method = %q/%q", tt.pattern, call.Method, call.MethodProvenance)
		}
	}
}

func TestExtractCallsVendorSkipsRoutesButKeepsDOM(t *testing.T) {
	scripts := []observation.Script{{
		URL:    "https://cdn.example/assets/jquery.min.js",
		Source: `/*! jQuery v3.6.0 | (c) OpenJS Foundation */ fetch("/api/leak"); const q = location.hash; document.getElementById("out").innerHTML = q;`,
	}}
	report := Analyze(scripts)
	if len(report.Files) != 1 || !report.Files[0].Vendor {
		t.Fatalf("vendor file not flagged: %+v", report.Files)
	}
	if report.VendorFiles != 1 {
		t.Fatalf("vendor count = %d, want 1", report.VendorFiles)
	}
	if len(report.Routes) != 0 || len(report.Methods) != 0 || len(report.Calls) != 0 {
		t.Fatalf("vendor routes/methods/calls should be skipped: routes=%+v methods=%+v calls=%+v", report.Routes, report.Methods, report.Calls)
	}
	if !hasSink(report.Sinks, "innerHTML") {
		t.Fatalf("vendor DOM analysis was skipped: %+v", report.Sinks)
	}
	if len(report.Relationships) == 0 {
		t.Fatalf("vendor DOM relationship was skipped: %+v", report.Relationships)
	}
}

func TestExtractCallsVendorBannerAndNonVendor(t *testing.T) {
	banner := AnalyzeSource(`/*! Bootstrap v5.3.0 */ fetch("/api/leak");`)
	if banner.VendorFiles != 1 || len(banner.Calls) != 0 {
		t.Fatalf("bootstrap banner not treated as vendor: files=%+v calls=%+v", banner.Files, banner.Calls)
	}

	ordinary := AnalyzeSource(`const route = "/react"; fetch("/api/react");`)
	if ordinary.VendorFiles != 0 {
		t.Fatalf("ordinary source with a react-like route was marked vendor: %+v", ordinary.Files)
	}
	if findCall(ordinary.Calls, CallKindFetch, "/api/react") == nil {
		t.Fatalf("ordinary source calls missing: %+v", ordinary.Calls)
	}
}

func TestExtractCallsFileMetadata(t *testing.T) {
	report := Analyze([]observation.Script{{
		URL:    "https://example.com/app.js",
		Inline: false,
		Source: `fetch("/api/users");`,
	}})
	call := findCall(report.Calls, CallKindFetch, "/api/users")
	if call == nil {
		t.Fatalf("call missing: %+v", report.Calls)
	}
	if call.URL != "https://example.com/app.js" || call.Inline {
		t.Fatalf("external metadata = url %q inline %v", call.URL, call.Inline)
	}
}

func TestExtractCallsTemplateHashAndRouter(t *testing.T) {
	tests := []struct {
		name    string
		source  string
		kind    string
		pattern string
		partial bool
	}{
		{
			name:    "hash template",
			source:  "const route = `#/users/${id}`;",
			kind:    CallKindClientRoute,
			pattern: "#/users/{id}",
			partial: true,
		},
		{
			name:    "hash template const base",
			source:  "const base = \"#/api\"; const route = `${base}/users`;",
			kind:    CallKindClientRoute,
			pattern: "#/api/users",
		},
		{
			name:    "router template",
			source:  "const routes = [{path: `users/${id}`, component: UserComponent}];",
			kind:    CallKindRouter,
			pattern: "/users/{id}",
			partial: true,
		},
		{
			name:    "router template const base",
			source:  "const base = \"admin\"; const routes = [{path: `${base}/${id}`, component: UserComponent}];",
			kind:    CallKindRouter,
			pattern: "/admin/{id}",
			partial: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := AnalyzeSource(tt.source)
			call := findCall(report.Calls, tt.kind, tt.pattern)
			if call == nil {
				t.Fatalf("call %s %q missing: %+v", tt.kind, tt.pattern, report.Calls)
			}
			if call.Partial != tt.partial {
				t.Fatalf("partial = %v, want %v (%+v)", call.Partial, tt.partial, call)
			}
		})
	}
}

func TestExtractCallsVendorFilenames(t *testing.T) {
	for _, name := range []string{"jquery", "bootstrap", "angular", "react", "lodash", "reveal", "polyfill"} {
		t.Run(name, func(t *testing.T) {
			report := Analyze([]observation.Script{{
				URL:    "https://cdn.example/assets/" + name + ".min.js?version=1",
				Source: `fetch("/api/leak"); document.getElementById("out").innerHTML = location.hash;`,
			}})
			if report.VendorFiles != 1 || len(report.Files) != 1 || !report.Files[0].Vendor {
				t.Fatalf("%s filename not treated as vendor: files=%+v count=%d", name, report.Files, report.VendorFiles)
			}
			if len(report.Routes) != 0 || len(report.Methods) != 0 || len(report.Calls) != 0 {
				t.Fatalf("vendor extraction was not skipped: routes=%+v methods=%+v calls=%+v",
					report.Routes, report.Methods, report.Calls)
			}
			if !hasSink(report.Sinks, "innerHTML") {
				t.Fatalf("vendor DOM analysis was skipped: %+v", report.Sinks)
			}
		})
	}
}

func TestExtractCallsIgnoresPropertyNamedFetch(t *testing.T) {
	source := `const api = {fetch: function () {}}; api.fetch("/api/not-a-request"); window.fetch("/api/real");`
	report := AnalyzeSource(source)
	if findCall(report.Calls, CallKindFetch, "/api/not-a-request") != nil {
		t.Fatalf("property named fetch produced a call: %+v", report.Calls)
	}
	if findCall(report.Calls, CallKindFetch, "/api/real") == nil {
		t.Fatalf("window.fetch did not produce a call: %+v", report.Calls)
	}
}

func FuzzExtractCalls(f *testing.F) {
	for _, seed := range []string{
		`fetch("/api/users")`,
		`fetch("/api/users", {method: "POST"})`,
		"const base = \"/api\"; fetch(`${base}/${id}`);",
		`axios.post("/api/users")`,
		`$.ajax({url: "/api", method: "PATCH"})`,
		`new WebSocket("/ws")`,
		`const routes = [{path: "users/:id", component: UsersComponent}];`,
		`const route = "#!/x";`,
		"const re = /[\"'\x60]\\/api\\//; fetch(\"/api/after\");",
		`const ratio = a / b / c; fetch("/api/after");`,
		`/*! jQuery v3.6.0 */ fetch("/api/noise");`,
		"`unterminated ${location.hash",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 64<<10 {
			t.Skip()
		}
		first := AnalyzeSource(source)
		second := AnalyzeSource(source)
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("non-deterministic analysis for %q", source)
		}
		for _, call := range first.Calls {
			if call.Pattern == "" {
				t.Fatalf("empty call pattern: %+v", call)
			}
			switch call.MethodProvenance {
			case MethodProvenanceObserved, MethodProvenanceDefault:
			case MethodProvenanceUnknown:
				if call.Method != "" {
					t.Fatalf("unknown provenance invented method %q: %+v", call.Method, call)
				}
			default:
				t.Fatalf("invalid provenance %q: %+v", call.MethodProvenance, call)
			}
		}
	})
}

func findCall(calls []Call, kind, pattern string) *Call {
	for i := range calls {
		if calls[i].Kind == kind && calls[i].Pattern == pattern {
			return &calls[i]
		}
	}
	return nil
}
