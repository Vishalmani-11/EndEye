package javascript

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/observation"
)

func TestAnalyzeStaticJavaScript(t *testing.T) {
	source := `
const routes = ["/api/users", "/v1/items?x=1", "https://example.com/admin", "/logo.png", "/has space"];
fetch("/api/login", {method: "POST", body: "x"});
const xhr = new XMLHttpRequest();
xhr.open("PUT", "/api/item");
const q = location.hash;
document.getElementById("out").innerHTML = q;
document.write(location.search);
window.location = location.hash;
location.href = "/next";
`
	report := AnalyzeSource(source)
	if report.Truncated {
		t.Fatal("unexpected truncation")
	}
	if len(report.Files) != 1 || report.Files[0].Lines == 0 {
		t.Fatalf("files = %+v", report.Files)
	}
	for _, want := range []string{"/api/users", "/v1/items", "/admin", "/api/login", "/api/item", "/next"} {
		if !hasRoute(report.Routes, want) {
			t.Fatalf("route %q missing: %+v", want, report.Routes)
		}
	}
	for _, reject := range []string{"/logo.png", "/has space"} {
		if hasRoute(report.Routes, reject) {
			t.Fatalf("route %q should have been rejected", reject)
		}
	}
	if !hasMethod(report.Methods, "POST", "/api/login") {
		t.Fatalf("fetch method missing: %+v", report.Methods)
	}
	if !hasMethod(report.Methods, "PUT", "/api/item") {
		t.Fatalf("xhr method missing: %+v", report.Methods)
	}
	if !hasSource(report.Sources, "location.hash") || !hasSource(report.Sources, "location.search") {
		t.Fatalf("sources = %+v", report.Sources)
	}
	if !hasSink(report.Sinks, "innerHTML") || !hasSink(report.Sinks, "document.write") {
		t.Fatalf("sinks = %+v", report.Sinks)
	}
	var medium, high bool
	for _, rel := range report.Relationships {
		if rel.Source == "location.hash" && rel.Sink == "innerHTML" && rel.Confidence == "medium" {
			medium = true
		}
		if rel.Source == "location.search" && rel.Sink == "document.write" && rel.Confidence == "high" {
			high = true
		}
	}
	if !medium || !high {
		t.Fatalf("relationships = %+v", report.Relationships)
	}
	var tainted, plain bool
	for _, ref := range report.Redirects {
		if ref.Pattern == "window.location assignment" && ref.Tainted {
			tainted = true
		}
		if ref.Pattern == "location.href assignment" && !ref.Tainted {
			plain = true
		}
	}
	if !tainted || !plain {
		t.Fatalf("redirects = %+v", report.Redirects)
	}
}

func TestAnalyzeMarksMinifiedFiles(t *testing.T) {
	tests := []struct {
		name   string
		url    string
		source string
		want   bool
	}{
		{
			name:   "minified path",
			url:    "https://cdn.example/assets/app.min.js?v=1",
			source: `const q=location.hash;document.body.innerHTML=q;`,
			want:   true,
		},
		{
			name:   "line longer than threshold",
			url:    "https://example.com/app.js",
			source: strings.Repeat("a", 1001),
			want:   true,
		},
		{
			name:   "line at threshold",
			url:    "https://example.com/app.js",
			source: strings.Repeat("a", 1000),
			want:   false,
		},
		{
			name:   "large compact source",
			url:    "https://example.com/app.js",
			source: strings.Repeat("a", 4096),
			want:   true,
		},
		{
			name:   "three short lines",
			url:    "https://example.com/app.js",
			source: strings.Repeat("a", 1000) + "\n" + strings.Repeat("b", 1000) + "\n" + strings.Repeat("c", 1000),
			want:   false,
		},
		{
			name:   "ordinary multiline source",
			url:    "https://example.com/app.js",
			source: "const q = location.hash;\ndocument.body.innerHTML = q;\n",
			want:   false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := Analyze([]observation.Script{{URL: tt.url, Source: tt.source}})
			if len(report.Files) != 1 {
				t.Fatalf("files = %+v", report.Files)
			}
			if got := report.Files[0].Minified; got != tt.want {
				t.Fatalf("Minified = %v, want %v (file %+v)", got, tt.want, report.Files[0])
			}
		})
	}
}

func TestAnalyzeRedirectSourceOrdering(t *testing.T) {
	report := AnalyzeSource(`location.href = location.hash;`)
	if len(report.Redirects) != 1 {
		t.Fatalf("redirects = %+v", report.Redirects)
	}
	if !report.Redirects[0].Tainted {
		t.Fatalf("location.href assignment from location.hash was not tainted: %+v", report.Redirects[0])
	}
}

func TestAnalyzeRedirectForms(t *testing.T) {
	tests := []struct {
		name    string
		source  string
		pattern string
		tainted bool
	}{
		{"bare location", `location = location.hash;`, "location assignment", true},
		{"location href", `location.href = location.search;`, "location.href assignment", true},
		{"location assign", `location.assign(location.search);`, "location.assign call", true},
		{"window assignment", `window.location = "/next";`, "window.location assignment", false},
		{"document href", `document.location.href = "/next";`, "document.location.href assignment", false},
		{"top assignment", `top.location = location.hash;`, "top.location assignment", true},
		{"self replace", `self.location.replace(location.search);`, "self.location.replace call", true},
		{"window assign", `window.location.assign(location.hash);`, "window.location.assign call", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := AnalyzeSource(tt.source)
			if len(report.Redirects) != 1 {
				t.Fatalf("redirects = %+v, want exactly one", report.Redirects)
			}
			ref := report.Redirects[0]
			if ref.Pattern != tt.pattern || ref.Tainted != tt.tainted {
				t.Fatalf("redirect = %+v, want pattern %q tainted %v", ref, tt.pattern, tt.tainted)
			}
		})
	}
}

func TestAnalyzeRejectsAssetAndInvalidRoutes(t *testing.T) {
	report := AnalyzeSource(`const a = "/app.js"; const b = "//evil.example/x"; const c = "/../admin"; const d = "/api";`)
	if len(report.Routes) != 1 || report.Routes[0].Path != "/api" {
		t.Fatalf("routes = %+v, want only /api", report.Routes)
	}
}

func TestAnalyzeMalformedInputIsBounded(t *testing.T) {
	inputs := []string{
		`const x = "unterminated`,
		`/* unclosed comment`,
		"`unterminated template ${location.hash",
		`document.getElementById("x").innerHTML = `,
		"fetch('/api', {method:",
		"\x00\x01\x02",
		strings.Repeat("(", 1000),
		strings.Repeat("fetch(", 500),
	}
	for _, input := range inputs {
		report := AnalyzeSource(input)
		if report.Files == nil {
			t.Fatalf("malformed input %q produced no file report", input[:min(len(input), 20)])
		}
	}
}

func TestAnalyzeSourceSizeCap(t *testing.T) {
	source := strings.Repeat("x", MaxSourceBytes+10)
	report := AnalyzeSource(source)
	if len(report.Files) != 1 || !report.Files[0].Truncated || report.Files[0].Bytes != MaxSourceBytes {
		t.Fatalf("files = %+v", report.Files)
	}
	if !report.Truncated {
		t.Fatal("report should record truncation")
	}
}

func TestAnalyzeIsDeterministic(t *testing.T) {
	source := `fetch("/b"); fetch("/a"); const q = location.search; document.write(q);`
	first := AnalyzeSource(source)
	second := AnalyzeSource(source)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("analysis is not deterministic:\n%+v\n%+v", first, second)
	}
}

func FuzzAnalyzeSource(f *testing.F) {
	for _, seed := range []string{
		"",
		`fetch("/api", {method:"POST"})`,
		`const q = location.hash; document.body.innerHTML = q;`,
		`location.href = location.hash;`,
		`const x = "unterminated`,
		"`template ${location.search}`",
		strings.Repeat("(", 100),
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
	})
}

func hasRoute(routes []Route, path string) bool {
	for _, route := range routes {
		if route.Path == path {
			return true
		}
	}
	return false
}

func hasMethod(methods []Method, verb, route string) bool {
	for _, method := range methods {
		if method.Verb == verb && method.Route == route {
			return true
		}
	}
	return false
}

func hasSource(sources []SourceRef, name string) bool {
	for _, source := range sources {
		if source.Name == name {
			return true
		}
	}
	return false
}

func hasSink(sinks []SinkRef, name string) bool {
	for _, sink := range sinks {
		if sink.Name == name {
			return true
		}
	}
	return false
}
