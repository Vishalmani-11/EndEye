package discovery

import (
	"strings"
	"testing"
)

func TestExtractScripts(t *testing.T) {
	body := `<!doctype html>
<html><head>
<base href="/base/">
<script src="app.js"></script>
<script src="app.js"></script>
<script src="https://other.example/track.js"></script>
<script type="application/json">{"secret":"not-javascript"}</script>
<script type="module">const route = "/api/users";</script>
<script>const q = location.hash; document.body.innerHTML = q;</script>
</head></html>`
	result, err := Extract(Page{
		URL:          "https://example.com/dir/page",
		StatusCode:   200,
		ContentType:  "text/html",
		Body:         []byte(body),
		DiscoveredAt: testTime,
	}, ExtractOptions{AllowURL: func(raw string) bool {
		return strings.HasPrefix(raw, "https://example.com/")
	}})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	if len(result.Scripts) != 3 {
		t.Fatalf("scripts = %+v, want 3", result.Scripts)
	}
	external := result.Scripts[0]
	if external.Inline || external.URL != "https://example.com/base/app.js" {
		t.Fatalf("external script = %+v", external)
	}
	if external.SourceURL != "https://example.com/dir/page" || external.Source != "" {
		t.Fatalf("external script metadata = %+v", external)
	}
	if !external.Discovered.Equal(testTime) {
		t.Fatalf("external discovered = %v", external.Discovered)
	}
	if !result.Scripts[1].Inline || !strings.Contains(result.Scripts[1].Source, "/api/users") {
		t.Fatalf("inline module = %+v", result.Scripts[1])
	}
	if !result.Scripts[2].Inline || !strings.Contains(result.Scripts[2].Source, "innerHTML") {
		t.Fatalf("inline script = %+v", result.Scripts[2])
	}
	for _, script := range result.Scripts {
		if strings.Contains(script.Source, "not-javascript") {
			t.Fatalf("non-JavaScript script was retained: %+v", script)
		}
	}
}

func TestExtractScriptsRejectsOutOfScopeAndInvalidSources(t *testing.T) {
	body := `<script src="https://evil.example/a.js"></script>
<script src="javascript:alert(1)"></script>
<script type="text/template"><div>template</div></script>
<script></script>`
	result, err := Extract(Page{
		URL:          "https://example.com/",
		StatusCode:   200,
		ContentType:  "text/html",
		Body:         []byte(body),
		DiscoveredAt: testTime,
	}, ExtractOptions{AllowURL: func(raw string) bool {
		return strings.HasPrefix(raw, "https://example.com/")
	}})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	if len(result.Scripts) != 0 {
		t.Fatalf("scripts = %+v, want none", result.Scripts)
	}
}

func TestExtractScriptTypes(t *testing.T) {
	body := `<script type="application/json" src="/data.json"></script>
<script type="text/template" src="/template.js"></script>
<script type="module" src="/mod.js"></script>
<script type="text/javascript; charset=utf-8">const a = "/api/a";</script>
<script type="application/ecmascript">const b = "/api/b";</script>`
	result, err := Extract(Page{
		URL:          "https://example.com/",
		StatusCode:   200,
		ContentType:  "text/html",
		Body:         []byte(body),
		DiscoveredAt: testTime,
	}, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	if len(result.Scripts) != 3 {
		t.Fatalf("scripts = %+v, want module and two inline scripts", result.Scripts)
	}
	if result.Scripts[0].Inline || result.Scripts[0].URL != "https://example.com/mod.js" {
		t.Fatalf("module script = %+v", result.Scripts[0])
	}
	if !result.Scripts[1].Inline || !strings.Contains(result.Scripts[1].Source, "/api/a") {
		t.Fatalf("parameterized JavaScript type = %+v", result.Scripts[1])
	}
	if !result.Scripts[2].Inline || !strings.Contains(result.Scripts[2].Source, "/api/b") {
		t.Fatalf("application/ecmascript = %+v", result.Scripts[2])
	}
}

func TestExtractScriptsMalformedHTML(t *testing.T) {
	body := `<html><body><script>const x = "<div>";` // unclosed script
	result, err := Extract(Page{
		URL:          "https://example.com/",
		StatusCode:   200,
		ContentType:  "text/html",
		Body:         []byte(body),
		DiscoveredAt: testTime,
	}, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	if len(result.Scripts) != 1 || !result.Scripts[0].Inline {
		t.Fatalf("scripts = %+v", result.Scripts)
	}
	if !strings.Contains(result.Scripts[0].Source, "const x") {
		t.Fatalf("inline source = %q", result.Scripts[0].Source)
	}
}

func TestExtractHiddenFormFields(t *testing.T) {
	body := `<form action="/save" method="post">
		<input type="hidden" name="csrf_token">
		<input type="hidden" name="mode">
		<input name="title">
	</form>`
	result, err := Extract(Page{
		URL:          "https://example.com/",
		StatusCode:   200,
		ContentType:  "text/html",
		Body:         []byte(body),
		DiscoveredAt: testTime,
	}, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	if len(result.Page.Forms) != 1 {
		t.Fatalf("forms = %+v", result.Page.Forms)
	}
	form := result.Page.Forms[0]
	hidden := make(map[string]bool)
	for _, param := range form.Parameters {
		hidden[param.Name] = param.Hidden
	}
	if !hidden["csrf_token"] || !hidden["mode"] || hidden["title"] {
		t.Fatalf("hidden metadata = %+v", form.Parameters)
	}
}
