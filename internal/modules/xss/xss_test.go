package xss

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

var xssTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

type xssClock struct{ now time.Time }

func (c xssClock) Now() time.Time { return c.now }

func xssPage(pageURL string, params []endpoint.Parameter, forms []endpoint.Form) endpoint.Endpoint {
	return endpoint.Endpoint{
		URL:          pageURL,
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		Parameters:   params,
		ContentType:  "text/html",
		StatusCode:   200,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: xssTime,
		Forms:        forms,
		Classes:      []endpoint.Class{endpoint.ClassPage},
	}
}

func xssObservation(rawURL, body string) observation.Response {
	return observation.Response{
		URL:          rawURL,
		Method:       endpoint.MethodGET,
		StatusCode:   200,
		ContentType:  "text/html",
		Body:         []byte(body),
		DiscoveredAt: xssTime,
	}
}

func xssInputWithObservations(pages []endpoint.Endpoint, observations []observation.Response, scripts []observation.Script) core.ScanInput {
	return core.ScanInput{
		Endpoints:    endpoint.NewSnapshot(pages),
		Observations: observations,
		Scripts:      scripts,
		Clock:        xssClock{now: xssTime},
	}
}

func xssInput(pages []endpoint.Endpoint, body string, scripts []observation.Script, withObservation bool) core.ScanInput {
	in := xssInputWithObservations(pages, nil, scripts)
	if withObservation && len(pages) > 0 {
		in.Observations = []observation.Response{xssObservation(pages[0].URL, body)}
	}
	return in
}

func queryParam(name string) []endpoint.Parameter {
	return []endpoint.Parameter{{Name: name, Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
}

func TestAnalyzeReflectionContexts(t *testing.T) {
	tests := []struct {
		name      string
		pageURL   string
		body      string
		wantTitle string
		wantCount int
		wantCtx   string
	}{
		{
			name:      "text",
			pageURL:   "https://example.com/search?q=hello",
			body:      `<html><body>hello</body></html>`,
			wantTitle: "Reflected input in an executable HTML context",
			wantCount: 1,
			wantCtx:   "text",
		},
		{
			name:      "quoted attribute",
			pageURL:   "https://example.com/search?q=hello",
			body:      `<html><body><input value="hello"></body></html>`,
			wantTitle: "Reflected input in an executable HTML context",
			wantCount: 1,
			wantCtx:   "quoted attribute",
		},
		{
			name:      "unquoted attribute",
			pageURL:   "https://example.com/search?q=hello",
			body:      `<html><body><input value=hello></body></html>`,
			wantTitle: "Reflected input in an executable HTML context",
			wantCount: 1,
			wantCtx:   "unquoted attribute",
		},
		{
			name:      "event handler attribute",
			pageURL:   "https://example.com/search?q=hello",
			body:      `<html><body><div onclick="hello()">x</div></body></html>`,
			wantTitle: "Reflected input in an executable HTML context",
			wantCount: 1,
			wantCtx:   "event handler attribute",
		},
		{
			name:      "script body",
			pageURL:   "https://example.com/search?q=hello",
			body:      `<html><script>var x = "hello";</script></html>`,
			wantTitle: "Reflected input in an executable HTML context",
			wantCount: 1,
			wantCtx:   "script",
		},
		{
			name:      "style body",
			pageURL:   "https://example.com/search?q=hello",
			body:      `<html><style>/* hello */</style></html>`,
			wantTitle: "Reflected input in an executable HTML context",
			wantCount: 1,
			wantCtx:   "style",
		},
		{
			name:      "HTML comment",
			pageURL:   "https://example.com/search?q=hello",
			body:      `<html><!-- hello --></html>`,
			wantTitle: "Reflected input in an executable HTML context",
			wantCount: 1,
			wantCtx:   "HTML comment",
		},
		{
			name:      "dangerous URL attribute",
			pageURL:   "https://example.com/search?q=javascript%3Aalert(1)",
			body:      `<html><a href="javascript:alert(1)">x</a></html>`,
			wantTitle: "Reflected input in an executable HTML context",
			wantCount: 1,
			wantCtx:   "URL attribute",
		},
		{
			name:      "safe URL attribute is observation only",
			pageURL:   "https://example.com/search?q=https%3A%2F%2Fexample.com%2Fnext",
			body:      `<html><a href="https://example.com/next">x</a></html>`,
			wantCount: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			page := xssPage(tt.pageURL, queryParam("q"), nil)
			var observations []endpoint.Observation
			in := xssInput([]endpoint.Endpoint{page}, tt.body, nil, true)
			in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
			found, err := New().Analyze(context.Background(), in)
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			if len(found) != tt.wantCount {
				t.Fatalf("findings = %+v", found)
			}
			if tt.wantCount == 0 {
				if len(observations) == 0 {
					t.Fatal("expected an endpoint observation")
				}
				return
			}
			finding := found[0]
			if finding.Title != tt.wantTitle {
				t.Fatalf("title = %q", finding.Title)
			}
			if finding.Status != "potential" || finding.Severity != "medium" || finding.Confidence != "medium" {
				t.Fatalf("finding = %+v", finding)
			}
			if finding.Evidence.Details["context"] != tt.wantCtx {
				t.Fatalf("context = %q, want %q", finding.Evidence.Details["context"], tt.wantCtx)
			}
			if finding.URL != "https://example.com/search" || finding.Parameter != "q" {
				t.Fatalf("finding URL/parameter = %+v", finding)
			}
			if finding.Validated || finding.Timestamp.IsZero() || finding.Evidence.Location == "" {
				t.Fatalf("finding invariants = %+v", finding)
			}
			if finding.Evidence.Details["detection_method"] == "" || finding.Evidence.Details["cannot_conclude"] == "" {
				t.Fatalf("evidence contract = %+v", finding.Evidence.Details)
			}
		})
	}
}

func TestAnalyzeEncodedReflectionIsObservationOnly(t *testing.T) {
	page := xssPage("https://example.com/search?q=hello%3Cworld", queryParam("q"), nil)
	var observations []endpoint.Observation
	in := xssInput([]endpoint.Endpoint{page}, `<html><body>hello&lt;world</body></html>`, nil, true)
	in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("encoded reflection produced findings: %+v", found)
	}
	if len(observations) != 1 || !strings.Contains(observations[0].Text, "encoding") {
		t.Fatalf("observations = %+v", observations)
	}
}

func TestAnalyzeShortOrCommonReflectionIsObservationOnly(t *testing.T) {
	for _, value := range []string{"1", "en", "test"} {
		t.Run(value, func(t *testing.T) {
			page := xssPage("https://example.com/search?q="+value, queryParam("q"), nil)
			var observations []endpoint.Observation
			in := xssInput([]endpoint.Endpoint{page}, `<html><body>`+value+`</body></html>`, nil, true)
			in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
			found, err := New().Analyze(context.Background(), in)
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			if len(found) != 0 {
				t.Fatalf("short/common value %q produced findings: %+v", value, found)
			}
			if len(observations) != 1 {
				t.Fatalf("observations = %+v", observations)
			}
		})
	}
}

func TestAnalyzeReflectionDoesNotRetainValue(t *testing.T) {
	page := xssPage("https://example.com/search?q=alice%40example.com", queryParam("q"), nil)
	found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
		`<html><body>alice@example.com</body></html>`, nil, true))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	data, err := json.Marshal(found[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "alice@example.com") || strings.Contains(string(data), "alice%40example.com") {
		t.Fatalf("reflected value leaked: %s", data)
	}
}

func TestAnalyzeNoReflection(t *testing.T) {
	page := xssPage("https://example.com/search?q=hello", queryParam("q"), nil)
	found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
		`<html><body>nothing here</body></html>`, nil, true))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("findings = %+v", found)
	}
}

func TestAnalyzeMissingObservationIsObservationOnly(t *testing.T) {
	page := xssPage("https://example.com/search?q=hello", queryParam("q"), nil)
	var observations []endpoint.Observation
	in := xssInput([]endpoint.Endpoint{page}, "", nil, false)
	in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("missing body produced findings: %+v", found)
	}
	if len(observations) != 1 || !strings.Contains(observations[0].Text, "no retained response body") {
		t.Fatalf("observations = %+v", observations)
	}
}

func TestAnalyzeDOMRelationship(t *testing.T) {
	script := observation.Script{
		URL:        "https://example.com/app.js",
		SourceURL:  "https://example.com/",
		Source:     `const q = location.hash; document.body.innerHTML = q;`,
		Discovered: xssTime,
	}
	page := xssPage("https://example.com/page", nil, nil)
	found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
		`<html>page</html>`, []observation.Script{script}, true))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Title != "Potential DOM source-to-sink flow" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "suspected" || finding.Severity != "medium" || finding.Confidence != "medium" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Evidence.Details["source"] != "location.hash" || finding.Evidence.Details["sink"] != "innerHTML" {
		t.Fatalf("details = %+v", finding.Evidence.Details)
	}
	if finding.Validated {
		t.Fatal("DOM relationship must not be validated")
	}
}

func TestAnalyzeDOMEvalSink(t *testing.T) {
	for _, source := range []string{
		`const q = location.hash; eval(q);`,
		`const q = location.search; new Function(q)();`,
		`const q = location.hash; setTimeout(q, 100);`,
		`const q = location.hash; setTimeout("doThing(" + q + ")", 100);`,
	} {
		t.Run(source, func(t *testing.T) {
			script := observation.Script{URL: "https://example.com/app.js", Source: source, Discovered: xssTime}
			page := xssPage("https://example.com/page", nil, nil)
			found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
				`<html>page</html>`, []observation.Script{script}, true))
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			if len(found) != 1 {
				t.Fatalf("findings = %+v", found)
			}
			finding := found[0]
			if finding.Title != "Browser-controlled input reaches a code-execution sink" {
				t.Fatalf("finding = %+v", finding)
			}
			if finding.Status != "suspected" || finding.Severity != "medium" || finding.Confidence != "medium" {
				t.Fatalf("finding = %+v", finding)
			}
		})
	}
}

func TestAnalyzeDOMSetTimeoutFunctionIsNotASink(t *testing.T) {
	script := observation.Script{
		URL:    "https://example.com/app.js",
		Source: `setTimeout(() => doWork(), 100);`,
	}
	page := xssPage("https://example.com/page", nil, nil)
	found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
		`<html>page</html>`, []observation.Script{script}, true))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("function callback produced findings: %+v", found)
	}
}

func TestAnalyzeDOMSameFileWithoutFlow(t *testing.T) {
	script := observation.Script{
		URL:        "https://example.com/app.js",
		Source:     `const q = location.hash; document.body.innerHTML = "<b>static</b>";`,
		Discovered: xssTime,
	}
	page := xssPage("https://example.com/page", nil, nil)
	found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
		`<html>page</html>`, []observation.Script{script}, true))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Title != "DOM source and sink in the same file without a traceable flow" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "suspected" || finding.Severity != "low" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Evidence.Details["sources"] != "location.hash" {
		t.Fatalf("details = %+v", finding.Evidence.Details)
	}
}

func TestAnalyzeDOMSinkWithoutRelationship(t *testing.T) {
	script := observation.Script{
		URL:        "https://example.com/app.js",
		Source:     `document.body.innerHTML = "<b>static</b>";`,
		Discovered: xssTime,
	}
	page := xssPage("https://example.com/page", nil, nil)
	found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
		`<html>page</html>`, []observation.Script{script}, true))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 || found[0].Title != "Potentially unsafe DOM sink observed" {
		t.Fatalf("findings = %+v", found)
	}
	if found[0].Status != "discovered" || found[0].Severity != "informational" || found[0].Confidence != "low" {
		t.Fatalf("finding = %+v", found[0])
	}
}

func TestAnalyzeDOMCapsMinifiedAndVendorFindings(t *testing.T) {
	tests := []struct {
		name       string
		scriptURL  string
		source     string
		wantReason string
	}{
		{
			name:       "minified",
			scriptURL:  "https://example.com/app.min.js",
			source:     `var q=location.hash;setTimeout(q,100);`,
			wantReason: "minified",
		},
		{
			name:       "vendor",
			scriptURL:  "https://example.com/assets/jquery.js",
			source:     `var q=location.hash;document.body.innerHTML=q;`,
			wantReason: "known library",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := observation.Script{URL: tt.scriptURL, Source: tt.source}
			page := xssPage("https://example.com/page", nil, nil)
			found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
				`<html>page</html>`, []observation.Script{script}, true))
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			if len(found) != 1 {
				t.Fatalf("findings = %+v", found)
			}
			finding := found[0]
			if finding.Evidence.Details["finding_type"] != "xss.dom.source_sink_same_file" {
				t.Fatalf("finding = %+v", finding)
			}
			if finding.Status != "suspected" || finding.Severity != "low" || finding.Confidence != "low" {
				t.Fatalf("finding = %+v", finding)
			}
			if !strings.Contains(finding.Evidence.Summary, tt.wantReason) {
				t.Fatalf("evidence does not explain suppression: %q", finding.Evidence.Summary)
			}
		})
	}
}

func TestAnalyzeDOMKeepsFlowForRegularScript(t *testing.T) {
	script := observation.Script{
		URL:    "https://example.com/app.js",
		Source: `const q = location.hash; document.body.innerHTML = q;`,
	}
	page := xssPage("https://example.com/page", nil, nil)
	found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
		`<html>page</html>`, []observation.Script{script}, true))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Evidence.Details["finding_type"] != "xss.dom.source_sink_flow" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "suspected" || finding.Severity != "medium" || finding.Confidence != "medium" {
		t.Fatalf("finding = %+v", finding)
	}
}

func TestAnalyzeDOMScriptLocations(t *testing.T) {
	tests := []struct {
		name         string
		scriptURL    string
		inline       bool
		source       string
		wantLocation string
	}{
		{
			name:         "external flow",
			scriptURL:    "https://example.com/app.js",
			source:       `const q = location.hash; document.body.innerHTML = q;`,
			wantLocation: "script https://example.com/app.js:1",
		},
		{
			name:         "inline flow",
			scriptURL:    "https://example.com/page",
			inline:       true,
			source:       `const q = location.hash; document.body.innerHTML = q;`,
			wantLocation: "inline script on https://example.com/page:1",
		},
		{
			name:         "external same-file without line",
			scriptURL:    "https://example.com/app.js",
			source:       `const q = location.hash; document.body.innerHTML = "<b>static</b>";`,
			wantLocation: "script https://example.com/app.js",
		},
		{
			name:         "inline sink only",
			scriptURL:    "https://example.com/page",
			inline:       true,
			source:       `document.body.innerHTML = "<b>static</b>";`,
			wantLocation: "inline script on https://example.com/page:1",
		},
		{
			name:         "inline same-file without line",
			scriptURL:    "https://example.com/page",
			inline:       true,
			source:       `const q = location.hash; document.body.innerHTML = "<b>static</b>";`,
			wantLocation: "inline script on https://example.com/page",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := observation.Script{URL: tt.scriptURL, Inline: tt.inline, Source: tt.source}
			page := xssPage("https://example.com/page", nil, nil)
			found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
				`<html>page</html>`, []observation.Script{script}, true))
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			if len(found) != 1 {
				t.Fatalf("findings = %+v", found)
			}
			if got := found[0].Evidence.Location; got != tt.wantLocation {
				t.Fatalf("location = %q, want %q", got, tt.wantLocation)
			}
		})
	}
}

func TestAnalyzeRCDATAReflection(t *testing.T) {
	for _, tag := range []string{"title", "textarea"} {
		t.Run(tag, func(t *testing.T) {
			page := xssPage("https://example.com/search?q=hello", queryParam("q"), nil)
			body := `<html><` + tag + `>hello</` + tag + `></html>`
			found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page}, body, nil, true))
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			if len(found) != 1 {
				t.Fatalf("findings = %+v", found)
			}
			finding := found[0]
			if finding.Title != "Reflected input in HTML RCDATA context (title/textarea)" {
				t.Fatalf("title = %q", finding.Title)
			}
			if finding.Evidence.Details["finding_type"] != "xss.reflection.rcdata_unencoded" {
				t.Fatalf("finding_type = %q", finding.Evidence.Details["finding_type"])
			}
			if finding.Status != "potential" || finding.Severity != "medium" || finding.Confidence != "medium" {
				t.Fatalf("finding = %+v", finding)
			}
			if !strings.Contains(finding.Evidence.Summary, "matching closing tag") {
				t.Fatalf("observed text does not explain RCDATA breakout: %q", finding.Evidence.Summary)
			}
		})
	}
}

func TestAnalyzeReflectionAttribution(t *testing.T) {
	const (
		notEstablished = "attribution not established: the same text appears when the parameter is absent or different"
		supported      = "attribution supported by a crawled response without this value"
		notCompared    = "attribution not compared: no response without this value was crawled"
	)
	tests := []struct {
		name            string
		pageURL         string
		body            string
		comparisons     []observation.Response
		wantConfidence  string
		wantType        string
		wantAttribution string
		wantNote        string
		wantContext     string
	}{
		{
			name:            "value present without parameter lowers confidence",
			pageURL:         "https://example.com/search?q=AttributionNeedle",
			body:            `<html><body><p>AttributionNeedle</p></body></html>`,
			comparisons:     []observation.Response{xssObservation("https://example.com/search", `<html><body><p>AttributionNeedle</p></body></html>`)},
			wantConfidence:  "low",
			wantType:        "xss.reflection.unencoded_unattributed",
			wantAttribution: "not_established",
			wantNote:        notEstablished,
			wantContext:     "text",
		},
		{
			name:            "value present with a different parameter value lowers confidence",
			pageURL:         "https://example.com/search?q=AttributionNeedle",
			body:            `<html><body><p>AttributionNeedle</p></body></html>`,
			comparisons:     []observation.Response{xssObservation("https://example.com/search?q=OtherNeedle", `<html><body><p>AttributionNeedle</p></body></html>`)},
			wantConfidence:  "low",
			wantType:        "xss.reflection.unencoded_unattributed",
			wantAttribution: "not_established",
			wantNote:        notEstablished,
			wantContext:     "text",
		},
		{
			name:            "value present with an unrelated query variant lowers confidence",
			pageURL:         "https://example.com/search?q=AttributionNeedle",
			body:            `<html><body><p>AttributionNeedle</p></body></html>`,
			comparisons:     []observation.Response{xssObservation("https://example.com/search?lang=en", `<html><body><p>AttributionNeedle</p></body></html>`)},
			wantConfidence:  "low",
			wantType:        "xss.reflection.unencoded_unattributed",
			wantAttribution: "not_established",
			wantNote:        notEstablished,
			wantContext:     "text",
		},
		{
			name:            "trailing slash is the same normalized path",
			pageURL:         "https://example.com/search?q=AttributionNeedle",
			body:            `<html><body><p>AttributionNeedle</p></body></html>`,
			comparisons:     []observation.Response{xssObservation("https://example.com/search/", `<html><body><p>AttributionNeedle</p></body></html>`)},
			wantConfidence:  "low",
			wantType:        "xss.reflection.unencoded_unattributed",
			wantAttribution: "not_established",
			wantNote:        notEstablished,
			wantContext:     "text",
		},
		{
			name:            "a different path is not a comparison",
			pageURL:         "https://example.com/search?q=AttributionNeedle",
			body:            `<html><body><p>AttributionNeedle</p></body></html>`,
			comparisons:     []observation.Response{xssObservation("https://example.com/other", `<html><body><p>AttributionNeedle</p></body></html>`)},
			wantConfidence:  "medium",
			wantType:        "xss.reflection.unencoded",
			wantAttribution: "not_compared",
			wantNote:        notCompared,
			wantContext:     "text",
		},
		{
			name:            "a different origin is not a comparison",
			pageURL:         "https://example.com/search?q=AttributionNeedle",
			body:            `<html><body><p>AttributionNeedle</p></body></html>`,
			comparisons:     []observation.Response{xssObservation("https://other.example/search", `<html><body><p>AttributionNeedle</p></body></html>`)},
			wantConfidence:  "medium",
			wantType:        "xss.reflection.unencoded",
			wantAttribution: "not_compared",
			wantNote:        notCompared,
			wantContext:     "text",
		},
		{
			name:            "value only with parameter supports attribution",
			pageURL:         "https://example.com/search?q=AttributionNeedle",
			body:            `<html><body><p>AttributionNeedle</p></body></html>`,
			comparisons:     []observation.Response{xssObservation("https://example.com/search", `<html><body><p>different page</p></body></html>`)},
			wantConfidence:  "medium",
			wantType:        "xss.reflection.unencoded",
			wantAttribution: "supported",
			wantNote:        supported,
			wantContext:     "text",
		},
		{
			name:            "no comparison response keeps confidence",
			pageURL:         "https://example.com/search?q=AttributionNeedle",
			body:            `<html><body><p>AttributionNeedle</p></body></html>`,
			wantConfidence:  "medium",
			wantType:        "xss.reflection.unencoded",
			wantAttribution: "not_compared",
			wantNote:        notCompared,
			wantContext:     "text",
		},
		{
			name:            "title value in bare page title lowers confidence",
			pageURL:         "https://example.com/donate?q=DonateNow",
			body:            `<html><head><title>DonateNow</title></head><body>Donate</body></html>`,
			comparisons:     []observation.Response{xssObservation("https://example.com/donate", `<html><head><title>DonateNow</title></head><body>Donate</body></html>`)},
			wantConfidence:  "low",
			wantType:        "xss.reflection.rcdata_unattributed",
			wantAttribution: "not_established",
			wantNote:        notEstablished,
			wantContext:     "RCDATA text",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			page := xssPage(tt.pageURL, queryParam("q"), nil)
			observations := append([]observation.Response{xssObservation(tt.pageURL, tt.body)}, tt.comparisons...)
			found, err := New().Analyze(context.Background(), xssInputWithObservations([]endpoint.Endpoint{page}, observations, nil))
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			if len(found) != 1 {
				t.Fatalf("findings = %+v", found)
			}
			finding := found[0]
			if got := string(finding.Confidence); got != tt.wantConfidence {
				t.Fatalf("confidence = %q, want %q", got, tt.wantConfidence)
			}
			if finding.Status != "potential" || finding.Severity != "medium" {
				t.Fatalf("finding = %+v", finding)
			}
			if got := finding.Evidence.Details["finding_type"]; got != tt.wantType {
				t.Fatalf("finding_type = %q, want %q", got, tt.wantType)
			}
			if got := finding.Evidence.Details["attribution"]; got != tt.wantAttribution {
				t.Fatalf("attribution = %q, want %q", got, tt.wantAttribution)
			}
			if !strings.Contains(finding.Evidence.Summary, tt.wantNote) {
				t.Fatalf("observed text %q does not contain %q", finding.Evidence.Summary, tt.wantNote)
			}
			if got := finding.Evidence.Details["context"]; got != tt.wantContext {
				t.Fatalf("context = %q, want %q", got, tt.wantContext)
			}
			if tt.wantAttribution == "not_established" {
				got := finding.Evidence.Details["cannot_conclude"]
				if !strings.Contains(got, tt.wantNote) || !strings.Contains(got, "does not prove") {
					t.Fatalf("cannot_conclude %q does not retain the base limitation and %q", got, tt.wantNote)
				}
			}
		})
	}
}

func TestAnalyzeShortOrCommonReflectionWithComparisonIsObservationOnly(t *testing.T) {
	page := xssPage("https://example.com/search?q=test", queryParam("q"), nil)
	observations := []observation.Response{
		xssObservation(page.URL, `<html><body>test</body></html>`),
		xssObservation("https://example.com/search", `<html><body>test</body></html>`),
	}
	var recorded []endpoint.Observation
	in := xssInputWithObservations([]endpoint.Endpoint{page}, observations, nil)
	in.Observe = func(obs endpoint.Observation) { recorded = append(recorded, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("short/common value produced findings: %+v", found)
	}
	if len(recorded) != 1 || !strings.Contains(recorded[0].Text, "Short or common") {
		t.Fatalf("observations = %+v", recorded)
	}
}

func TestAnalyzeEncodedReflectionWithComparisonIsObservationOnly(t *testing.T) {
	page := xssPage("https://example.com/search?q=hello%3Cworld", queryParam("q"), nil)
	observations := []observation.Response{
		xssObservation(page.URL, `<html><body>hello&lt;world</body></html>`),
		xssObservation("https://example.com/search", `<html><body>hello&lt;world</body></html>`),
	}
	var recorded []endpoint.Observation
	in := xssInputWithObservations([]endpoint.Endpoint{page}, observations, nil)
	in.Observe = func(obs endpoint.Observation) { recorded = append(recorded, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("encoded reflection produced findings: %+v", found)
	}
	if len(recorded) != 1 || !strings.Contains(recorded[0].Text, "encoding") {
		t.Fatalf("observations = %+v", recorded)
	}
}

func TestAnalyzeSkipsInvalidScriptURL(t *testing.T) {
	script := observation.Script{
		URL:    "inline://source",
		Source: `const q = location.hash; document.body.innerHTML = q;`,
	}
	page := xssPage("https://example.com/page", nil, nil)
	found, err := New().Analyze(context.Background(), xssInput([]endpoint.Endpoint{page},
		`<html>page</html>`, []observation.Script{script}, true))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("findings = %+v", found)
	}
}

func TestAnalyzeStoredLead(t *testing.T) {
	editForm := endpoint.Form{
		Action: "https://example.com/profile/edit",
		Method: endpoint.MethodPOST,
		Parameters: []endpoint.Parameter{
			{Name: "bio", Location: endpoint.LocationBody, Type: endpoint.TypeString},
			{Name: "display_name", Location: endpoint.LocationBody, Type: endpoint.TypeString},
		},
	}
	account := xssPage("https://example.com/account", nil, []endpoint.Form{editForm})
	profile := xssPage("https://example.com/profile?bio=x", queryParam("bio"), nil)
	found, err := New().Analyze(context.Background(), xssInput(
		[]endpoint.Endpoint{account, profile}, `<html>page</html>`, nil, true))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Title != "Potential stored-input output location" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "suspected" || finding.Severity != "medium" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.URL != "https://example.com/profile/edit" || finding.Method != endpoint.MethodPOST {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Evidence.Details["matched_fields"] != "bio" {
		t.Fatalf("details = %+v", finding.Evidence.Details)
	}
}

func TestAnalyzeEditEndpointAloneIsObservationOnly(t *testing.T) {
	editForm := endpoint.Form{
		Action: "https://example.com/profile/edit",
		Method: endpoint.MethodPOST,
		Parameters: []endpoint.Parameter{
			{Name: "bio", Location: endpoint.LocationBody, Type: endpoint.TypeString},
		},
	}
	account := xssPage("https://example.com/account", nil, []endpoint.Form{editForm})
	var observations []endpoint.Observation
	in := xssInput([]endpoint.Endpoint{account}, `<html>page</html>`, nil, true)
	in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("edit endpoint alone produced findings: %+v", found)
	}
	if len(observations) != 1 || !strings.Contains(observations[0].Text, "Edit or profile form") {
		t.Fatalf("observations = %+v", observations)
	}
}

func TestAnalyzeDeterministic(t *testing.T) {
	page := xssPage("https://example.com/search?q=hello", queryParam("q"), nil)
	in := xssInput([]endpoint.Endpoint{page}, `<html><body>hello</body></html>`, nil, true)
	first, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	second, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(first) != len(second) || len(first) == 0 {
		t.Fatalf("findings = %+v / %+v", first, second)
	}
	for i := range first {
		if first[i].ID != second[i].ID {
			t.Fatalf("non-deterministic IDs: %q vs %q", first[i].ID, second[i].ID)
		}
	}
}
