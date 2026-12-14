package discovery

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

var testTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func TestExtractLinksFormsAndParameters(t *testing.T) {
	body := `<!doctype html>
<html><head><base href="/base/"></head><body>
<a href="next">next</a>
<a href="https://other.example/path#frag">other</a>
<a href="mailto:test@example.com">mail</a>
<a href="javascript:alert(1)">js</a>
<iframe src="/frame"></iframe>
<form action="/login" method="post" enctype="multipart/form-data">
  <input name="user">
  <input type="password" name="pass">
  <input type="submit" name="go">
  <input type="checkbox" name="remember">
  <input type="file" name="doc">
  <input name="disabled" disabled>
  <select name="role"><option>admin</option></select>
  <textarea name="comment"></textarea>
</form>
<form method="get" action="">
  <input type="number" name="page">
  <input type="search" name="q">
</form>
</body></html>`
	result, err := Extract(Page{
		URL:          "https://example.com/dir/page?x=1&x=2&y=3",
		StatusCode:   200,
		ContentType:  "text/html; charset=utf-8",
		Body:         []byte(body),
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: testTime,
	}, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}

	if result.Page.URL != "https://example.com/dir/page?x=1&x=2&y=3" {
		t.Fatalf("page URL = %q", result.Page.URL)
	}
	if !hasParameter(result.Page.Parameters, "x", endpoint.LocationQuery) ||
		!hasParameter(result.Page.Parameters, "y", endpoint.LocationQuery) {
		t.Fatalf("page query parameters = %v", result.Page.Parameters)
	}
	wantLinks := []string{
		"https://example.com/base/next",
		"https://other.example/path",
		"https://example.com/frame",
	}
	if len(result.Links) != len(wantLinks) {
		t.Fatalf("links = %v, want %v", result.Links, wantLinks)
	}
	for i := range wantLinks {
		if result.Links[i] != wantLinks[i] {
			t.Fatalf("links = %v, want %v", result.Links, wantLinks)
		}
	}
	if len(result.Page.Forms) != 2 {
		t.Fatalf("page forms = %d, want 2", len(result.Page.Forms))
	}
	post := result.Page.Forms[0]
	if post.Action != "https://example.com/login" || post.Method != endpoint.MethodPOST {
		t.Fatalf("post form = %+v", post)
	}
	if post.Enctype != "multipart/form-data" {
		t.Fatalf("enctype = %q", post.Enctype)
	}
	for _, want := range []struct {
		name string
		typ  endpoint.ParameterType
	}{
		{"user", endpoint.TypeString},
		{"pass", endpoint.TypeString},
		{"remember", endpoint.TypeBoolean},
		{"doc", endpoint.TypeFile},
		{"role", endpoint.TypeEnum},
		{"comment", endpoint.TypeString},
	} {
		if !hasTypedParameter(post.Parameters, want.name, endpoint.LocationBody, want.typ) {
			t.Fatalf("post form missing %s/%s: %v", want.name, want.typ, post.Parameters)
		}
	}
	for _, absent := range []string{"go", "disabled"} {
		if hasParameter(post.Parameters, absent, endpoint.LocationBody) {
			t.Fatalf("post form included %q", absent)
		}
	}
	get := result.Page.Forms[1]
	if get.Method != endpoint.MethodGET || get.Action != "https://example.com/base/" {
		t.Fatalf("get form = %+v", get)
	}
	if !hasTypedParameter(get.Parameters, "page", endpoint.LocationQuery, endpoint.TypeInteger) ||
		!hasTypedParameter(get.Parameters, "q", endpoint.LocationQuery, endpoint.TypeString) {
		t.Fatalf("get form parameters = %v", get.Parameters)
	}
	if len(result.Forms) != 2 {
		t.Fatalf("form endpoints = %d, want 2", len(result.Forms))
	}
	if result.Forms[0].Method != endpoint.MethodPOST || result.Forms[0].Source != endpoint.SourceForm {
		t.Fatalf("form endpoint = %+v", result.Forms[0])
	}
}

func TestExtractAllowURLFiltersLinksAndForms(t *testing.T) {
	body := `<a href="https://other.example/a">other</a>
<a href="/local">local</a>
<form action="https://other.example/login" method="post"><input name="x"></form>
<form action="/local-login" method="post"><input name="y"></form>`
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
	if len(result.Links) != 1 || result.Links[0] != "https://example.com/local" {
		t.Fatalf("links = %v", result.Links)
	}
	if len(result.Page.Forms) != 1 || result.Page.Forms[0].Action != "https://example.com/local-login" {
		t.Fatalf("forms = %v", result.Page.Forms)
	}
	if len(result.Forms) != 1 {
		t.Fatalf("form endpoints = %v", result.Forms)
	}
}

func TestExtractMetaRefresh(t *testing.T) {
	body := `<html><head>
		<meta http-equiv="Refresh" content="0; URL='/next?x=1'">
		<meta http-equiv="refresh" content="10">
	</head></html>`
	result, err := Extract(Page{
		URL:          "https://example.com/dir/page",
		StatusCode:   200,
		ContentType:  "text/html",
		Body:         []byte(body),
		DiscoveredAt: testTime,
	}, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	if len(result.Links) != 1 || result.Links[0] != "https://example.com/next?x=1" {
		t.Fatalf("links = %v", result.Links)
	}
}

func TestExtractNonHTML(t *testing.T) {
	result, err := Extract(Page{
		URL:          "https://example.com/data",
		StatusCode:   200,
		ContentType:  "application/json",
		Body:         []byte(`<a href="/should-not-be-a-link">x</a>`),
		DiscoveredAt: testTime,
	}, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	if len(result.Links) != 0 || len(result.Forms) != 0 || len(result.Page.Forms) != 0 {
		t.Fatalf("non-HTML page produced links/forms: %+v", result)
	}
	if result.Page.URL != "https://example.com/data" {
		t.Fatalf("page URL = %q", result.Page.URL)
	}
}

func TestExtractSniffsHTMLWithoutContentType(t *testing.T) {
	result, err := Extract(Page{
		URL:          "https://example.com/",
		StatusCode:   200,
		Body:         []byte(`<html><body><a href="/next">next</a></body></html>`),
		DiscoveredAt: testTime,
	}, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	if len(result.Links) != 1 || result.Links[0] != "https://example.com/next" {
		t.Fatalf("links = %v", result.Links)
	}
}

func TestExtractRejectsInvalidPage(t *testing.T) {
	tests := []struct {
		name string
		page Page
	}{
		{name: "bad URL", page: Page{URL: "not a url", DiscoveredAt: testTime}},
		{name: "zero time", page: Page{URL: "https://example.com/"}},
		{name: "bad auth", page: Page{URL: "https://example.com/", DiscoveredAt: testTime, AuthContext: endpoint.AuthContext("nobody")}},
		{name: "bad status", page: Page{URL: "https://example.com/", DiscoveredAt: testTime, StatusCode: 700}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Extract(tt.page, ExtractOptions{}); err == nil {
				t.Fatal("invalid page accepted")
			}
		})
	}
}

func TestRegistryDeduplicatesAndMerges(t *testing.T) {
	r := NewRegistry()
	first := endpoint.Endpoint{
		URL:          "https://example.com/a",
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		Parameters:   []endpoint.Parameter{{Name: "a", Location: endpoint.LocationQuery, Type: endpoint.TypeString}},
		Forms:        []endpoint.Form{{Action: "https://example.com/login", Method: endpoint.MethodPOST, Enctype: "application/x-www-form-urlencoded", Parameters: []endpoint.Parameter{{Name: "user", Location: endpoint.LocationBody, Type: endpoint.TypeString}}}},
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: testTime,
		StatusCode:   200,
	}
	second := first
	second.Parameters = []endpoint.Parameter{{Name: "b", Location: endpoint.LocationQuery, Type: endpoint.TypeString}}
	second.Forms = []endpoint.Form{{Action: "https://example.com/login", Method: endpoint.MethodPOST, Enctype: "application/x-www-form-urlencoded", Parameters: []endpoint.Parameter{{Name: "pass", Location: endpoint.LocationBody, Type: endpoint.TypeString}}}}
	if err := r.Add(first); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(second); err != nil {
		t.Fatal(err)
	}
	if r.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", r.Len())
	}
	got := r.All()[0]
	if !hasParameter(got.Parameters, "a", endpoint.LocationQuery) || !hasParameter(got.Parameters, "b", endpoint.LocationQuery) {
		t.Fatalf("parameters not merged: %v", got.Parameters)
	}
	if len(got.Forms) != 1 || len(got.Forms[0].Parameters) != 2 {
		t.Fatalf("forms not merged: %+v", got.Forms)
	}
}

func TestRegistryRejectsInvalidEndpoint(t *testing.T) {
	r := NewRegistry()
	if err := r.Add(endpoint.Endpoint{URL: "not a url"}); err == nil {
		t.Fatal("invalid endpoint accepted")
	}
	var nilRegistry *Registry
	if err := nilRegistry.Add(endpoint.Endpoint{}); err == nil {
		t.Fatal("nil registry accepted endpoint")
	}
	if nilRegistry.Len() != 0 || nilRegistry.All() != nil {
		t.Fatal("nil registry accessors misbehaved")
	}
}

func TestRegistryConcurrentAdds(t *testing.T) {
	r := NewRegistry()
	e := endpoint.Endpoint{
		URL:          "https://example.com/a",
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: testTime,
		StatusCode:   200,
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.Add(e); err != nil {
				t.Errorf("Add() error = %v", err)
			}
		}()
	}
	wg.Wait()
	if r.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", r.Len())
	}
}

func hasParameter(params []endpoint.Parameter, name string, location endpoint.ParameterLocation) bool {
	for _, p := range params {
		if p.Name == name && p.Location == location {
			return true
		}
	}
	return false
}

func hasTypedParameter(params []endpoint.Parameter, name string, location endpoint.ParameterLocation, typ endpoint.ParameterType) bool {
	for _, p := range params {
		if p.Name == name && p.Location == location && p.Type == typ {
			return true
		}
	}
	return false
}
