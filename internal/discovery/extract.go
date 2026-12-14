package discovery

import (
	"bytes"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

const defaultFormEnctype = "application/x-www-form-urlencoded"

// Page is one fetched response handed to the extractor.
type Page struct {
	URL          string
	StatusCode   int
	ContentType  string
	Body         []byte
	AuthContext  endpoint.AuthContext
	DiscoveredAt time.Time
}

// ExtractOptions controls which resolved URLs may be recorded. A nil AllowURL
// accepts every valid HTTP(S) URL; callers should pass the scope/exclude
// predicate in production.
type ExtractOptions struct {
	AllowURL func(string) bool
}

// Result is the extraction output for one page. Page is always populated when
// Extract succeeds; Links are crawl candidates, Forms are non-requestable
// endpoint representations of HTML forms, and Scripts are static JavaScript
// sources or references for the M3 analyzer.
type Result struct {
	Page    endpoint.Endpoint
	Links   []string
	Forms   []endpoint.Endpoint
	Scripts []observation.Script
}

// Extract parses a fetched page into an endpoint, navigational links, and form
// endpoints. It never submits forms or executes scripts.
func Extract(page Page, opts ExtractOptions) (Result, error) {
	normalized, err := endpoint.NormalizeURL(page.URL)
	if err != nil {
		return Result{}, err
	}
	auth := page.AuthContext
	if auth == "" {
		auth = endpoint.AuthAnonymous
	}
	if !auth.Valid() {
		return Result{}, errors.New("discovery auth context is invalid")
	}
	if page.DiscoveredAt.IsZero() {
		return Result{}, errors.New("discovery timestamp is required")
	}
	if page.StatusCode < 0 || page.StatusCode > 599 {
		return Result{}, errors.New("discovery status code is invalid")
	}

	pageEndpoint := endpoint.Endpoint{
		URL:          normalized,
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		Parameters:   queryParameters(normalized),
		ContentType:  page.ContentType,
		StatusCode:   page.StatusCode,
		AuthContext:  auth,
		DiscoveredAt: page.DiscoveredAt.UTC(),
		Classes:      []endpoint.Class{endpoint.ClassPage},
	}
	if err := pageEndpoint.Validate(); err != nil {
		return Result{}, err
	}
	result := Result{Page: pageEndpoint}
	if !isHTML(page.ContentType, page.Body) {
		return result, nil
	}

	doc, err := html.Parse(bytes.NewReader(page.Body))
	if err != nil {
		return result, fmt.Errorf("parse HTML: %w", err)
	}
	base := normalized
	if href := findBaseHref(doc); href != "" {
		if resolved, err := resolveURL(normalized, href); err == nil {
			base = resolved
		}
	}

	seenLinks := make(map[string]struct{})
	links := make([]string, 0)
	forms := make([]endpoint.Form, 0)
	formEndpoints := make([]endpoint.Endpoint, 0)
	scripts := make([]observation.Script, 0)
	seenScripts := make(map[string]struct{})
	addLink := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		resolved, err := resolveURL(base, raw)
		if err != nil {
			return
		}
		if opts.AllowURL != nil && !opts.AllowURL(resolved) {
			return
		}
		if _, ok := seenLinks[resolved]; ok {
			return
		}
		seenLinks[resolved] = struct{}{}
		links = append(links, resolved)
	}
	walk(doc, func(n *html.Node) {
		switch n.Data {
		case "a", "area":
			addLink(attr(n, "href"))
		case "iframe", "frame":
			addLink(attr(n, "src"))
		case "meta":
			if strings.EqualFold(strings.TrimSpace(attr(n, "http-equiv")), "refresh") {
				addLink(metaRefreshURL(attr(n, "content")))
			}
		case "form":
			form, formEndpoint, ok := parseForm(n, base, auth, page.DiscoveredAt, opts)
			if !ok {
				return
			}
			forms = append(forms, form)
			formEndpoints = append(formEndpoints, formEndpoint)
		case "script":
			script, ok := parseScript(n, base, normalized, page.DiscoveredAt, opts)
			if !ok {
				return
			}
			key := script.URL + "\x00" + script.Source
			if _, exists := seenScripts[key]; exists {
				return
			}
			seenScripts[key] = struct{}{}
			scripts = append(scripts, script)
		}
	})

	result.Page.Forms = forms
	if len(forms) > 0 {
		result.Page.Classes = mergeClasses(result.Page.Classes, []endpoint.Class{endpoint.ClassForm})
	}
	if err := result.Page.Validate(); err != nil {
		return result, err
	}
	result.Links = links
	result.Forms = formEndpoints
	result.Scripts = scripts
	return result, nil
}

func parseScript(n *html.Node, base, pageURL string, now time.Time, opts ExtractOptions) (observation.Script, bool) {
	if !javascriptType(attr(n, "type")) {
		return observation.Script{}, false
	}
	src := strings.TrimSpace(attr(n, "src"))
	if src != "" {
		resolved, err := resolveURL(base, src)
		if err != nil {
			return observation.Script{}, false
		}
		if opts.AllowURL != nil && !opts.AllowURL(resolved) {
			return observation.Script{}, false
		}
		return observation.Script{
			URL:        resolved,
			SourceURL:  pageURL,
			Discovered: now.UTC(),
		}, true
	}
	source := strings.TrimSpace(textContent(n))
	if source == "" {
		return observation.Script{}, false
	}
	return observation.Script{
		URL:        pageURL,
		SourceURL:  pageURL,
		Inline:     true,
		Source:     source,
		Discovered: now.UTC(),
	}, true
}

func javascriptType(raw string) bool {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return true
	}
	if mediaType, _, err := mime.ParseMediaType(value); err == nil {
		value = mediaType
	}
	switch value {
	case "text/javascript", "application/javascript", "application/x-javascript",
		"text/ecmascript", "application/ecmascript", "module":
		return true
	default:
		return false
	}
}

func textContent(root *html.Node) string {
	var b strings.Builder
	stack := []*html.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for child := n.LastChild; child != nil; child = child.PrevSibling {
			stack = append(stack, child)
		}
	}
	return b.String()
}

func parseForm(n *html.Node, base string, auth endpoint.AuthContext, now time.Time, opts ExtractOptions) (endpoint.Form, endpoint.Endpoint, bool) {
	actionRaw := strings.TrimSpace(attr(n, "action"))
	if actionRaw == "" {
		actionRaw = base
	}
	action, err := resolveURL(base, actionRaw)
	if err != nil {
		return endpoint.Form{}, endpoint.Endpoint{}, false
	}
	if opts.AllowURL != nil && !opts.AllowURL(action) {
		return endpoint.Form{}, endpoint.Endpoint{}, false
	}

	method := endpoint.MethodGET
	switch strings.ToLower(strings.TrimSpace(attr(n, "method"))) {
	case "", "get":
		method = endpoint.MethodGET
	case "post":
		method = endpoint.MethodPOST
	default:
		return endpoint.Form{}, endpoint.Endpoint{}, false
	}

	enctype := strings.TrimSpace(attr(n, "enctype"))
	if enctype == "" {
		enctype = defaultFormEnctype
	}
	params := formParameters(n, method)
	form := endpoint.Form{Action: action, Method: method, Enctype: enctype, Parameters: params}
	if err := form.Validate(); err != nil {
		return endpoint.Form{}, endpoint.Endpoint{}, false
	}

	endpointParams := mergeParameters(params, queryParameters(action))
	formEndpoint := endpoint.Endpoint{
		URL:          action,
		Method:       method,
		Source:       endpoint.SourceForm,
		Parameters:   endpointParams,
		AuthContext:  auth,
		DiscoveredAt: now.UTC(),
		Classes:      []endpoint.Class{endpoint.ClassForm},
	}
	if err := formEndpoint.Validate(); err != nil {
		return endpoint.Form{}, endpoint.Endpoint{}, false
	}
	return form, formEndpoint, true
}

func formParameters(form *html.Node, method endpoint.Method) []endpoint.Parameter {
	location := endpoint.LocationBody
	if method == endpoint.MethodGET {
		location = endpoint.LocationQuery
	}
	params := make([]endpoint.Parameter, 0)
	seen := make(map[string]struct{})
	add := func(name string, typ endpoint.ParameterType, hidden bool, value string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		key := string(location) + "\x00" + name
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		param := endpoint.Parameter{Name: name, Location: location, Type: typ, Hidden: hidden}
		if hidden {
			value = strings.TrimSpace(value)
			param.ValueLength = len(value)
			param.ValueLooksRandom = looksRandomValue(value)
		}
		params = append(params, param)
	}

	walk(form, func(n *html.Node) {
		if n == form || n.Type != html.ElementNode {
			return
		}
		switch n.Data {
		case "input":
			if hasAttr(n, "disabled") {
				return
			}
			typ := strings.ToLower(strings.TrimSpace(attr(n, "type")))
			switch typ {
			case "submit", "button", "reset", "image":
				return
			default:
				add(attr(n, "name"), inputParameterType(typ), typ == "hidden", attr(n, "value"))
			}
		case "select":
			if !hasAttr(n, "disabled") {
				add(attr(n, "name"), endpoint.TypeEnum, false, "")
			}
		case "textarea":
			if !hasAttr(n, "disabled") {
				add(attr(n, "name"), endpoint.TypeString, false, "")
			}
		}
	})
	return params
}

func inputParameterType(raw string) endpoint.ParameterType {
	switch raw {
	case "number", "range":
		return endpoint.TypeInteger
	case "checkbox", "radio":
		return endpoint.TypeBoolean
	case "file":
		return endpoint.TypeFile
	case "text", "search", "email", "url", "tel", "password", "hidden", "":
		return endpoint.TypeString
	default:
		return endpoint.TypeUnknown
	}
}

func queryParameters(raw string) []endpoint.Parameter {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	values := u.Query()
	names := make([]string, 0, len(values))
	for name := range values {
		if name == "" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	params := make([]endpoint.Parameter, 0, len(names))
	for _, name := range names {
		params = append(params, endpoint.Parameter{Name: name, Location: endpoint.LocationQuery, Type: endpoint.TypeString})
	}
	return params
}

func resolveURL(baseRaw, refRaw string) (string, error) {
	base, err := url.Parse(baseRaw)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(strings.TrimSpace(refRaw))
	if err != nil {
		return "", err
	}
	return endpoint.NormalizeURL(base.ResolveReference(ref).String())
}

func isHTML(contentType string, body []byte) bool {
	if contentType != "" {
		if mediaType, _, err := mime.ParseMediaType(contentType); err == nil {
			return mediaType == "text/html" || mediaType == "application/xhtml+xml"
		}
		// A malformed Content-Type must not hide an HTML body. Fall through to
		// content sniffing instead of treating the page as non-HTML.
	}
	if len(body) == 0 {
		return false
	}
	probe := body
	if len(probe) > 512 {
		probe = probe[:512]
	}
	return strings.HasPrefix(http.DetectContentType(probe), "text/html")
}

func findBaseHref(root *html.Node) string {
	var href string
	walk(root, func(n *html.Node) {
		if href != "" || n.Data != "base" {
			return
		}
		href = strings.TrimSpace(attr(n, "href"))
	})
	return href
}

// metaRefreshURL extracts the target from a meta refresh content value such as
// "0; url=/next" or "5; URL='/next'". Non-URL delays are ignored.
func metaRefreshURL(content string) string {
	parts := strings.SplitN(content, ";", 2)
	if len(parts) != 2 {
		return ""
	}
	rest := strings.TrimSpace(parts[1])
	if len(rest) < 4 || !strings.EqualFold(rest[:3], "url") {
		return ""
	}
	rest = strings.TrimSpace(rest[3:])
	if !strings.HasPrefix(rest, "=") {
		return ""
	}
	target := strings.TrimSpace(strings.TrimPrefix(rest, "="))
	return strings.TrimSpace(strings.Trim(target, `"'`))
}

func walk(root *html.Node, fn func(*html.Node)) {
	stack := []*html.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		fn(n)
		for child := n.LastChild; child != nil; child = child.PrevSibling {
			stack = append(stack, child)
		}
	}
}

func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val
		}
	}
	return ""
}

func hasAttr(n *html.Node, name string) bool {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return true
		}
	}
	return false
}

// looksRandomValue reports a high-entropy shape without retaining or hashing
// the value. It is deliberately conservative: a value must contain letters and
// digits, be long enough to be a token, avoid whitespace and obvious URL/email
// shapes, and have enough distinct characters to exclude repeated text.
func looksRandomValue(value string) bool {
	if len(value) < 16 || len(value) > 512 {
		return false
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "//") {
		return false
	}
	if strings.Contains(value, "@") {
		return false
	}
	hasLetter, hasDigit := false, false
	distinct := make(map[rune]struct{}, len(value))
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			hasLetter = true
		case r >= '0' && r <= '9':
			hasDigit = true
		}
		distinct[r] = struct{}{}
	}
	return hasLetter && hasDigit && len(distinct) >= 10
}
