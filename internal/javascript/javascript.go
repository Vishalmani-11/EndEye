// Package javascript performs static-only JavaScript source analysis. It
// tokenizes source text, never executes or evaluates it, and reports
// conservative observations for the passive analyzers.
package javascript

import (
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

const (
	// MaxSourceBytes bounds one source file accepted by the analyzer.
	MaxSourceBytes = 2 << 20
	// MaxTokens bounds tokenization work for malformed or hostile input.
	MaxTokens = 200000
	// maxEvidenceLine bounds the line number stored in evidence.
	maxEvidenceLine = 1 << 30

	// minifiedLineBytes marks a source with an unusually long line.
	minifiedLineBytes = 1000
	// minifiedFileBytes and minifiedFileLines mark a compact bundle.
	minifiedFileBytes = 4096
	minifiedFileLines = 3
)

// File summarizes one analyzed source.
type File struct {
	URL       string
	Inline    bool
	Bytes     int
	Lines     int
	Truncated bool
	Vendor    bool
	Minified  bool
}

// Route is a statically visible path.
type Route struct {
	Path string
	URL  string
	Line int
}

// Method is a statically visible HTTP method and its associated route.
type Method struct {
	Verb  string
	Route string
	URL   string
	Line  int
}

// Call is one statically visible request, client route or navigation site.
// Pattern never contains a query value. Partial records an unresolved part
// such as a template placeholder or a non-literal concatenation. Host and
// Scheme are set only when the raw target was an absolute or protocol-relative
// URL; userinfo is never retained. QueryParameterNames contains names only.
type Call struct {
	Kind                string
	Method              string
	MethodProvenance    string
	Pattern             string
	Host                string
	Scheme              string
	QueryParameterNames []string
	Partial             bool
	Line                int
	URL                 string
	Inline              bool
}

// SourceRef is a browser input source reference.
type SourceRef struct {
	Name string
	URL  string
	Line int
}

// SinkRef is a potentially dangerous DOM API reference.
type SinkRef struct {
	Name string
	URL  string
	Line int
}

// Relationship is a conservative source-to-sink association within one
// expression or through a simple variable assignment.
type Relationship struct {
	Source     string
	Sink       string
	URL        string
	Line       int
	Confidence findings.Confidence
}

// RedirectRef is a client-side navigation assignment or call.
type RedirectRef struct {
	Pattern string
	URL     string
	Line    int
	Tainted bool
}

// Report is the deterministic output of static analysis across all sources.
type Report struct {
	Files         []File
	Routes        []Route
	Methods       []Method
	Calls         []Call
	Sources       []SourceRef
	Sinks         []SinkRef
	Relationships []Relationship
	Redirects     []RedirectRef
	Truncated     bool
	VendorFiles   int
}

// Analyze statically analyzes already-fetched script sources. It performs no
// I/O, never executes source, and returns partial results for malformed input.
func Analyze(scripts []observation.Script) Report {
	var report Report
	for _, script := range scripts {
		source := script.Source
		truncated := script.Truncated
		if len(source) > MaxSourceBytes {
			source = source[:MaxSourceBytes]
			truncated = true
		}
		if strings.TrimSpace(source) == "" {
			continue
		}
		file := File{
			URL:       script.URL,
			Inline:    script.Inline,
			Bytes:     len(source),
			Lines:     lineCount(source),
			Truncated: truncated,
		}
		if file.URL == "" {
			file.URL = script.SourceURL
		}
		file.Vendor = isVendorSource(file.URL, source)
		file.Minified = isMinifiedSource(file.URL, file.Bytes, file.Lines, source)
		if file.Vendor {
			report.VendorFiles++
		}
		report.Files = append(report.Files, file)
		report.Truncated = report.Truncated || truncated
		scanSource(source, file.URL, file.Inline, file.Vendor, &report)
	}
	sortReport(&report)
	return report
}

// AnalyzeSource is a convenience wrapper for tests and embedded static source.
func AnalyzeSource(source string) Report {
	return Analyze([]observation.Script{{URL: "inline://source", Inline: true, Source: source}})
}

func lineCount(source string) int {
	if source == "" {
		return 0
	}
	return strings.Count(source, "\n") + 1
}

// isMinifiedSource classifies sources whose formatting makes conservative
// source-to-sink tracing unreliable. The URL check uses only the path, never
// the query or fragment.
func isMinifiedSource(scriptURL string, bytes, lines int, source string) bool {
	if parsed, err := url.Parse(strings.TrimSpace(scriptURL)); err == nil {
		if strings.Contains(strings.ToLower(parsed.Path), ".min.") {
			return true
		}
	}
	for _, line := range strings.Split(source, "\n") {
		if len(line) > minifiedLineBytes {
			return true
		}
	}
	return bytes >= minifiedFileBytes && lines <= minifiedFileLines
}

func scanSource(source, fileURL string, inline, vendor bool, report *Report) {
	tokens, truncated := tokenize(source)
	report.Truncated = report.Truncated || truncated
	if len(tokens) == 0 {
		return
	}
	if !vendor {
		extractRoutes(tokens, fileURL, report)
		extractMethods(tokens, fileURL, report)
		extractCalls(tokens, fileURL, inline, report)
	}
	extractDOM(tokens, fileURL, report)
	extractRedirects(tokens, fileURL, report)
}

func extractRoutes(tokens []token, fileURL string, report *Report) {
	seen := make(map[string]struct{})
	for _, tok := range tokens {
		if tok.kind != tokenString {
			continue
		}
		route, ok := routeFromString(tok.text)
		if !ok {
			continue
		}
		key := fileURL + "\x00" + route
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		report.Routes = append(report.Routes, Route{Path: route, URL: fileURL, Line: tok.line})
	}
}

func routeFromString(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	if value == "" || len(value) > 300 || strings.ContainsAny(value, " \t\r\n<>`") {
		return "", false
	}
	if strings.Contains(value, "${") {
		return "", false
	}
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		u, err := url.Parse(value)
		if err != nil {
			return "", false
		}
		value = u.EscapedPath()
	} else if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return "", false
	}
	if i := strings.IndexByte(value, '?'); i >= 0 {
		value = value[:i]
	}
	if i := strings.IndexByte(value, '#'); i >= 0 {
		value = value[:i]
	}
	if value == "" || value == "/" || strings.Contains(value, "//") || strings.Contains(value, "..") {
		return "", false
	}
	ext := strings.ToLower(path.Ext(value))
	switch ext {
	case ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
		".ico", ".woff", ".woff2", ".ttf", ".eot", ".wasm", ".pdf":
		return "", false
	}
	segments := strings.Split(strings.Trim(value, "/"), "/")
	if len(segments) == 0 {
		return "", false
	}
	if len(segments) == 1 && !knownRouteRoot(segments[0]) && !plausibleSingleSegment(segments[0]) {
		return "", false
	}
	for _, segment := range segments {
		if segment == "" || len(segment) > 120 {
			return "", false
		}
	}
	return value, true
}

func plausibleSingleSegment(segment string) bool {
	lower := strings.ToLower(segment)
	switch lower {
	case "true", "false", "null", "undefined", "text", "html", "json", "xml", "javascript":
		return false
	}
	if len(segment) < 2 || len(segment) > 40 {
		return false
	}
	hasLetter := false
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLetter = true
		case c >= 'A' && c <= 'Z':
			hasLetter = true
		case c >= '0' && c <= '9':
		case c == '-', c == '_':
		default:
			return false
		}
	}
	return hasLetter
}

func knownRouteRoot(segment string) bool {
	switch strings.ToLower(segment) {
	case "api", "auth", "account", "accounts", "admin", "users", "user", "profile",
		"settings", "login", "logout", "search", "upload", "graphql", "oauth",
		"v1", "v2", "v3", "v4":
		return true
	default:
		return false
	}
}

func extractMethods(tokens []token, fileURL string, report *Report) {
	xhrVars := make(map[string]struct{})
	seen := make(map[string]struct{})
	add := func(verb, route string, line int) {
		verb = strings.ToUpper(strings.TrimSpace(verb))
		if verb == "" {
			verb = "GET"
		}
		if !validHTTPMethod(verb) || route == "" {
			return
		}
		key := verb + "\x00" + route
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		report.Methods = append(report.Methods, Method{Verb: verb, Route: route, URL: fileURL, Line: line})
	}
	for i := 0; i < len(tokens); i++ {
		if tokens[i].kind != tokenIdent {
			continue
		}
		if tokens[i].text == "XMLHttpRequest" {
			if name, ok := assignedIdentifier(tokens, i); ok {
				xhrVars[name] = struct{}{}
			}
		}
		if tokens[i].text == "fetch" && hasNext(tokens, i, "(") {
			end := matchingParen(tokens, i+1)
			if end <= i {
				continue
			}
			route := firstStringIn(tokens, i+2, end)
			if path, ok := routeFromString(route); ok {
				verb := "GET"
				if value := optionString(tokens, i+2, end, "method"); value != "" {
					verb = value
				}
				add(verb, path, tokens[i].line)
			}
			continue
		}
		if _, ok := xhrVars[tokens[i].text]; ok && hasNext(tokens, i, ".", "open", "(") {
			open := i + 3
			end := matchingParen(tokens, open)
			if end <= open {
				continue
			}
			verb := firstStringIn(tokens, open+1, end)
			route := secondStringIn(tokens, open+1, end)
			if path, ok := routeFromString(route); ok {
				add(verb, path, tokens[i].line)
			}
		}
	}
}

func validHTTPMethod(method string) bool {
	switch method {
	case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func assignedIdentifier(tokens []token, index int) (string, bool) {
	for i := index - 1; i >= 0 && i >= index-12; i-- {
		if tokens[i].kind == tokenPunct && tokens[i].text == "=" {
			if i > 0 && tokens[i-1].kind == tokenIdent {
				return tokens[i-1].text, true
			}
			return "", false
		}
		if tokens[i].kind == tokenPunct && (tokens[i].text == ";" || tokens[i].text == "{") {
			return "", false
		}
	}
	return "", false
}

func firstStringIn(tokens []token, start, end int) string {
	for i := start; i < end && i < len(tokens); i++ {
		if tokens[i].kind == tokenString {
			return tokens[i].text
		}
	}
	return ""
}

func secondStringIn(tokens []token, start, end int) string {
	seen := 0
	for i := start; i < end && i < len(tokens); i++ {
		if tokens[i].kind != tokenString {
			continue
		}
		seen++
		if seen == 2 {
			return tokens[i].text
		}
	}
	return ""
}

func optionString(tokens []token, start, end int, key string) string {
	for i := start; i+2 < end && i+2 < len(tokens); i++ {
		if tokens[i].kind != tokenIdent || tokens[i].text != key {
			continue
		}
		if tokens[i+1].kind == tokenPunct && tokens[i+1].text == ":" && tokens[i+2].kind == tokenString {
			return tokens[i+2].text
		}
	}
	return ""
}

func extractDOM(tokens []token, fileURL string, report *Report) {
	tainted := make(map[string]string)
	seenSources := make(map[string]struct{})
	seenSinks := make(map[string]struct{})
	seenRelations := make(map[string]struct{})

	for i := 0; i < len(tokens); i++ {
		if source, ok := sourceAt(tokens, i); ok {
			key := source + "\x00" + itoa(tokens[i].line)
			if _, exists := seenSources[key]; !exists {
				seenSources[key] = struct{}{}
				report.Sources = append(report.Sources, SourceRef{Name: source, URL: fileURL, Line: tokens[i].line})
			}
			if name, ok := assignedIdentifier(tokens, i); ok {
				tainted[name] = source
			}
			continue
		}
		if sink, ok := sinkAt(tokens, i, tainted); ok {
			key := sink + "\x00" + itoa(tokens[i].line)
			if _, exists := seenSinks[key]; !exists {
				seenSinks[key] = struct{}{}
				report.Sinks = append(report.Sinks, SinkRef{Name: sink, URL: fileURL, Line: tokens[i].line})
			}
			exprStart, exprEnd, ok := sinkExpression(tokens, i)
			if !ok {
				continue
			}
			source, direct := taintIn(tokens, exprStart, exprEnd, tainted)
			if source == "" {
				continue
			}
			confidence := findings.ConfidenceMedium
			if direct {
				confidence = findings.ConfidenceHigh
			}
			relKey := source + "\x00" + sink + "\x00" + itoa(tokens[i].line)
			if _, exists := seenRelations[relKey]; exists {
				continue
			}
			seenRelations[relKey] = struct{}{}
			report.Relationships = append(report.Relationships, Relationship{
				Source: source, Sink: sink, URL: fileURL, Line: tokens[i].line, Confidence: confidence,
			})
		}
	}
}

func sourceAt(tokens []token, i int) (string, bool) {
	if i < 0 || i >= len(tokens) || tokens[i].kind != tokenIdent {
		return "", false
	}
	switch tokens[i].text {
	case "URLSearchParams":
		return "URLSearchParams", true
	case "location":
		if hasNext(tokens, i, ".", "search") {
			return "location.search", true
		}
		if hasNext(tokens, i, ".", "hash") {
			return "location.hash", true
		}
		if hasNext(tokens, i, ".", "href") {
			return "location.href", true
		}
	case "document":
		if hasNext(tokens, i, ".", "URL") {
			return "document.URL", true
		}
		if hasNext(tokens, i, ".", "referrer") {
			return "document.referrer", true
		}
	}
	return "", false
}

func sinkAt(tokens []token, i int, tainted map[string]string) (string, bool) {
	if i < 0 || i >= len(tokens) || tokens[i].kind != tokenIdent {
		return "", false
	}
	switch tokens[i].text {
	case "innerHTML", "outerHTML":
		if hasNext(tokens, i, "=") || hasNext(tokens, i, "(") {
			return tokens[i].text, true
		}
	case "insertAdjacentHTML", "eval":
		if hasNext(tokens, i, "(") {
			return tokens[i].text, true
		}
	case "Function":
		if hasPrevious(tokens, i, "new") || hasNext(tokens, i, "(") {
			return "Function", true
		}
	case "setTimeout", "setInterval":
		// A string first argument is evaluated as code. Function references
		// and arrow functions are not code-execution sinks.
		if hasNext(tokens, i, "(") && stringCodeArgument(tokens, i+1, tainted) {
			return tokens[i].text, true
		}
	case "write", "writeln":
		if hasPrevious(tokens, i, ".", "document") && hasNext(tokens, i, "(") {
			return "document." + tokens[i].text, true
		}
	}
	return "", false
}

// stringCodeArgument reports whether the first argument of setTimeout or
// setInterval is a string, a direct browser source, or a variable assigned
// from a browser source. A function literal or reference is not a code sink.
func stringCodeArgument(tokens []token, open int, tainted map[string]string) bool {
	end := matchingParen(tokens, open)
	if end <= open+1 {
		return false
	}
	first := open + 1
	if tokens[first].kind == tokenIdent && tokens[first].text == "function" {
		return false
	}
	if tokens[first].kind == tokenIdent && first+1 < len(tokens) &&
		tokens[first+1].kind == tokenPunct && tokens[first+1].text == "=>" {
		return false
	}
	if tokens[first].kind == tokenPunct && tokens[first].text == "(" {
		close := matchingParen(tokens, first)
		if close > first && close+1 < len(tokens) &&
			tokens[close+1].kind == tokenPunct && tokens[close+1].text == "=>" {
			return false
		}
	}
	if tokens[first].kind == tokenString {
		return true
	}
	for j := first; j < end && j < len(tokens); j++ {
		if _, ok := sourceAt(tokens, j); ok {
			return true
		}
		if tokens[j].kind == tokenIdent {
			if _, ok := tainted[tokens[j].text]; ok {
				return true
			}
		}
	}
	return false
}

func sinkExpression(tokens []token, sink int) (int, int, bool) {
	if hasNext(tokens, sink, "=") {
		start := sink + 2
		end := expressionEnd(tokens, start)
		return start, end, end > start
	}
	if hasNext(tokens, sink, "(") {
		open := sink + 1
		end := matchingParen(tokens, open)
		if end > open+1 {
			return open + 1, end, true
		}
	}
	return 0, 0, false
}

func expressionEnd(tokens []token, start int) int {
	depth := 0
	for i := start; i < len(tokens); i++ {
		if tokens[i].kind != tokenPunct {
			continue
		}
		switch tokens[i].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 {
				return i
			}
			depth--
		case ";":
			if depth == 0 {
				return i
			}
		}
	}
	return len(tokens)
}

func taintIn(tokens []token, start, end int, tainted map[string]string) (string, bool) {
	for i := start; i < end && i < len(tokens); i++ {
		if source, ok := sourceAt(tokens, i); ok {
			return source, true
		}
		if tokens[i].kind == tokenIdent {
			if source, ok := tainted[tokens[i].text]; ok {
				return source, false
			}
		}
	}
	return "", false
}

func extractRedirects(tokens []token, fileURL string, report *Report) {
	tainted := make(map[string]string)
	for i := 0; i < len(tokens); i++ {
		// Check assignments/calls before sources: location.href is both a
		// browser source and a navigation sink, and the assignment must win.
		if pattern, exprStart, exprEnd, ok := redirectAt(tokens, i); ok {
			source, direct := taintIn(tokens, exprStart, exprEnd, tainted)
			report.Redirects = append(report.Redirects, RedirectRef{
				Pattern: pattern,
				URL:     fileURL,
				Line:    tokens[i].line,
				Tainted: source != "" || direct,
			})
			continue
		}
		if source, ok := sourceAt(tokens, i); ok {
			if name, ok := assignedIdentifier(tokens, i); ok {
				tainted[name] = source
			}
		}
	}
}

func redirectAt(tokens []token, i int) (string, int, int, bool) {
	if i < 0 || i >= len(tokens) || tokens[i].kind != tokenIdent {
		return "", 0, 0, false
	}
	// Skip member accesses such as document.location.href here; the object
	// prefix is handled at its own token so each assignment is reported once.
	if hasPrevious(tokens, i, ".") {
		return "", 0, 0, false
	}
	switch tokens[i].text {
	case "window", "document", "top", "self":
		if hasNext(tokens, i, ".", "location") {
			return locationRedirectAt(tokens, i+2, tokens[i].text+".location")
		}
	case "location":
		return locationRedirectAt(tokens, i, "location")
	}
	return "", 0, 0, false
}

func locationRedirectAt(tokens []token, i int, prefix string) (string, int, int, bool) {
	if hasNext(tokens, i, "=") {
		start := i + 2
		return prefix + " assignment", start, expressionEnd(tokens, start), true
	}
	if hasNext(tokens, i, ".", "href", "=") {
		start := i + 4
		return prefix + ".href assignment", start, expressionEnd(tokens, start), true
	}
	if hasNext(tokens, i, ".", "assign", "(") || hasNext(tokens, i, ".", "replace", "(") {
		open := i + 3
		end := matchingParen(tokens, open)
		if end > open+1 {
			return prefix + "." + tokens[i+2].text + " call", open + 1, end, true
		}
	}
	return "", 0, 0, false
}

func sortReport(report *Report) {
	sort.Slice(report.Routes, func(i, j int) bool {
		if report.Routes[i].URL != report.Routes[j].URL {
			return report.Routes[i].URL < report.Routes[j].URL
		}
		if report.Routes[i].Line != report.Routes[j].Line {
			return report.Routes[i].Line < report.Routes[j].Line
		}
		return report.Routes[i].Path < report.Routes[j].Path
	})
	sort.Slice(report.Methods, func(i, j int) bool {
		if report.Methods[i].URL != report.Methods[j].URL {
			return report.Methods[i].URL < report.Methods[j].URL
		}
		if report.Methods[i].Line != report.Methods[j].Line {
			return report.Methods[i].Line < report.Methods[j].Line
		}
		if report.Methods[i].Verb != report.Methods[j].Verb {
			return report.Methods[i].Verb < report.Methods[j].Verb
		}
		return report.Methods[i].Route < report.Methods[j].Route
	})
	sort.Slice(report.Calls, func(i, j int) bool {
		if report.Calls[i].URL != report.Calls[j].URL {
			return report.Calls[i].URL < report.Calls[j].URL
		}
		if report.Calls[i].Line != report.Calls[j].Line {
			return report.Calls[i].Line < report.Calls[j].Line
		}
		if report.Calls[i].Kind != report.Calls[j].Kind {
			return report.Calls[i].Kind < report.Calls[j].Kind
		}
		if report.Calls[i].Pattern != report.Calls[j].Pattern {
			return report.Calls[i].Pattern < report.Calls[j].Pattern
		}
		if report.Calls[i].Host != report.Calls[j].Host {
			return report.Calls[i].Host < report.Calls[j].Host
		}
		if report.Calls[i].Scheme != report.Calls[j].Scheme {
			return report.Calls[i].Scheme < report.Calls[j].Scheme
		}
		if queryNamesKey(report.Calls[i].QueryParameterNames) != queryNamesKey(report.Calls[j].QueryParameterNames) {
			return queryNamesKey(report.Calls[i].QueryParameterNames) < queryNamesKey(report.Calls[j].QueryParameterNames)
		}
		if report.Calls[i].Method != report.Calls[j].Method {
			return report.Calls[i].Method < report.Calls[j].Method
		}
		return report.Calls[i].MethodProvenance < report.Calls[j].MethodProvenance
	})
	sort.Slice(report.Sources, func(i, j int) bool {
		if report.Sources[i].URL != report.Sources[j].URL {
			return report.Sources[i].URL < report.Sources[j].URL
		}
		if report.Sources[i].Line != report.Sources[j].Line {
			return report.Sources[i].Line < report.Sources[j].Line
		}
		return report.Sources[i].Name < report.Sources[j].Name
	})
	sort.Slice(report.Sinks, func(i, j int) bool {
		if report.Sinks[i].URL != report.Sinks[j].URL {
			return report.Sinks[i].URL < report.Sinks[j].URL
		}
		if report.Sinks[i].Line != report.Sinks[j].Line {
			return report.Sinks[i].Line < report.Sinks[j].Line
		}
		return report.Sinks[i].Name < report.Sinks[j].Name
	})
	sort.Slice(report.Relationships, func(i, j int) bool {
		if report.Relationships[i].URL != report.Relationships[j].URL {
			return report.Relationships[i].URL < report.Relationships[j].URL
		}
		if report.Relationships[i].Line != report.Relationships[j].Line {
			return report.Relationships[i].Line < report.Relationships[j].Line
		}
		if report.Relationships[i].Source != report.Relationships[j].Source {
			return report.Relationships[i].Source < report.Relationships[j].Source
		}
		return report.Relationships[i].Sink < report.Relationships[j].Sink
	})
	sort.Slice(report.Redirects, func(i, j int) bool {
		if report.Redirects[i].URL != report.Redirects[j].URL {
			return report.Redirects[i].URL < report.Redirects[j].URL
		}
		if report.Redirects[i].Line != report.Redirects[j].Line {
			return report.Redirects[i].Line < report.Redirects[j].Line
		}
		return report.Redirects[i].Pattern < report.Redirects[j].Pattern
	})
}

func queryNamesKey(names []string) string {
	return strings.Join(names, "\x00")
}

func itoa(n int) string {
	if n < 0 {
		n = 0
	}
	if n > maxEvidenceLine {
		n = maxEvidenceLine
	}
	var buf [20]byte
	i := len(buf)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
