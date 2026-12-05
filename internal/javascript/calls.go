package javascript

import (
	"net/url"
	"path"
	"sort"
	"strings"
)

// Call kinds recorded by the static analyzer.
const (
	CallKindFetch       = "fetch"
	CallKindXHR         = "xhr"
	CallKindAxios       = "axios"
	CallKindJQuery      = "jquery"
	CallKindAngular     = "angular"
	CallKindWebSocket   = "websocket"
	CallKindEventSource = "eventsource"
	CallKindNavigation  = "navigation"
	CallKindRouter      = "router"
	CallKindClientRoute = "client-route"
)

// Method provenance values. A default method is an API default, not an
// observed client choice. Unknown never carries an invented GET.
const (
	MethodProvenanceObserved = "observed"
	MethodProvenanceDefault  = "default"
	MethodProvenanceUnknown  = "unknown"
)

const vendorBannerLimit = 4096

var vendorNames = []string{
	"jquery", "bootstrap", "angular", "react", "lodash", "reveal", "polyfill",
}

// isVendorSource recognizes a vendor filename or a leading license banner.
// Vendor scripts keep DOM analysis but do not contribute routes or calls.
func isVendorSource(scriptURL, source string) bool {
	base := strings.ToLower(scriptURL)
	if i := strings.IndexAny(base, "?#"); i >= 0 {
		base = base[:i]
	}
	base = path.Base(base)
	for _, name := range vendorNames {
		if strings.Contains(base, name) {
			return true
		}
	}
	banner := leadingBanner(source)
	if banner == "" {
		return false
	}
	lower := strings.ToLower(banner)
	for _, name := range vendorNames {
		if strings.Contains(lower, name) {
			return true
		}
	}
	return false
}

func leadingBanner(source string) string {
	value := strings.TrimLeft(source, " \t\r\n\ufeff")
	if strings.HasPrefix(value, "/*") {
		end := strings.Index(value, "*/")
		if end < 0 {
			if len(value) > vendorBannerLimit {
				return value[:vendorBannerLimit]
			}
			return value
		}
		end += 2
		if end > vendorBannerLimit {
			end = vendorBannerLimit
		}
		return value[:end]
	}
	if strings.HasPrefix(value, "//") {
		end := strings.IndexByte(value, '\n')
		if end < 0 || end > vendorBannerLimit {
			end = len(value)
			if end > vendorBannerLimit {
				end = vendorBannerLimit
			}
		}
		return value[:end]
	}
	return ""
}

// callTarget is the normalized request target plus the host evidence captured
// before the host is removed from Pattern.
type callTarget struct {
	pattern             string
	host                string
	scheme              string
	queryParameterNames []string
	partial             bool
}

func extractCalls(tokens []token, fileURL string, inline bool, report *Report) {
	consts := collectConstStrings(tokens)
	xhrVars := xhrVariables(tokens)
	seen := make(map[string]struct{})

	add := func(kind, method, provenance string, target callTarget, line int) {
		if target.pattern == "" {
			return
		}
		key := kind + "\x00" + method + "\x00" + provenance + "\x00" + target.pattern +
			"\x00" + target.host + "\x00" + target.scheme + "\x00" +
			strings.Join(target.queryParameterNames, "\x00") + "\x00" + itoa(line)
		if target.partial {
			key += "\x001"
		}
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		report.Calls = append(report.Calls, Call{
			Kind:                kind,
			Method:              method,
			MethodProvenance:    provenance,
			Pattern:             target.pattern,
			Host:                target.host,
			Scheme:              target.scheme,
			QueryParameterNames: append([]string(nil), target.queryParameterNames...),
			Partial:             target.partial,
			Line:                line,
			URL:                 fileURL,
			Inline:              inline,
		})
	}

	addFetch := func(line int, open int) {
		start, end, ok := nthArgumentRange(tokens, open, 0)
		if !ok {
			return
		}
		target, ok := patternFromExpression(tokens, start, end, consts)
		if !ok {
			return
		}
		method, provenance := fetchMethod(tokens, open)
		add(CallKindFetch, method, provenance, target, line)
	}

	addConfig := func(kind string, line int, open int) {
		target, method, provenance, ok := configCall(tokens, open, consts)
		if !ok {
			return
		}
		add(kind, method, provenance, target, line)
	}

	addNamed := func(kind, method string, line int, open int) {
		start, end, ok := nthArgumentRange(tokens, open, 0)
		if !ok {
			return
		}
		target, ok := patternFromExpression(tokens, start, end, consts)
		if !ok {
			return
		}
		add(kind, method, MethodProvenanceObserved, target, line)
	}

	addURL := func(kind string, line int, open int) {
		start, end, ok := nthArgumentRange(tokens, open, 0)
		if !ok {
			return
		}
		target, ok := patternFromExpression(tokens, start, end, consts)
		if !ok {
			return
		}
		add(kind, "", MethodProvenanceUnknown, target, line)
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.kind == tokenString {
			value, templatePartial, _ := templateValue(tok.text, consts)
			if pattern, partial, ok := hashPattern(value, templatePartial); ok {
				add(CallKindClientRoute, "", MethodProvenanceUnknown, callTarget{pattern: pattern, partial: partial}, tok.line)
			}
			continue
		}
		if tok.kind != tokenIdent {
			continue
		}

		switch tok.text {
		case "fetch":
			if isDirectFetch(tokens, i) && hasNext(tokens, i, "(") {
				addFetch(tok.line, i+1)
			}

		case "axios":
			if hasNext(tokens, i, ".") && i+2 < len(tokens) {
				name := tokens[i+2].text
				if isRESTVerb(name) && hasNext(tokens, i, ".", name, "(") {
					addNamed(CallKindAxios, strings.ToUpper(name), tok.line, i+3)
				} else if name == "request" && hasNext(tokens, i, ".", "request", "(") {
					addConfig(CallKindAxios, tok.line, i+3)
				}
			} else if hasNext(tokens, i, "(") {
				addConfig(CallKindAxios, tok.line, i+1)
			}

		case "$", "jQuery":
			if !hasNext(tokens, i, ".") || i+2 >= len(tokens) {
				break
			}
			name := tokens[i+2].text
			switch name {
			case "get":
				if hasNext(tokens, i, ".", "get", "(") {
					addNamed(CallKindJQuery, "GET", tok.line, i+3)
				}
			case "post":
				if hasNext(tokens, i, ".", "post", "(") {
					addNamed(CallKindJQuery, "POST", tok.line, i+3)
				}
			case "getJSON":
				if hasNext(tokens, i, ".", "getJSON", "(") {
					addNamed(CallKindJQuery, "GET", tok.line, i+3)
				}
			case "ajax":
				if hasNext(tokens, i, ".", "ajax", "(") {
					addJQueryAjax(tokens, tok.line, i+3, consts, add)
				}
			}

		case "http":
			if hasPrevious(tokens, i, ".") && hasNext(tokens, i, ".") && i+2 < len(tokens) {
				name := tokens[i+2].text
				if isRESTVerb(name) && hasNext(tokens, i, ".", name, "(") {
					addNamed(CallKindAngular, strings.ToUpper(name), tok.line, i+3)
				}
			}

		case "$http":
			if hasNext(tokens, i, ".") && i+2 < len(tokens) {
				name := tokens[i+2].text
				if isRESTVerb(name) && hasNext(tokens, i, ".", name, "(") {
					addNamed(CallKindAngular, strings.ToUpper(name), tok.line, i+3)
				}
			} else if hasNext(tokens, i, "(") {
				addConfig(CallKindAngular, tok.line, i+1)
			}

		case "WebSocket", "EventSource":
			if hasNext(tokens, i, "(") && (hasPrevious(tokens, i, "new") || hasPrevious(tokens, i, ".")) {
				kind := CallKindWebSocket
				if tok.text == "EventSource" {
					kind = CallKindEventSource
				}
				addURL(kind, tok.line, i+1)
			}

		case "window":
			if hasNext(tokens, i, ".", "open", "(") {
				addURL(CallKindNavigation, tok.line, i+3)
			} else if hasNext(tokens, i, ".", "location") {
				if start, end, ok := locationExpression(tokens, i+2); ok {
					if target, ok := patternFromExpression(tokens, start, end, consts); ok {
						add(CallKindNavigation, "", MethodProvenanceUnknown, target, tok.line)
					}
				}
			}

		case "document", "top", "self":
			if hasNext(tokens, i, ".", "location") {
				if start, end, ok := locationExpression(tokens, i+2); ok {
					if target, ok := patternFromExpression(tokens, start, end, consts); ok {
						add(CallKindNavigation, "", MethodProvenanceUnknown, target, tok.line)
					}
				}
			}

		case "location":
			if hasPrevious(tokens, i, ".") {
				break
			}
			if start, end, ok := locationExpression(tokens, i); ok {
				if target, ok := patternFromExpression(tokens, start, end, consts); ok {
					add(CallKindNavigation, "", MethodProvenanceUnknown, target, tok.line)
				}
			}
		}

		if _, ok := xhrVars[tok.text]; ok && hasNext(tokens, i, ".", "open", "(") {
			method, provenance := literalMethod(tokens, i+3, 0)
			start, end, ok := nthArgumentRange(tokens, i+3, 1)
			if !ok {
				continue
			}
			target, ok := patternFromExpression(tokens, start, end, consts)
			if !ok {
				continue
			}
			add(CallKindXHR, method, provenance, target, tok.line)
		}

		if tok.text == "path" && hasNext(tokens, i, ":") && i+2 < len(tokens) && tokens[i+2].kind == tokenString {
			open := enclosingBrace(tokens, i)
			close := matchingBrace(tokens, open)
			if open >= 0 && close > i && objectHasRouterMarker(tokens, open, close) {
				value, templatePartial, _ := templateValue(tokens[i+2].text, consts)
				if pattern, partial, ok := routerPattern(value); ok {
					add(CallKindRouter, "", MethodProvenanceUnknown, callTarget{pattern: pattern, partial: templatePartial || partial}, tok.line)
				}
			}
		}
	}
}

// isDirectFetch accepts a global fetch call but not an unrelated method that
// happens to be named fetch, such as api.fetch("/x").
func isDirectFetch(tokens []token, index int) bool {
	if !hasPrevious(tokens, index, ".") {
		return true
	}
	return hasPrevious(tokens, index, ".", "window") ||
		hasPrevious(tokens, index, ".", "self") ||
		hasPrevious(tokens, index, ".", "globalThis")
}

func xhrVariables(tokens []token) map[string]struct{} {
	out := make(map[string]struct{})
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i].text != "new" || tokens[i+1].text != "XMLHttpRequest" {
			continue
		}
		if name, ok := assignedIdentifier(tokens, i); ok {
			out[name] = struct{}{}
		}
	}
	return out
}

// collectConstStrings records one-hop string constants. A constant whose value
// is a template with an unresolved part is not resolved.
func collectConstStrings(tokens []token) map[string]string {
	out := make(map[string]string)
	for i := 0; i+3 < len(tokens); i++ {
		switch tokens[i].text {
		case "const", "let", "var":
		default:
			continue
		}
		if tokens[i+1].kind != tokenIdent || tokens[i+2].text != "=" || tokens[i+3].kind != tokenString {
			continue
		}
		if strings.Contains(tokens[i+3].text, "${") {
			continue
		}
		out[tokens[i+1].text] = tokens[i+3].text
	}
	return out
}

func fetchMethod(tokens []token, open int) (string, string) {
	start, end, present := secondArgumentRange(tokens, open)
	if !present {
		return "GET", MethodProvenanceDefault
	}
	brace := firstObjectInRange(tokens, start, end)
	if brace < 0 {
		return "", MethodProvenanceUnknown
	}
	method, provenance, defaultable := methodFromProperties(tokens, brace, "method")
	if defaultable {
		return "GET", MethodProvenanceDefault
	}
	return method, provenance
}

// secondArgumentRange finds the second argument even when the call or the
// options object is unterminated. present reports whether a second argument
// exists; a malformed second argument is still present and must not be
// treated as an omitted options object.
func secondArgumentRange(tokens []token, open int) (int, int, bool) {
	if open < 0 || open >= len(tokens) || tokens[open].text != "(" {
		return 0, 0, false
	}
	depth := 0
	for i := open + 1; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.kind != tokenPunct {
			continue
		}
		switch tok.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 {
				if tok.text == ")" {
					return 0, 0, false
				}
				continue
			}
			depth--
		case ",":
			if depth != 0 {
				continue
			}
			start := i + 1
			valueDepth := 0
			for j := start; j < len(tokens); j++ {
				value := tokens[j]
				if value.kind != tokenPunct {
					continue
				}
				switch value.text {
				case "(", "[", "{":
					valueDepth++
				case ")", "]", "}":
					if valueDepth == 0 {
						if value.text == ")" {
							return start, j, start < j
						}
						continue
					}
					valueDepth--
				case ",":
					if valueDepth == 0 {
						return start, j, start < j
					}
				}
			}
			return start, len(tokens), start < len(tokens)
		}
	}
	return 0, 0, false
}

func configCall(tokens []token, open int, consts map[string]string) (callTarget, string, string, bool) {
	if open < 0 || open >= len(tokens) || tokens[open].text != "(" {
		return callTarget{}, "", "", false
	}
	brace := firstObjectInRange(tokens, open+1, len(tokens))
	if brace < 0 {
		return callTarget{}, "", "", false
	}
	close := matchingBrace(tokens, brace)
	if close < 0 {
		// Keep the URL that precedes the truncation point, but the method
		// stays unknown because the options object cannot be fully parsed.
		close = len(tokens)
	}
	urlStart, urlEnd, present := objectPropertyRange(tokens, brace, close, "url")
	if !present {
		return callTarget{}, "", "", false
	}
	target, ok := patternFromExpression(tokens, urlStart, urlEnd, consts)
	if !ok {
		return callTarget{}, "", "", false
	}
	method, provenance, defaultable := methodFromProperties(tokens, brace, "method", "type")
	if defaultable {
		// axios({url}), $http({url}) and $.ajax({url}) default to GET only
		// when the object has no spread and no top-level method/type key.
		method = "GET"
		provenance = MethodProvenanceDefault
	} else if provenance == "" {
		provenance = MethodProvenanceUnknown
	}
	return target, method, provenance, true
}

func addJQueryAjax(tokens []token, line, open int, consts map[string]string, add func(string, string, string, callTarget, int)) {
	if open < 0 || open >= len(tokens) || tokens[open].text != "(" {
		return
	}
	if brace := firstObjectInRange(tokens, open+1, len(tokens)); brace >= 0 {
		close := matchingBrace(tokens, brace)
		if close < 0 {
			// Parse the URL before the truncation point; the method remains
			// unknown because the options object is unterminated.
			close = len(tokens)
		}
		urlStart, urlEnd, present := objectPropertyRange(tokens, brace, close, "url")
		if !present {
			return
		}
		target, ok := patternFromExpression(tokens, urlStart, urlEnd, consts)
		if !ok {
			return
		}
		method, provenance, defaultable := methodFromProperties(tokens, brace, "method", "type")
		if defaultable {
			// jQuery.ajax defaults to GET only when the options object is
			// complete, has no spread, and has no top-level method/type key.
			method = "GET"
			provenance = MethodProvenanceDefault
		} else if provenance == "" {
			provenance = MethodProvenanceUnknown
		}
		add(CallKindJQuery, method, provenance, target, line)
		return
	}
	start, end, ok := nthArgumentRange(tokens, open, 0)
	if !ok || start >= end {
		return
	}
	target, ok := patternFromExpression(tokens, start, end, consts)
	if !ok {
		return
	}
	add(CallKindJQuery, "", MethodProvenanceUnknown, target, line)
}

func literalMethod(tokens []token, open, arg int) (string, string) {
	start, end, ok := nthArgumentRange(tokens, open, arg)
	if !ok || start >= end {
		return "", MethodProvenanceUnknown
	}
	start, end = trimRangeParens(tokens, start, end)
	if end-start != 1 {
		return "", MethodProvenanceUnknown
	}
	tok := tokens[start]
	if tok.kind != tokenString || strings.Contains(tok.text, "${") {
		return "", MethodProvenanceUnknown
	}
	if method, ok := normalizeMethod(tok.text); ok {
		return method, MethodProvenanceObserved
	}
	return "", MethodProvenanceUnknown
}

func normalizeMethod(raw string) (string, bool) {
	value := strings.ToUpper(strings.TrimSpace(raw))
	if !validHTTPMethod(value) {
		return "", false
	}
	return value, true
}

func isRESTVerb(name string) bool {
	switch strings.ToLower(name) {
	case "get", "post", "put", "delete", "patch", "head", "options":
		return true
	default:
		return false
	}
}

func methodFromProperties(tokens []token, brace int, keys ...string) (string, string, bool) {
	close := matchingBrace(tokens, brace)
	if close < 0 {
		return "", MethodProvenanceUnknown, false
	}
	for _, key := range keys {
		start, end, present := objectPropertyRange(tokens, brace, close, key)
		if !present {
			continue
		}
		start, end = trimRangeParens(tokens, start, end)
		if end-start == 1 && tokens[start].kind == tokenString && !strings.Contains(tokens[start].text, "${") {
			if method, ok := normalizeMethod(tokens[start].text); ok {
				return method, MethodProvenanceObserved, false
			}
		}
		return "", MethodProvenanceUnknown, false
	}
	spread, computed, shorthand := topLevelMethodObjectFlags(tokens, brace, close, keys...)
	if spread || computed || shorthand {
		return "", MethodProvenanceUnknown, false
	}
	return "", "", true
}

// topLevelMethodObjectFlags inspects the properties of one object. A spread at
// the top level may carry a method, a computed key may resolve to "method", and
// a shorthand property such as {method} has a non-literal value. Nested objects
// and arrays are ignored because they cannot set the request method.
func topLevelMethodObjectFlags(tokens []token, open, close int, keys ...string) (bool, bool, bool) {
	var spread, computed, shorthand bool
	depth := 0
	atKey := true
	for i := open + 1; i < close; i++ {
		tok := tokens[i]
		if tok.kind == tokenPunct {
			switch tok.text {
			case "(", "{":
				depth++
				atKey = false
			case "[":
				if depth == 0 && atKey {
					computed = true
				}
				depth++
				atKey = false
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
				atKey = false
			case ",":
				atKey = depth == 0
			case ".":
				if depth == 0 && atKey && i+2 < close &&
					tokens[i+1].text == "." && tokens[i+2].text == "." {
					spread = true
					i += 2
				}
				atKey = false
			default:
				atKey = false
			}
			continue
		}
		if depth != 0 || !atKey {
			continue
		}
		if tok.kind != tokenIdent && tok.kind != tokenString {
			atKey = false
			continue
		}
		for _, key := range keys {
			if tok.text != key {
				continue
			}
			if i+1 >= close || tokens[i+1].text == "," || tokens[i+1].text == "}" {
				shorthand = true
			}
			break
		}
		atKey = false
	}
	return spread, computed, shorthand
}

func firstObjectInRange(tokens []token, start, end int) int {
	for i := start; i < end && i < len(tokens); i++ {
		if tokens[i].kind != tokenPunct {
			return -1
		}
		switch tokens[i].text {
		case "(":
			continue
		case "{":
			return i
		default:
			return -1
		}
	}
	return -1
}

func nthArgumentRange(tokens []token, open, n int) (int, int, bool) {
	if open < 0 || open >= len(tokens) || tokens[open].text != "(" {
		return 0, 0, false
	}
	start := open + 1
	depth := 0
	index := 0
	for i := open + 1; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.kind != tokenPunct {
			continue
		}
		switch tok.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 {
				if tok.text == ")" {
					if index == n {
						return start, i, true
					}
					return 0, 0, false
				}
				continue
			}
			depth--
		case ",":
			if depth == 0 {
				if index == n {
					return start, i, true
				}
				index++
				start = i + 1
			}
		}
	}
	return 0, 0, false
}

func patternFromExpression(tokens []token, start, end int, consts map[string]string) (callTarget, bool) {
	start, end = trimRangeParens(tokens, start, end)
	if start >= end {
		return callTarget{}, false
	}
	pieces := splitTopLevelPlus(tokens, start, end)
	if len(pieces) > 1 {
		var b strings.Builder
		partial := false
		for _, piece := range pieces {
			value, unresolved, ok := expressionPiece(tokens, piece[0], piece[1], consts)
			if !ok {
				return callTarget{}, false
			}
			b.WriteString(value)
			partial = partial || unresolved
		}
		return normalizePattern(b.String(), partial)
	}
	value, partial, ok := expressionPiece(tokens, start, end, consts)
	if !ok {
		return callTarget{}, false
	}
	return normalizePattern(value, partial)
}

func expressionPiece(tokens []token, start, end int, consts map[string]string) (string, bool, bool) {
	start, end = trimRangeParens(tokens, start, end)
	if start >= end {
		return "", false, false
	}
	if end-start == 1 {
		tok := tokens[start]
		switch tok.kind {
		case tokenString:
			return templateValue(tok.text, consts)
		case tokenIdent:
			if value, ok := consts[tok.text]; ok {
				return value, false, true
			}
			return placeholder(tok.text), true, true
		default:
			return "", false, false
		}
	}
	if tokens[start].kind == tokenIdent {
		j := start + 1
		for j+1 < end && tokens[j].text == "." && tokens[j+1].kind == tokenIdent {
			j += 2
		}
		if j == end {
			return "{param}", true, true
		}
	}
	return "{param}", true, true
}

func templateValue(raw string, consts map[string]string) (string, bool, bool) {
	if !strings.Contains(raw, "${") {
		return raw, false, true
	}
	var b strings.Builder
	partial := false
	for i := 0; i < len(raw); {
		if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
			end := templateExpressionEnd(raw, i+2)
			expr := strings.TrimSpace(raw[i+2 : end])
			if simpleName(expr) {
				if value, exists := consts[expr]; exists {
					b.WriteString(value)
				} else {
					b.WriteString("{" + expr + "}")
					partial = true
				}
			} else {
				b.WriteString("{param}")
				partial = true
			}
			if end < len(raw) && raw[end] == '}' {
				i = end + 1
			} else {
				i = end
			}
			continue
		}
		b.WriteByte(raw[i])
		i++
	}
	return b.String(), partial, true
}

func templateExpressionEnd(raw string, start int) int {
	depth := 1
	for i := start; i < len(raw); i++ {
		switch raw[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(raw)
}

func placeholder(name string) string {
	if simpleName(name) {
		return "{" + name + "}"
	}
	return "{param}"
}

func simpleName(value string) bool {
	if value == "" || len(value) > 40 || !isIdentStart(value[0]) {
		return false
	}
	for i := 1; i < len(value); i++ {
		if !isIdentPart(value[i]) {
			return false
		}
	}
	return true
}

func splitTopLevelPlus(tokens []token, start, end int) [][2]int {
	var pieces [][2]int
	depth := 0
	pieceStart := start
	for i := start; i < end; i++ {
		if tokens[i].kind != tokenPunct {
			continue
		}
		switch tokens[i].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		case "+":
			if depth == 0 {
				pieces = append(pieces, [2]int{pieceStart, i})
				pieceStart = i + 1
			}
		}
	}
	pieces = append(pieces, [2]int{pieceStart, end})
	return pieces
}

func trimRangeParens(tokens []token, start, end int) (int, int) {
	for start < end && tokens[start].kind == tokenPunct && tokens[start].text == "(" {
		close := matchingParen(tokens, start)
		if close != end-1 {
			break
		}
		start++
		end--
	}
	return start, end
}

func matchingBrace(tokens []token, open int) int {
	if open < 0 || open >= len(tokens) || tokens[open].text != "{" {
		return -1
	}
	depth := 0
	for i := open; i < len(tokens); i++ {
		if tokens[i].kind != tokenPunct {
			continue
		}
		switch tokens[i].text {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func objectPropertyRange(tokens []token, open, close int, key string) (int, int, bool) {
	depth := 0
	for i := open + 1; i < close; i++ {
		tok := tokens[i]
		if tok.kind == tokenPunct {
			switch tok.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if tok.kind != tokenIdent && tok.kind != tokenString {
			continue
		}
		if tok.text != key || i+1 >= close || tokens[i+1].text != ":" {
			continue
		}
		start := i + 2
		valueEnd := start
		valueDepth := 0
		for valueEnd < close {
			value := tokens[valueEnd]
			if value.kind == tokenPunct {
				switch value.text {
				case "(", "[", "{":
					valueDepth++
				case ")", "]", "}":
					if valueDepth > 0 {
						valueDepth--
					} else {
						return start, valueEnd, true
					}
				case ",":
					if valueDepth == 0 {
						return start, valueEnd, true
					}
				}
			}
			valueEnd++
		}
		return start, valueEnd, true
	}
	return 0, 0, false
}

func enclosingBrace(tokens []token, index int) int {
	depth := 0
	for i := index - 1; i >= 0; i-- {
		if tokens[i].kind != tokenPunct {
			continue
		}
		switch tokens[i].text {
		case "}":
			depth++
		case "{":
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

func objectHasRouterMarker(tokens []token, open, close int) bool {
	want := map[string]struct{}{
		"component": {}, "loadChildren": {}, "children": {}, "redirectTo": {},
	}
	depth := 0
	for i := open + 1; i < close; i++ {
		tok := tokens[i]
		if tok.kind == tokenPunct {
			switch tok.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if tok.kind != tokenIdent && tok.kind != tokenString {
			continue
		}
		if i+1 >= close || tokens[i+1].text != ":" {
			continue
		}
		if _, ok := want[tok.text]; ok {
			return true
		}
	}
	return false
}

func locationExpression(tokens []token, location int) (int, int, bool) {
	if hasNext(tokens, location, ".", "href", "=") {
		start := location + 4
		return start, expressionEnd(tokens, start), true
	}
	if hasNext(tokens, location, ".", "assign", "(") || hasNext(tokens, location, ".", "replace", "(") {
		open := location + 3
		return nthArgumentRange(tokens, open, 0)
	}
	if hasNext(tokens, location, "=") {
		start := location + 2
		return start, expressionEnd(tokens, start), true
	}
	return 0, 0, false
}

func normalizePattern(raw string, partial bool) (callTarget, bool) {
	value := strings.TrimSpace(raw)
	if value == "" || len(value) > 300 {
		return callTarget{}, false
	}
	if strings.ContainsAny(value, " \t\r\n<>`\\") {
		return callTarget{}, false
	}
	if strings.HasPrefix(value, "#/") || strings.HasPrefix(value, "#!") {
		pattern, patternPartial, ok := hashPattern(value, partial)
		if !ok {
			return callTarget{}, false
		}
		return callTarget{pattern: pattern, partial: patternPartial}, true
	}
	target := callTarget{}
	lower := strings.ToLower(value)
	if strings.HasPrefix(value, "//") {
		u, err := url.Parse(value)
		if err != nil || u.Host == "" {
			return callTarget{}, false
		}
		target.host = strings.ToLower(u.Host)
		value = u.Path
	} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
		u, err := url.Parse(value)
		if err != nil || u.Host == "" {
			return callTarget{}, false
		}
		target.scheme = strings.ToLower(u.Scheme)
		target.host = strings.ToLower(u.Host)
		value = u.Path
	}
	hostBearing := target.host != ""
	target.queryParameterNames = queryParameterNames(raw)
	if !strings.HasPrefix(value, "/") {
		return callTarget{}, false
	}
	if i := strings.IndexAny(value, "?#"); i >= 0 {
		value = value[:i]
	}
	if value == "" || value == "/" || strings.Contains(value, "//") || strings.Contains(value, "..") {
		return callTarget{}, false
	}
	if strings.Contains(value, "{") {
		partial = true
	}
	if pattern, ok := routeFromString(value); ok {
		target.pattern = pattern
		target.partial = partial
		return target, true
	}
	// A host-bearing URL is an explicit target even when a single short path
	// segment would not be a plausible route string on its own.
	if hostBearing && validPatternPath(value) {
		target.pattern = value
		target.partial = partial
		return target, true
	}
	if strings.Contains(value, "{") && validPatternPath(value) {
		target.pattern = value
		target.partial = partial
		return target, true
	}
	return callTarget{}, false
}

// queryParameterNames returns unique query parameter names from a raw target.
// Values are discarded here and never reach a Call or an endpoint.
func queryParameterNames(raw string) []string {
	index := strings.IndexByte(raw, '?')
	if index < 0 {
		return nil
	}
	query := raw[index+1:]
	if end := strings.IndexByte(query, '#'); end >= 0 {
		query = query[:end]
	}
	values, err := url.ParseQuery(query)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(values))
	for name := range values {
		if name == "" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func validPatternPath(value string) bool {
	if value == "" || value == "/" || !strings.HasPrefix(value, "/") {
		return false
	}
	if strings.Contains(value, "//") || strings.Contains(value, "..") {
		return false
	}
	ext := strings.ToLower(path.Ext(value))
	switch ext {
	case ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
		".ico", ".woff", ".woff2", ".ttf", ".eot", ".wasm", ".pdf":
		return false
	}
	segments := strings.Split(strings.Trim(value, "/"), "/")
	if len(segments) == 0 {
		return false
	}
	for _, segment := range segments {
		if segment == "" || len(segment) > 120 {
			return false
		}
	}
	return true
}

func hashPattern(raw string, partial bool) (string, bool, bool) {
	value := strings.TrimSpace(raw)
	if !strings.HasPrefix(value, "#/") && !strings.HasPrefix(value, "#!") {
		return "", false, false
	}
	if len(value) > 300 || strings.ContainsAny(value, " \t\r\n<>`\\") {
		return "", false, false
	}
	if i := strings.IndexByte(value, '?'); i >= 0 {
		value = value[:i]
	}
	if value == "#/" || value == "#!" || strings.Contains(value, "//") || strings.Contains(value, "..") {
		return "", false, false
	}
	value = replaceRouteParams(value)
	if strings.Contains(value, "{") {
		partial = true
	}
	return value, partial, true
}

func routerPattern(raw string) (string, bool, bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "/", false, true
	}
	if strings.Contains(value, "*") {
		return "", false, false
	}
	if strings.ContainsAny(value, " \t\r\n<>`\\") {
		return "", false, false
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
		return "", false, false
	}
	if !strings.HasPrefix(value, "/") {
		value = "/" + value
	}
	if i := strings.IndexByte(value, '?'); i >= 0 {
		value = value[:i]
	}
	value = replaceRouteParams(value)
	if value == "/" {
		return "/", false, true
	}
	pattern, ok := routeFromString(value)
	if !ok {
		if !validPatternPath(value) {
			return "", false, false
		}
		pattern = value
	}
	return pattern, strings.Contains(pattern, "{"), true
}

func replaceRouteParams(value string) string {
	parts := strings.Split(value, "/")
	for i, part := range parts {
		if len(part) > 1 && part[0] == ':' && simpleName(part[1:]) {
			parts[i] = "{" + part[1:] + "}"
		}
	}
	return strings.Join(parts, "/")
}
