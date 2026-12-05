package xss

import (
	"fmt"
	"html"
	"net/url"
	"strings"
)

type reflection struct {
	index    int
	line     int
	context  string
	encoding string
}

type encodedForm struct {
	value    string
	encoding string
}

func findReflection(body, value string) (reflection, bool) {
	if value == "" {
		return reflection{}, false
	}
	if index := strings.Index(body, value); index >= 0 {
		return reflection{index: index, line: lineAt(body, index), context: htmlContext(body, index), encoding: "none observed"}, true
	}
	for _, candidate := range encodedForms(value) {
		if candidate.value == "" || candidate.value == value {
			continue
		}
		if index := strings.Index(body, candidate.value); index >= 0 {
			return reflection{
				index:    index,
				line:     lineAt(body, index),
				context:  htmlContext(body, index),
				encoding: candidate.encoding,
			}, true
		}
	}
	return reflection{}, false
}

func encodedForms(value string) []encodedForm {
	var out []encodedForm
	if escaped := html.EscapeString(value); escaped != value {
		out = append(out, encodedForm{value: escaped, encoding: "HTML entity encoding observed"})
	}
	if escaped := url.QueryEscape(value); escaped != value {
		out = append(out, encodedForm{value: escaped, encoding: "URL encoding observed"})
	}
	if escaped := jsHexEscape(value); escaped != value {
		out = append(out, encodedForm{value: escaped, encoding: "JavaScript hex escaping observed"})
	}
	if escaped := jsUnicodeEscape(value); escaped != value {
		out = append(out, encodedForm{value: escaped, encoding: "JavaScript Unicode escaping observed"})
	}
	return out
}

func jsHexEscape(value string) string {
	var b strings.Builder
	for _, r := range value {
		if isScriptSensitive(r) {
			fmt.Fprintf(&b, `\x%02x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func jsUnicodeEscape(value string) string {
	var b strings.Builder
	for _, r := range value {
		if isScriptSensitive(r) {
			fmt.Fprintf(&b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isScriptSensitive(r rune) bool {
	switch r {
	case '<', '>', '&', '\'', '"', '/':
		return true
	default:
		return false
	}
}

// htmlContext classifies the syntactic context at index. It distinguishes
// quoted and unquoted attributes, event-handler and URL attributes, script and
// style bodies, comments, and RCDATA text so evidence names the actual sink.
func htmlContext(body string, index int) string {
	if index < 0 || index > len(body) {
		return "unknown"
	}
	before := body[:index]
	lower := strings.ToLower(before)
	if strings.LastIndex(lower, "<!--") > strings.LastIndex(lower, "-->") {
		return "HTML comment"
	}
	lastOpen := strings.LastIndexByte(before, '<')
	lastClose := strings.LastIndexByte(before, '>')
	if lastOpen > lastClose {
		tag := before[lastOpen:]
		tagLower := strings.ToLower(tag)
		if strings.HasPrefix(tagLower, "<script") {
			return "script"
		}
		if strings.HasPrefix(tagLower, "<style") {
			return "style"
		}
		name, quoted, inValue := currentAttribute(tag)
		if inValue {
			switch {
			case strings.HasPrefix(strings.ToLower(name), "on"):
				return "event handler attribute"
			case isURLAttribute(name):
				return "URL attribute"
			case quoted:
				return "quoted attribute"
			default:
				return "unquoted attribute"
			}
		}
		return "tag"
	}
	if strings.LastIndex(lower, "<script") > strings.LastIndex(lower, "</script") {
		return "script"
	}
	if strings.LastIndex(lower, "<style") > strings.LastIndex(lower, "</style") {
		return "style"
	}
	if strings.LastIndex(lower, "<textarea") > strings.LastIndex(lower, "</textarea") {
		return "RCDATA text"
	}
	if strings.LastIndex(lower, "<title") > strings.LastIndex(lower, "</title") {
		return "RCDATA text"
	}
	return "text"
}

// currentAttribute returns the attribute that contains the end of tag. tag is
// the partial tag up to the reflection point and begins with '<'. inValue is
// false when the reflection is in the attribute-name or boolean-attribute
// position rather than an attribute value.
func currentAttribute(tag string) (name string, quoted, inValue bool) {
	i := 1
	for i < len(tag) && !isHTMLSpace(tag[i]) && tag[i] != '/' && tag[i] != '>' {
		i++
	}
	for i < len(tag) {
		for i < len(tag) && isHTMLSpace(tag[i]) {
			i++
		}
		if i >= len(tag) || tag[i] == '/' || tag[i] == '>' {
			break
		}
		start := i
		for i < len(tag) && !isHTMLSpace(tag[i]) && tag[i] != '=' && tag[i] != '/' && tag[i] != '>' {
			i++
		}
		name = tag[start:i]
		for i < len(tag) && isHTMLSpace(tag[i]) {
			i++
		}
		if i >= len(tag) {
			return name, false, false
		}
		if tag[i] != '=' {
			continue
		}
		i++
		for i < len(tag) && isHTMLSpace(tag[i]) {
			i++
		}
		if i >= len(tag) {
			return name, false, true
		}
		if tag[i] == '"' || tag[i] == '\'' {
			quote := tag[i]
			i++
			for i < len(tag) && tag[i] != quote {
				i++
			}
			if i < len(tag) {
				i++
			}
			quoted = true
		} else {
			for i < len(tag) && !isHTMLSpace(tag[i]) && tag[i] != '>' {
				i++
			}
			quoted = false
		}
		inValue = true
		if i >= len(tag) {
			return name, quoted, true
		}
	}
	return "", false, false
}

func isHTMLSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '\f':
		return true
	default:
		return false
	}
}

func isURLAttribute(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "href", "src", "action", "formaction", "poster", "data", "cite", "background":
		return true
	default:
		return false
	}
}

func reflectionIsExecutable(context, value string) bool {
	if context != "URL attribute" {
		return true
	}
	return dangerousURLScheme(value)
}

func dangerousURLScheme(value string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	for _, prefix := range []string{"javascript:", "vbscript:", "data:text/html", "data:image/svg+xml"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func shortOrCommon(value string) bool {
	trimmed := strings.TrimSpace(value)
	if len(trimmed) < 3 {
		return true
	}
	if allDigits(trimmed) {
		return true
	}
	if distinctRunes(trimmed) < 3 && len(trimmed) < 8 {
		return true
	}
	switch strings.ToLower(trimmed) {
	case "true", "false", "null", "undefined", "none", "test", "on", "off",
		"yes", "no", "home", "index", "search", "page", "default", "en", "us",
		"gb", "de", "fr":
		return true
	default:
		return false
	}
}

func allDigits(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return value != ""
}

func distinctRunes(value string) int {
	seen := make(map[rune]struct{}, len(value))
	for _, r := range value {
		seen[r] = struct{}{}
	}
	return len(seen)
}

func lineAt(text string, index int) int {
	if index < 0 {
		return 0
	}
	if index > len(text) {
		index = len(text)
	}
	return strings.Count(text[:index], "\n") + 1
}
