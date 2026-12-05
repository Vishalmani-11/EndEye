// Package redact is the single redaction boundary for EndEye. Every output
// sink must use these helpers rather than inventing local masking rules.
package redact

import (
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Redacted is the canonical placeholder for withheld secret material.
const Redacted = "[REDACTED]"

// URLOrigin returns only scheme://host[:port] for display. Paths, queries,
// fragments, and userinfo are discarded because any of them can contain
// tokens, credentials, email addresses, or other sensitive values.
func URLOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "[invalid-url]"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "[invalid-url]"
	}
	host := u.Hostname()
	if host == "" {
		return "[invalid-url]"
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	out := scheme + "://" + host
	if port := u.Port(); port != "" {
		out += ":" + port
	}
	return out
}

// URLPath returns scheme://host[:port] plus the escaped path, deliberately
// dropping query and fragment values. It is the display form for findings:
// parameter names are shown separately, and query values may contain secrets.
func URLPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "[invalid-url]"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "[invalid-url]"
	}
	host := u.Hostname()
	if host == "" {
		return "[invalid-url]"
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	out := scheme + "://" + host
	if port := u.Port(); port != "" {
		out += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return out + path
}

// Email masks an email address while preserving a shape hint. Invalid input
// yields a generic placeholder rather than the original value.
func Email(value string) string {
	at := strings.LastIndexByte(value, '@')
	if at <= 0 || at == len(value)-1 || strings.Count(value, "@") != 1 {
		return "[redacted-pii]"
	}
	local, domain := value[:at], value[at+1:]
	dot := strings.LastIndexByte(domain, '.')
	if dot <= 0 || dot == len(domain)-1 {
		return "[redacted-pii]"
	}
	for _, r := range local + domain {
		if r <= 0x1f || r == 0x7f || unicode.IsSpace(r) {
			return "[redacted-pii]"
		}
	}
	return firstRune(local) + "***@" + firstRune(domain) + "***" + domain[dot:]
}

// Card masks all but the last four digits of a payment-card-like value.
// Callers must validate the number (for example with Luhn) before calling;
// this helper only masks.
func Card(value string) string {
	digits := make([]byte, 0, len(value))
	for i := 0; i < len(value); i++ {
		if value[i] >= '0' && value[i] <= '9' {
			digits = append(digits, value[i])
		}
	}
	if len(digits) < 4 {
		return "[redacted-pii]"
	}
	return "**** **** **** " + string(digits[len(digits)-4:])
}

// Phone masks a phone number, retaining only the final two digits.
func Phone(value string) string {
	digits := digitsOnly(value)
	if len(digits) < 2 {
		return "[redacted-pii]"
	}
	return "***-***-" + digits[len(digits)-2:]
}

// Identifier masks a government or account identifier, retaining only the
// final two digits. Callers must validate the format before calling.
func Identifier(value string) string {
	digits := digitsOnly(value)
	if len(digits) < 2 {
		return "[redacted-pii]"
	}
	return "***-**-" + digits[len(digits)-2:]
}

// Financial masks a validated financial identifier, retaining only the final
// four digits. Callers must validate the number before calling.
func Financial(value string) string {
	digits := digitsOnly(value)
	if len(digits) < 4 {
		return "[redacted-pii]"
	}
	return "**** **** **** " + digits[len(digits)-4:]
}

// Secret always returns the redaction placeholder. Callers should avoid
// retaining the original value at all, but this helper prevents accidental
// formatting of a secret into a log line.
func Secret(string) string { return Redacted }

// URLQueryKeys returns only query parameter names, sorted for deterministic
// output. Values are discarded.
func URLQueryKeys(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	values := u.Query()
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func firstRune(s string) string {
	r, _ := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError || !unicode.IsPrint(r) {
		return "*"
	}
	return string(r)
}

func digitsOnly(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			out = append(out, s[i])
		}
	}
	return string(out)
}
