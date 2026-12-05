package findings

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// SanitizeDisplay makes an untrusted finding field safe for single-line
// terminal and HTML presentation. It removes ANSI CSI/OSC sequences (including
// OSC 8 hyperlinks), flattens line breaks, and replaces remaining C0/C1
// controls, Unicode format characters (including bidi overrides), and
// line/paragraph separators. JSON reports keep the original values and rely on
// standard JSON escaping for machine-readable output, but callers sanitize
// before report generation as well so no sink can emit terminal escapes.
func SanitizeDisplay(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); {
		if value[i] == 0x1b {
			i = skipEscapeSequence(value, i)
			continue
		}
		r, size := utf8.DecodeRuneInString(value[i:])
		i += size
		switch r {
		case '\n', '\r', '\t':
			// Keep multi-line evidence readable without allowing forged
			// output lines.
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			b.WriteRune('\uFFFD')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// skipEscapeSequence returns the index after a complete ESC sequence. It
// understands CSI (ESC [ ... final), OSC (ESC ] ... BEL or ST), and simple
// two-byte escapes. An unterminated sequence consumes the rest of the value.
func skipEscapeSequence(value string, start int) int {
	if start+1 >= len(value) {
		return len(value)
	}
	switch value[start+1] {
	case '[':
		for i := start + 2; i < len(value); i++ {
			if value[i] >= 0x40 && value[i] <= 0x7e {
				return i + 1
			}
		}
		return len(value)
	case ']':
		for i := start + 2; i < len(value); i++ {
			if value[i] == 0x07 {
				return i + 1
			}
			if value[i] == 0x1b && i+1 < len(value) && value[i+1] == '\\' {
				return i + 2
			}
		}
		return len(value)
	default:
		return start + 2
	}
}
