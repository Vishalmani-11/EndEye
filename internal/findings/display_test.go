package findings

import (
	"strings"
	"testing"
)

func TestSanitizeDisplay(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "csi color", in: "safe\x1b[31mowned", want: "safeowned"},
		{name: "csi reset", in: "safe\x1b[0mowned", want: "safeowned"},
		{name: "osc 8 hyperlink", in: "a\x1b]8;;https://evil.example\x07b", want: "ab"},
		{name: "osc 8 st terminator", in: "a\x1b]8;;https://evil.example\x1b\\b", want: "ab"},
		{name: "osc title", in: "a\x1b]0;forged title\x07b", want: "ab"},
		{name: "unterminated csi", in: "a\x1b[31", want: "a"},
		{name: "unterminated osc", in: "a\x1b]8;;evil", want: "a"},
		{name: "simple escape", in: "a\x1bMb", want: "ab"},
		{name: "newline", in: "q\n    Status: validated", want: "q     Status: validated"},
		{name: "carriage return", in: "a\rb", want: "a b"},
		{name: "tab", in: "a\tb", want: "a b"},
		{name: "c1 control", in: "a\u009bb", want: "a\uFFFDb"},
		{name: "bidi override", in: "a\u202eb", want: "a\uFFFDb"},
		{name: "line separator", in: "a\u2028b", want: "a\uFFFDb"},
		{name: "ordinary unicode", in: "naïve 東京", want: "naïve 東京"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SanitizeDisplay(tt.in)
			if got != tt.want {
				t.Fatalf("SanitizeDisplay(%q) = %q, want %q", tt.in, got, tt.want)
			}
			if strings.ContainsRune(got, 0x1b) {
				t.Fatalf("SanitizeDisplay(%q) retained ESC: %q", tt.in, got)
			}
		})
	}
}
