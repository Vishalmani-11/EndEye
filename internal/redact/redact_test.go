package redact

import (
	"strings"
	"testing"
)

func TestURLOriginDiscardsSensitiveParts(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"https://user:pass@example.com:8443/private?token=secret#frag", "https://example.com:8443"},
		{"http://[2001:db8::1]:8080/path", "http://[2001:db8::1]:8080"},
		{"not a url", "[invalid-url]"},
		{"ftp://example.com/file", "[invalid-url]"},
	}
	for _, tt := range tests {
		got := URLOrigin(tt.raw)
		if got != tt.want {
			t.Fatalf("URLOrigin(%q) = %q, want %q", tt.raw, got, tt.want)
		}
		for _, secret := range []string{"user", "pass", "private", "token", "secret", "frag"} {
			if strings.Contains(got, secret) {
				t.Fatalf("URLOrigin leaked %q in %q", secret, got)
			}
		}
	}
}

func TestHardRulePIIMasking(t *testing.T) {
	if got, want := Email("john@example.com"), "j***@e***.com"; got != want {
		t.Fatalf("Email() = %q, want %q", got, want)
	}
	for _, bad := range []string{"", "not-an-email", "a@b", "a@@b.com", "a@b.com\nx"} {
		if got := Email(bad); strings.Contains(got, bad) && bad != "" {
			t.Fatalf("Email(%q) leaked input: %q", bad, got)
		}
	}
	if got, want := Card("4111 1111 1111 1111"), "**** **** **** 1111"; got != want {
		t.Fatalf("Card() = %q, want %q", got, want)
	}
	if got := Card("12"); got != "[redacted-pii]" {
		t.Fatalf("Card(short) = %q", got)
	}
}

func TestSecretPlaceholder(t *testing.T) {
	if got := Secret("anything"); got != Redacted {
		t.Fatalf("Secret() = %q", got)
	}
}

func TestURLPathKeepsOnlyPath(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"https://user:pass@example.com:8443/private?token=secret#frag", "https://example.com:8443/private"},
		{"https://example.com", "https://example.com/"},
		{"http://[2001:db8::1]:8080/a%20b?q=1", "http://[2001:db8::1]:8080/a%20b"},
		{"not a url", "[invalid-url]"},
		{"ftp://example.com/file", "[invalid-url]"},
	}
	for _, tt := range tests {
		got := URLPath(tt.raw)
		if got != tt.want {
			t.Fatalf("URLPath(%q) = %q, want %q", tt.raw, got, tt.want)
		}
		for _, secret := range []string{"user", "pass", "token", "secret", "frag", "q=1"} {
			if strings.Contains(got, secret) {
				t.Fatalf("URLPath leaked %q in %q", secret, got)
			}
		}
	}
}

func TestAdditionalPIIMasking(t *testing.T) {
	if got, want := Phone("+1 (415) 555-0199"), "***-***-99"; got != want {
		t.Fatalf("Phone() = %q, want %q", got, want)
	}
	if got, want := Identifier("123-45-6789"), "***-**-89"; got != want {
		t.Fatalf("Identifier() = %q, want %q", got, want)
	}
	if got, want := Financial("4111 1111 1111 1111"), "**** **** **** 1111"; got != want {
		t.Fatalf("Financial() = %q, want %q", got, want)
	}
	for _, bad := range []string{"", "x"} {
		if got := Phone(bad); got != "[redacted-pii]" {
			t.Fatalf("Phone(%q) = %q", bad, got)
		}
		if got := Identifier(bad); got != "[redacted-pii]" {
			t.Fatalf("Identifier(%q) = %q", bad, got)
		}
	}
	if got := Financial("12"); got != "[redacted-pii]" {
		t.Fatalf("Financial(short) = %q", got)
	}
}

func TestURLQueryKeysOnly(t *testing.T) {
	got := URLQueryKeys("https://example.com/?b=2&a=SECRET")
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("URLQueryKeys() = %v", got)
	}
}
