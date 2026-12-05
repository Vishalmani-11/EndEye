package endpoint

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "canonicalizes scheme host and default port", raw: "HTTPS://Example.COM:443/a/../b?x=1#frag", want: "https://example.com/a/../b?x=1"},
		{name: "adds root path", raw: "http://example.com", want: "http://example.com/"},
		{name: "strips default http port", raw: "http://example.com:80/", want: "http://example.com/"},
		{name: "keeps non-default port", raw: "https://example.com:8443/", want: "https://example.com:8443/"},
		{name: "canonicalizes ipv6", raw: "http://[0:0:0:0:0:0:0:1]:80/", want: "http://[::1]/"},
		{name: "strips trailing host dot", raw: "https://example.com./a", want: "https://example.com/a"},
		{name: "preserves query", raw: "https://example.com/?a=1&b=2", want: "https://example.com/?a=1&b=2"},
		{name: "preserves encoded path", raw: "https://example.com/a%2Fb", want: "https://example.com/a%2Fb"},
		{name: "rejects userinfo", raw: "https://user:supersecret@example.com/", wantErr: true},
		{name: "rejects non-http scheme", raw: "ftp://example.com/", wantErr: true},
		{name: "rejects relative", raw: "/just/a/path", wantErr: true},
		{name: "rejects opaque", raw: "http:example.com", wantErr: true},
		{name: "rejects decimal ip", raw: "http://2130706433/", wantErr: true},
		{name: "rejects short ip", raw: "http://127.1/", wantErr: true},
		{name: "rejects octal ip", raw: "http://0177.0.0.1/", wantErr: true},
		{name: "rejects hex ip", raw: "http://0x7f000001/", wantErr: true},
		{name: "rejects upper hex ip", raw: "http://0X7F000001/", wantErr: true},
		{name: "rejects whitespace", raw: "http://example.com/a b", wantErr: true},
		{name: "rejects backslash", raw: `http://example.com\@evil.com/`, wantErr: true},
		{name: "rejects empty port", raw: "http://example.com:/", wantErr: true},
		{name: "rejects port zero", raw: "http://example.com:0/", wantErr: true},
		{name: "rejects oversized port", raw: "http://example.com:65536/", wantErr: true},
		{name: "rejects underscore host", raw: "http://bad_host.example.com/", wantErr: true},
		{name: "rejects idn", raw: "http://bücher.example/", wantErr: true},
		{name: "rejects empty host", raw: "http:///path", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeURL(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("NormalizeURL() error = nil, want error")
				}
				if !errors.Is(err, ErrInvalidURL) {
					t.Fatalf("NormalizeURL() error = %v, want ErrInvalidURL", err)
				}
				if strings.Contains(err.Error(), tt.raw) && strings.Contains(tt.raw, "supersecret") {
					t.Fatal("error leaked the raw URL")
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeURL() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("NormalizeURL() = %q, want %q", got, tt.want)
			}
			again, err := NormalizeURL(got)
			if err != nil {
				t.Fatalf("NormalizeURL(normalized) error = %v", err)
			}
			if again != got {
				t.Fatalf("not idempotent: %q then %q", got, again)
			}
		})
	}
}

func TestNormalizeURLNeverLeaksInput(t *testing.T) {
	const secret = "SUPER_SECRET_VALUE"
	_, err := NormalizeURL("https://user:" + secret + "@example.com/path?token=" + secret)
	if err == nil {
		t.Fatal("expected credentials to be rejected")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("error leaked secret")
	}
}

func FuzzNormalizeURL(f *testing.F) {
	seeds := []string{
		"https://example.com/a?b=1#frag",
		"http://[::1]:8080/",
		"https://example.com/a%2Fb",
		"http://2130706433/",
		"https://user:pass@example.com/",
		"",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := NormalizeURL(raw)
		if err != nil {
			return
		}
		again, err := NormalizeURL(got)
		if err != nil {
			t.Fatalf("normalized URL rejected: %v", err)
		}
		if again != got {
			t.Fatalf("not idempotent: %q then %q", got, again)
		}
		if strings.Contains(got, "#") {
			t.Fatalf("fragment survived normalization: %q", got)
		}
	})
}
