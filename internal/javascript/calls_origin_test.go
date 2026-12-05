package javascript

import (
	"reflect"
	"strings"
	"testing"
)

func TestCallOriginEvidence(t *testing.T) {
	tests := []struct {
		name       string
		source     string
		kind       string
		pattern    string
		host       string
		scheme     string
		queryNames []string
		partial    bool
	}{
		{
			name:       "absolute URL",
			source:     `fetch("https://api.example.com/users?page=2&sort=name");`,
			kind:       CallKindFetch,
			pattern:    "/users",
			host:       "api.example.com",
			scheme:     "https",
			queryNames: []string{"page", "sort"},
		},
		{
			name:       "protocol relative",
			source:     `fetch("//cdn.example.net/y?token=SECRET");`,
			kind:       CallKindFetch,
			pattern:    "/y",
			host:       "cdn.example.net",
			queryNames: []string{"token"},
		},
		{
			name:    "userinfo stripped",
			source:  `fetch("https://user:pass@api.example.com/private");`,
			kind:    CallKindFetch,
			pattern: "/private",
			host:    "api.example.com",
			scheme:  "https",
		},
		{
			name:       "relative unchanged",
			source:     `fetch("/api/users?q=1");`,
			kind:       CallKindFetch,
			pattern:    "/api/users",
			queryNames: []string{"q"},
		},
		{
			name:    "template with host",
			source:  "fetch(`https://api.example.com/users/${id}`);",
			kind:    CallKindFetch,
			pattern: "/users/{id}",
			host:    "api.example.com",
			scheme:  "https",
			partial: true,
		},
		{
			name:    "absolute websocket",
			source:  `new WebSocket("wss://ws.example.com/socket");`,
			kind:    CallKindWebSocket,
			pattern: "/socket",
			host:    "ws.example.com",
			scheme:  "wss",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := AnalyzeSource(tt.source)
			call := findCall(report.Calls, tt.kind, tt.pattern)
			if call == nil {
				t.Fatalf("call %s %q missing: %+v", tt.kind, tt.pattern, report.Calls)
			}
			if call.Host != tt.host {
				t.Fatalf("Host = %q, want %q", call.Host, tt.host)
			}
			if call.Scheme != tt.scheme {
				t.Fatalf("Scheme = %q, want %q", call.Scheme, tt.scheme)
			}
			if call.Partial != tt.partial {
				t.Fatalf("Partial = %v, want %v", call.Partial, tt.partial)
			}
			if !reflect.DeepEqual(call.QueryParameterNames, tt.queryNames) {
				t.Fatalf("QueryParameterNames = %v, want %v", call.QueryParameterNames, tt.queryNames)
			}
			if strings.Contains(call.Host, "user") || strings.Contains(call.Host, "pass") {
				t.Fatalf("userinfo leaked into Host: %q", call.Host)
			}
		})
	}
}
