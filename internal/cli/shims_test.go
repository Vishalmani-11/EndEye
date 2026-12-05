package cli

import (
	"reflect"
	"testing"
)

func TestRewriteLegacyVul(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "exact flag",
			in:   []string{"-u", "https://example.com", "-vul", "xss,pii"},
			want: []string{"-u", "https://example.com", "--vulnerability", "xss,pii"},
		},
		{
			name: "equals form",
			in:   []string{"-vul=pii"},
			want: []string{"--vulnerability=pii"},
		},
		{
			name: "does not rewrite prefix",
			in:   []string{"-vulx"},
			want: []string{"-vulx"},
		},
		{
			name: "stops at terminator",
			in:   []string{"--", "-vul", "xss"},
			want: []string{"--", "-vul", "xss"},
		},
		{
			name: "preserves following args",
			in:   []string{"--no-color", "--", "-vul", "xss"},
			want: []string{"--no-color", "--", "-vul", "xss"},
		},
		{
			name: "does not rewrite another flag value",
			in:   []string{"--scope", "-vul", "-u", "https://example.com"},
			want: []string{"--scope", "-vul", "-u", "https://example.com"},
		},
		{
			name: "does not rewrite equals value of another flag",
			in:   []string{"--exclude", "-vul=pattern"},
			want: []string{"--exclude", "-vul=pattern"},
		},
		{
			name: "does not rewrite negative numeric value",
			in:   []string{"--depth", "-1", "-vul", "xss"},
			want: []string{"--depth", "-1", "--vulnerability", "xss"},
		},
		{
			name: "attached short value does not consume next arg",
			in:   []string{"-d2", "-vul", "xss"},
			want: []string{"-d2", "--vulnerability", "xss"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rewriteLegacyVul(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("rewriteLegacyVul() = %v, want %v", got, tt.want)
			}
		})
	}
}
