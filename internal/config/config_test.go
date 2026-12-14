package config

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
)

func validConfig() Config {
	cfg := Default()
	cfg.Target = "https://example.com/"
	return cfg
}

func TestDefaultConfig(t *testing.T) {
	cfg := Default()
	if cfg.Mode != core.ModePassive {
		t.Fatalf("default mode = %q, want passive", cfg.Mode)
	}
	if cfg.Depth != 2 || cfg.Threads != 10 || cfg.Timeout != 10*time.Second || cfg.Rate != 5 || cfg.MaxPages != 500 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if Contains(cfg.Vulnerabilities, VulIAC) {
		t.Fatal("default modules must not include iac")
	}
	if len(cfg.Vulnerabilities) != 5 {
		t.Fatalf("default modules = %v", cfg.Vulnerabilities)
	}
}

func TestParseVulnerabilities(t *testing.T) {
	tests := []struct {
		raw     string
		want    []Vulnerability
		wantErr bool
	}{
		{raw: "xss", want: []Vulnerability{VulXSS}},
		{raw: "PII, xss", want: []Vulnerability{VulXSS, VulPII}},
		{raw: "all", want: AllVulnerabilities()},
		{raw: "all,xss", want: AllVulnerabilities()},
		{raw: "", wantErr: true},
		{raw: "xss,", wantErr: true},
		{raw: "bogus", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got, err := ParseVulnerabilities(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseVulnerabilities() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ParseVulnerabilities() = %v, want %v", got, tt.want)
			}
		})
	}
	if _, err := NormalizeVulnerabilities([]string{"xss", "xss"}); err != nil {
		t.Fatalf("NormalizeVulnerabilities should deduplicate: %v", err)
	}
}

func TestConfigValidate(t *testing.T) {
	valid := validConfig()
	if err := valid.Normalize(); err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "no target", mutate: func(c *Config) { c.Target = "" }},
		{name: "credentials", mutate: func(c *Config) { c.Target = "https://user:secret@example.com/" }},
		{name: "bad mode", mutate: func(c *Config) { c.Mode = core.Mode("loud") }},
		{name: "active without scope", mutate: func(c *Config) { c.Mode = core.ModeActive }},
		{name: "depth low", mutate: func(c *Config) { c.Depth = -1 }},
		{name: "depth high", mutate: func(c *Config) { c.Depth = 11 }},
		{name: "threads zero", mutate: func(c *Config) { c.Threads = 0 }},
		{name: "threads high", mutate: func(c *Config) { c.Threads = 51 }},
		{name: "timeout low", mutate: func(c *Config) { c.Timeout = time.Millisecond }},
		{name: "timeout high", mutate: func(c *Config) { c.Timeout = time.Hour }},
		{name: "rate zero", mutate: func(c *Config) { c.Rate = 0 }},
		{name: "rate nan", mutate: func(c *Config) { c.Rate = math.NaN() }},
		{name: "max pages zero", mutate: func(c *Config) { c.MaxPages = 0 }},
		{name: "bad log level", mutate: func(c *Config) { c.LogLevel = "trace" }},
		{name: "bad output extension", mutate: func(c *Config) { c.OutputPath = "report.pdf" }},
		{name: "proxy credentials", mutate: func(c *Config) { c.Proxy = "http://user:secret@proxy.example:8080" }},
		{name: "proxy bad scheme", mutate: func(c *Config) { c.Proxy = "socks5://proxy.example:1080" }},
		{name: "proxy bad port", mutate: func(c *Config) { c.Proxy = "http://proxy.example:99999" }},
		{name: "exclude bad glob", mutate: func(c *Config) { c.Exclude = []string{"["} }},
		{name: "exclude bad regex", mutate: func(c *Config) { c.Exclude = []string{"re:("} }},
		{name: "exclude empty regex", mutate: func(c *Config) { c.Exclude = []string{"re:"} }},
		{name: "iac missing auth", mutate: func(c *Config) { c.Vulnerabilities = []Vulnerability{VulIAC} }},
		{name: "only one auth", mutate: func(c *Config) { c.AuthA = "/tmp/a.json" }},
		{name: "duplicate module", mutate: func(c *Config) { c.Vulnerabilities = []Vulnerability{VulXSS, VulXSS} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clone := valid
			clone.Vulnerabilities = append([]Vulnerability(nil), valid.Vulnerabilities...)
			clone.Exclude = append([]string(nil), valid.Exclude...)
			tt.mutate(&clone)
			if err := clone.Validate(); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}

	for _, path := range []string{"report.txt", "REPORT.TXT"} {
		txt := valid
		txt.OutputPath = path
		if err := txt.Validate(); err != nil {
			t.Fatalf("valid TXT output path %q rejected: %v", path, err)
		}
	}

	active := valid
	active.Mode = core.ModeActive
	active.ScopePath = "/tmp/scope.json"
	if err := active.Validate(); err != nil {
		t.Fatalf("active config with scope rejected: %v", err)
	}
	iac := valid
	iac.Vulnerabilities = []Vulnerability{VulIAC}
	iac.AuthA = "/tmp/a.json"
	iac.AuthB = "/tmp/b.json"
	if err := iac.Validate(); err != nil {
		t.Fatalf("iac config with auth profiles rejected: %v", err)
	}
}

func TestConfigErrorsDoNotLeakSecrets(t *testing.T) {
	cfg := validConfig()
	cfg.Target = "https://user:SUPER_SECRET@example.com/"
	cfg.Normalize()
	err := cfg.Validate()
	if err == nil || strings.Contains(err.Error(), "SUPER_SECRET") {
		t.Fatalf("config error leaked or accepted secret: %v", err)
	}
	cfg = validConfig()
	cfg.Proxy = "http://user:PROXY_SECRET@proxy.example:8080"
	err = cfg.Validate()
	if err == nil || strings.Contains(err.Error(), "PROXY_SECRET") {
		t.Fatalf("proxy error leaked or accepted secret: %v", err)
	}
}

func TestValidateExcludePatterns(t *testing.T) {
	for _, patterns := range [][]string{
		{"*.js"},
		{"re:^/admin"},
		{"/private/*"},
	} {
		if err := ValidateExcludePatterns(patterns); err != nil {
			t.Fatalf("%v rejected: %v", patterns, err)
		}
	}
}

func TestResolvePrecedence(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	writeFile(t, configPath, `{"depth":3}`)

	lookup := envMap(map[string]string{"ENDEYE_DEPTH": "4"})
	flags := Flags{
		Config: configPath,
		URL:    "https://example.com/",
		Depth:  5,
		Changed: map[string]bool{
			"config": true,
			"url":    true,
			"depth":  true,
		},
	}
	cfg, err := Resolve(flags, lookup)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if cfg.Depth != 5 {
		t.Fatalf("flag did not win: depth = %d", cfg.Depth)
	}

	flags = Flags{Config: configPath, URL: "https://example.com/", Changed: map[string]bool{"config": true, "url": true}}
	cfg, err = Resolve(flags, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Depth != 4 {
		t.Fatalf("env did not beat config: depth = %d", cfg.Depth)
	}

	cfg, err = Resolve(Flags{Config: configPath, URL: "https://example.com/", Changed: map[string]bool{"config": true, "url": true}}, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Depth != 3 {
		t.Fatalf("config did not beat default: depth = %d", cfg.Depth)
	}
}

func TestResolveConfigFromEnvironment(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	writeFile(t, configPath, `{"url":"https://env.example/","threads":7}`)
	cfg, err := Resolve(Flags{}, envMap(map[string]string{
		"ENDEYE_CONFIG": configPath,
		"ENDEYE_DEPTH":  "6",
	}))
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if cfg.Target != "https://env.example/" || cfg.Depth != 6 || cfg.Threads != 7 {
		t.Fatalf("unexpected resolved config: %+v", cfg)
	}
}

func TestResolveActiveRequiresExplicitFlag(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	writeFile(t, configPath, `{"url":"https://example.com/","mode":"active","scope":"/tmp/scope.json"}`)
	_, err := Resolve(Flags{Config: configPath, Changed: map[string]bool{"config": true}}, envMap(nil))
	if err == nil {
		t.Fatal("config-only active mode accepted")
	}
	cfg, err := Resolve(Flags{
		Config:  configPath,
		Active:  true,
		Changed: map[string]bool{"config": true, "active": true},
	}, envMap(nil))
	if err != nil {
		t.Fatalf("explicit --active rejected: %v", err)
	}
	if cfg.Mode != core.ModeActive {
		t.Fatalf("mode = %q", cfg.Mode)
	}

	_, err = Resolve(Flags{
		URL:     "https://example.com/",
		Active:  true,
		Changed: map[string]bool{"url": true, "active": true},
	}, envMap(nil))
	if err == nil {
		t.Fatal("active without scope accepted")
	}
}

func TestResolveModePrecedence(t *testing.T) {
	lookup := envMap(map[string]string{"ENDEYE_MODE": "active"})
	_, err := Resolve(Flags{URL: "https://example.com/", Changed: map[string]bool{"url": true}}, lookup)
	if err == nil {
		t.Fatal("env active without explicit --active accepted")
	}
	cfg, err := Resolve(Flags{
		URL:     "https://example.com/",
		Passive: true,
		Changed: map[string]bool{"url": true, "passive": true},
	}, lookup)
	if err != nil {
		t.Fatalf("explicit passive rejected: %v", err)
	}
	if cfg.Mode != core.ModePassive {
		t.Fatalf("mode = %q", cfg.Mode)
	}
	_, err = Resolve(Flags{
		URL:     "https://example.com/",
		Active:  true,
		Passive: true,
		Changed: map[string]bool{"url": true, "active": true, "passive": true},
	}, envMap(nil))
	if err == nil {
		t.Fatal("both mode flags accepted")
	}
}

func TestResolveIACRequiresAuth(t *testing.T) {
	_, err := Resolve(Flags{
		URL:           "https://example.com/",
		Vulnerability: "all",
		Changed:       map[string]bool{"url": true, "vulnerability": true},
	}, envMap(nil))
	if err == nil {
		t.Fatal("iac without auth profiles accepted")
	}
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	b := filepath.Join(dir, "b.json")
	writeFile(t, a, `{}`)
	writeFile(t, b, `{}`)
	cfg, err := Resolve(Flags{
		URL:           "https://example.com/",
		Vulnerability: "iac",
		AuthA:         a,
		AuthB:         b,
		Changed:       map[string]bool{"url": true, "vulnerability": true, "auth-a": true, "auth-b": true},
	}, envMap(nil))
	if err != nil {
		t.Fatalf("iac with auth rejected: %v", err)
	}
	if len(cfg.Vulnerabilities) != 1 || cfg.Vulnerabilities[0] != VulIAC {
		t.Fatalf("modules = %v", cfg.Vulnerabilities)
	}
}

func TestResolveEnvironmentErrorsDoNotLeakValues(t *testing.T) {
	lookup := envMap(map[string]string{"ENDEYE_DEPTH": "SECRET_VALUE"})
	_, err := Resolve(Flags{URL: "https://example.com/", Changed: map[string]bool{"url": true}}, lookup)
	if err == nil || strings.Contains(err.Error(), "SECRET_VALUE") {
		t.Fatalf("env error = %v", err)
	}
	lookup = envMap(map[string]string{"ENDEYE_MODE": "SECRET_VALUE"})
	_, err = Resolve(Flags{URL: "https://example.com/", Changed: map[string]bool{"url": true}}, lookup)
	if err == nil || strings.Contains(err.Error(), "SECRET_VALUE") {
		t.Fatalf("mode error = %v", err)
	}
}

func TestLoadFileStrict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	writeFile(t, path, `{"url":"https://example.com/","unknown":true}`)
	if _, err := loadFile(path); err == nil {
		t.Fatal("unknown config field accepted")
	}
	writeFile(t, path, `{"url":"https://example.com/"} {}`)
	if _, err := loadFile(path); err == nil {
		t.Fatal("trailing config object accepted")
	}
	writeFile(t, path, `{"url":"https://example.com/","timeout":"250ms","exclude":["*.js"]}`)
	values, err := loadFile(path)
	if err != nil {
		t.Fatalf("loadFile() error = %v", err)
	}
	if values.Timeout == nil || *values.Timeout != "250ms" || values.Exclude == nil || len(*values.Exclude) != 1 {
		t.Fatalf("unexpected file values: %+v", values)
	}
}

func TestResolveFileFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	writeFile(t, path, `{
		"url":"https://example.com/",
		"vulnerability":["pii","xss"],
		"output":"report.JSON",
		"depth":4,
		"threads":8,
		"timeout":"2s",
		"rate":2.5,
		"include_subdomains":true,
		"exclude":["*.png","re:^/admin"],
		"no_color":true,
		"max_pages":42,
		"log_level":"debug"
	}`)
	cfg, err := Resolve(Flags{Config: path, Changed: map[string]bool{"config": true}}, envMap(nil))
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if cfg.Depth != 4 || cfg.Threads != 8 || cfg.Timeout != 2*time.Second || cfg.Rate != 2.5 ||
		!cfg.IncludeSubdomains || !cfg.NoColor || cfg.MaxPages != 42 || cfg.LogLevel != LogDebug {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.Vulnerabilities, []Vulnerability{VulXSS, VulPII}) {
		t.Fatalf("modules = %v", cfg.Vulnerabilities)
	}
	if len(cfg.Exclude) != 2 {
		t.Fatalf("exclude = %v", cfg.Exclude)
	}
}

func TestNormalizeTarget(t *testing.T) {
	cfg := validConfig()
	cfg.Target = "HTTPS://Example.com:443/path#fragment"
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}
	if cfg.Target != "https://example.com/path" {
		t.Fatalf("target = %q", cfg.Target)
	}
}

func TestConfigFileOpenError(t *testing.T) {
	_, err := Resolve(Flags{
		Config:  filepath.Join(t.TempDir(), "missing.json"),
		Changed: map[string]bool{"config": true},
	}, envMap(nil))
	if err == nil {
		t.Fatal("missing config file accepted")
	}
	if errors.Is(err, os.ErrNotExist) == false {
		t.Fatalf("error does not wrap os.ErrNotExist: %v", err)
	}
}

func envMap(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
