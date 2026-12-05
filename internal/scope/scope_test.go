package scope

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testProfile(targets ...string) Profile {
	return Profile{
		Name:                   "unit-test",
		Authorized:             true,
		AuthorizationReference: "ENG-1234",
		Targets:                targets,
	}
}

func mustManager(t *testing.T, profile Profile, initial string, includeSubdomains bool) *Manager {
	t.Helper()
	m, err := NewManager(profile, initial, includeSubdomains)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	return m
}

func TestScopeMatching(t *testing.T) {
	profile := testProfile(
		"https://example.com",
		"*.example.org",
		"https://api.example.net/app",
	)
	m := mustManager(t, profile, "https://example.com/", false)
	tests := []struct {
		name string
		url  string
		ok   bool
	}{
		{name: "exact", url: "https://example.com/path?q=1", ok: true},
		{name: "wrong scheme", url: "http://example.com/path", ok: false},
		{name: "wrong port", url: "https://example.com:8443/path", ok: false},
		{name: "subdomain not included", url: "https://www.example.com/path", ok: false},
		{name: "wildcard child", url: "https://a.example.org/path", ok: true},
		{name: "wildcard apex", url: "https://example.org/path", ok: false},
		{name: "path prefix", url: "https://api.example.net/app/thing", ok: true},
		{name: "path prefix boundary", url: "https://api.example.net/application", ok: false},
		{name: "dot segment escape", url: "https://api.example.net/app/../admin", ok: false},
		{name: "encoded dot segment escape", url: "https://api.example.net/app/%2e%2e/admin", ok: false},
		{name: "double encoded dot segment escape", url: "https://api.example.net/app/%252e%252e/admin", ok: false},
		{name: "double encoded slash escape", url: "https://api.example.net/app%252f..%252fadmin", ok: false},
		{name: "matrix parameter escape", url: "https://api.example.net/app/..;/admin", ok: false},
		{name: "other host", url: "https://evil.example/", ok: false},
		{name: "credentials rejected", url: "https://user:secret@example.com/", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := m.CheckURL(tt.url)
			if tt.ok && err != nil {
				t.Fatalf("CheckURL() error = %v", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("CheckURL() accepted out-of-scope URL")
			}
		})
	}
}

func TestHostWideTargetAcceptsAmbiguousEncoding(t *testing.T) {
	// Without a path prefix the scope covers the whole host, so an encoded
	// path cannot escape it.
	m := mustManager(t, testProfile("https://example.com"), "https://example.com/", false)
	if err := m.CheckURL("https://example.com/%252e%252e/admin"); err != nil {
		t.Fatalf("host-wide target rejected encoded path: %v", err)
	}
}

func TestIncludeSubdomains(t *testing.T) {
	profile := testProfile("https://example.com")
	m := mustManager(t, profile, "https://example.com/", true)
	if err := m.CheckURL("https://deep.sub.example.com/"); err != nil {
		t.Fatalf("subdomain rejected: %v", err)
	}
	if err := m.CheckURL("https://notexample.com/"); err == nil {
		t.Fatal("suffix-confusion host accepted")
	}
}

func TestBareHostTargetAllowsAnySchemeAndPort(t *testing.T) {
	profile := testProfile("example.com")
	m := mustManager(t, profile, "http://example.com:8080/", false)
	if err := m.CheckURL("https://example.com:9443/"); err != nil {
		t.Fatalf("bare host target rejected alternate port/scheme: %v", err)
	}
}

func TestInitialTargetMustBeInScope(t *testing.T) {
	profile := testProfile("https://example.com")
	if _, err := NewManager(profile, "https://evil.example/", false); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("NewManager() error = %v, want ErrOutOfScope", err)
	}
}

func TestHardRuleSSRFBlocksInternalAddresses(t *testing.T) {
	profile := testProfile("example.com")
	m := mustManager(t, profile, "https://example.com/", false)
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.1.1",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"192.0.2.1",
		"198.18.0.1",
		"::1",
		"fe80::1",
		"fc00::1",
		"fec0::1",
		"2001:db8::1",
		"::ffff:127.0.0.1",
		"169.254.169.254",
		"fd00:ec2::254",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := m.ValidateAddr(addr); err == nil {
			t.Fatalf("ValidateAddr(%s) allowed internal/reserved address", raw)
		}
	}
	if err := m.ValidateAddr(netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Fatalf("public address rejected: %v", err)
	}
	if err := m.ValidateAddr(netip.MustParseAddr("2606:4700:4700::1111")); err != nil {
		t.Fatalf("public IPv6 rejected: %v", err)
	}
}

func TestLabModeAndMetadataPolicy(t *testing.T) {
	profile := testProfile("http://127.0.0.1:8080")
	profile.LabMode = true
	m := mustManager(t, profile, "http://127.0.0.1:8080/", false)
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "169.254.1.1", "100.64.0.1", "::1", "fe80::1", "fc00::1", "fec0::1"} {
		if err := m.ValidateAddr(netip.MustParseAddr(raw)); err != nil {
			t.Fatalf("lab mode rejected %s: %v", raw, err)
		}
	}
	if err := m.ValidateAddr(netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Fatal("lab mode allowed documentation address")
	}
	if err := m.ValidateAddr(netip.MustParseAddr("169.254.169.254")); err == nil {
		t.Fatal("lab mode allowed metadata without allow_metadata")
	}

	metadataProfile := testProfile("http://169.254.169.254")
	metadataProfile.LabMode = true
	metadataProfile.AllowMetadata = true
	metadataManager := mustManager(t, metadataProfile, "http://169.254.169.254/", false)
	if err := metadataManager.ValidateAddr(netip.MustParseAddr("169.254.169.254")); err != nil {
		t.Fatalf("explicit metadata allowance rejected: %v", err)
	}
	if err := metadataManager.ValidateAddr(netip.MustParseAddr("fd00:ec2::254")); err != nil {
		t.Fatalf("explicit IPv6 metadata allowance rejected: %v", err)
	}
}

func TestLabModeRequiredForPrivateLiteral(t *testing.T) {
	profile := testProfile("http://127.0.0.1:8080")
	if _, err := NewManager(profile, "http://127.0.0.1:8080/", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("NewManager() error = %v, want ErrBlockedAddress", err)
	}
}

func TestMetadataHostnameRequiresExplicitAllowance(t *testing.T) {
	profile := testProfile("http://metadata.google.internal")
	profile.LabMode = true
	if _, err := NewManager(profile, "http://metadata.google.internal/", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("metadata hostname error = %v, want ErrBlockedAddress", err)
	}
	profile.AllowMetadata = true
	if _, err := NewManager(profile, "http://metadata.google.internal/", false); err != nil {
		t.Fatalf("explicit metadata hostname allowance rejected: %v", err)
	}
}

func TestHostnamePolicyWithoutDNS(t *testing.T) {
	profile := testProfile("does-not-resolve.invalid")
	m := mustManager(t, profile, "https://does-not-resolve.invalid/", false)
	if err := m.CheckURL("https://does-not-resolve.invalid/path"); err != nil {
		t.Fatalf("public-looking hostname was resolved or rejected: %v", err)
	}

	for _, target := range []string{"http://localhost:3000", "http://app.internal", "http://intranet"} {
		p := testProfile(target)
		if _, err := NewManager(p, target+"/", false); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("target %q error = %v, want ErrBlockedAddress", target, err)
		}
		p.LabMode = true
		if _, err := NewManager(p, target+"/", false); err != nil {
			t.Fatalf("lab target %q rejected: %v", target, err)
		}
	}
}

func TestCIDRTargetRequiresLabForPrivate(t *testing.T) {
	profile := testProfile("10.0.0.0/8")
	if _, err := NewManager(profile, "http://10.1.2.3/", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("private CIDR without lab error = %v", err)
	}
	profile.LabMode = true
	m := mustManager(t, profile, "http://10.1.2.3/", false)
	if err := m.CheckURL("http://10.9.8.7/"); err != nil {
		t.Fatalf("in-CIDR address rejected: %v", err)
	}
	if err := m.CheckURL("http://11.0.0.1/"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-CIDR error = %v, want ErrOutOfScope", err)
	}
}

func TestImplicitManager(t *testing.T) {
	m, err := NewImplicitManager("https://example.com/app", false)
	if err != nil {
		t.Fatalf("NewImplicitManager() error = %v", err)
	}
	if m.ActiveAllowed() {
		t.Fatal("implicit scope allowed active validation")
	}
	if err := m.CheckURL("https://example.com/other"); err != nil {
		t.Fatalf("same-host path rejected: %v", err)
	}
	if err := m.CheckURL("http://example.com/other"); err == nil {
		t.Fatal("implicit scope allowed scheme change")
	}
	if err := m.CheckURL("https://sub.example.com/"); err == nil {
		t.Fatal("implicit scope allowed subdomain without flag")
	}
	m, err = NewImplicitManager("https://example.com/app", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.CheckURL("https://sub.example.com/"); err != nil {
		t.Fatalf("implicit include-subdomains rejected child: %v", err)
	}
	if _, err := NewImplicitManager("http://localhost:3000/", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("implicit localhost error = %v, want ErrBlockedAddress", err)
	}
}

func TestActiveAllowed(t *testing.T) {
	profile := testProfile("https://example.com")
	profile.AllowActive = true
	m := mustManager(t, profile, "https://example.com/", false)
	if !m.ActiveAllowed() {
		t.Fatal("explicit allow_active not reflected")
	}
	profile.AllowActive = false
	m = mustManager(t, profile, "https://example.com/", false)
	if m.ActiveAllowed() {
		t.Fatal("active allowed without allow_active")
	}
}

func TestProfileValidation(t *testing.T) {
	valid := testProfile("https://example.com")
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*Profile)
	}{
		{name: "no name", mutate: func(p *Profile) { p.Name = "" }},
		{name: "not authorized", mutate: func(p *Profile) { p.Authorized = false }},
		{name: "no auth reference", mutate: func(p *Profile) { p.AuthorizationReference = "" }},
		{name: "no targets", mutate: func(p *Profile) { p.Targets = nil }},
		{name: "metadata without lab", mutate: func(p *Profile) { p.AllowMetadata = true }},
		{name: "bad target", mutate: func(p *Profile) { p.Targets = []string{"https://user:pass@example.com"} }},
		{name: "target query", mutate: func(p *Profile) { p.Targets = []string{"https://example.com/?q=1"} }},
		{name: "bad redirect target", mutate: func(p *Profile) { p.ApprovedRedirectTarget = "not a url" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clone := valid
			clone.Targets = append([]string(nil), valid.Targets...)
			tt.mutate(&clone)
			if err := clone.Validate(); err == nil {
				t.Fatal("invalid profile accepted")
			}
		})
	}
}

func TestParseScopeStrict(t *testing.T) {
	validJSON := `{
		"name":"test",
		"authorized":true,
		"authorization_reference":"ENG-1",
		"allow_active":false,
		"lab_mode":false,
		"allow_metadata":false,
		"targets":["https://example.com"]
	}`
	if _, err := Parse([]byte(validJSON)); err != nil {
		t.Fatalf("Parse(valid) error = %v", err)
	}
	tests := []struct {
		name string
		body string
	}{
		{name: "unknown field", body: `{"name":"x","authorized":true,"authorization_reference":"r","targets":["https://example.com"],"extra":1}`},
		{name: "trailing object", body: validJSON + `{}`},
		{name: "empty", body: ``},
		{name: "wrong type", body: `{"name":"x","authorized":"yes"}`},
		{name: "null", body: `null`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse([]byte(tt.body)); err == nil {
				t.Fatal("invalid scope JSON accepted")
			}
		})
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scope.json")
	body := `{"name":"test","authorized":true,"authorization_reference":"ENG-1","targets":["https://example.com"]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err != nil {
		t.Fatalf("LoadFile() error = %v", err)
	}
	if _, err := LoadFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("missing scope file accepted")
	}
}

func TestScopeErrorsDoNotLeakTargets(t *testing.T) {
	const secret = "SUPER_SECRET_VALUE"
	profile := testProfile("https://example.com")
	m := mustManager(t, profile, "https://example.com/", false)
	err := m.CheckURL("https://" + secret + ".invalid/path?token=" + secret)
	if err == nil {
		t.Fatal("expected out-of-scope error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("scope error leaked URL")
	}
}

func FuzzScopeParse(f *testing.F) {
	f.Add([]byte(`{"name":"x","authorized":true,"authorization_reference":"r","targets":["https://example.com"]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(`{"targets":["*.example.com"]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		profile, err := Parse(data)
		if err != nil {
			return
		}
		if err := profile.Validate(); err != nil {
			t.Fatalf("Parse returned invalid profile: %v", err)
		}
	})
}
