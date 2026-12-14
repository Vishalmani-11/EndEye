package misconfig

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

var misconfigNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

type misconfigClock struct{ now time.Time }

func (c misconfigClock) Now() time.Time { return c.now }

func misconfigInput(observations ...observation.Response) core.ScanInput {
	return core.ScanInput{
		Observations: observations,
		Clock:        misconfigClock{now: misconfigNow},
	}
}

func misconfigResponse(rawURL, body string) observation.Response {
	return observation.Response{
		URL:         rawURL,
		Method:      endpoint.MethodGET,
		StatusCode:  200,
		ContentType: "text/html; charset=utf-8",
		Body:        []byte(body),
	}
}

func secureResponse(rawURL string) observation.Response {
	response := misconfigResponse(rawURL, `<html><body>hello</body></html>`)
	response.ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'self'"
	response.XFrameOptions = "DENY"
	response.XContentTypeOptions = "nosniff"
	response.StrictTransportSecurity = "max-age=31536000"
	return response
}

func findingsByIndicator(items []findings.Finding) map[findings.Indicator]findings.Finding {
	out := make(map[findings.Indicator]findings.Finding, len(items))
	for _, finding := range items {
		out[findings.Indicator(finding.Evidence.Details["finding_type"])] = finding
	}
	return out
}

func analyze(t *testing.T, in core.ScanInput) []findings.Finding {
	t.Helper()
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	return found
}

func TestSecurityHeaderChecks(t *testing.T) {
	headerIndicators := []findings.Indicator{
		findings.MisconfigCSPMissing,
		findings.MisconfigXFrameOptionsMissing,
		findings.MisconfigXContentTypeMissing,
		findings.MisconfigHSTSMissing,
		findings.MisconfigHSTSWeak,
	}
	tests := []struct {
		name   string
		mutate func(*observation.Response)
		want   map[findings.Indicator]bool
	}{
		{
			name:   "all present",
			mutate: func(*observation.Response) {},
		},
		{
			name:   "csp missing",
			mutate: func(obs *observation.Response) { obs.ContentSecurityPolicy = "" },
			want:   map[findings.Indicator]bool{findings.MisconfigCSPMissing: true},
		},
		{
			name: "xfo missing but csp frame ancestors present",
			mutate: func(obs *observation.Response) {
				obs.XFrameOptions = ""
				obs.ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'self'"
			},
		},
		{
			name: "xfo and frame ancestors missing",
			mutate: func(obs *observation.Response) {
				obs.XFrameOptions = ""
				obs.ContentSecurityPolicy = "default-src 'self'"
			},
			want: map[findings.Indicator]bool{findings.MisconfigXFrameOptionsMissing: true},
		},
		{
			name:   "x content type missing",
			mutate: func(obs *observation.Response) { obs.XContentTypeOptions = "" },
			want:   map[findings.Indicator]bool{findings.MisconfigXContentTypeMissing: true},
		},
		{
			name:   "x content type wrong value",
			mutate: func(obs *observation.Response) { obs.XContentTypeOptions = "sniff" },
			want:   map[findings.Indicator]bool{findings.MisconfigXContentTypeMissing: true},
		},
		{
			name:   "hsts missing",
			mutate: func(obs *observation.Response) { obs.StrictTransportSecurity = "" },
			want:   map[findings.Indicator]bool{findings.MisconfigHSTSMissing: true},
		},
		{
			name:   "hsts weak",
			mutate: func(obs *observation.Response) { obs.StrictTransportSecurity = "max-age=15767999" },
			want:   map[findings.Indicator]bool{findings.MisconfigHSTSWeak: true},
		},
		{
			name:   "hsts at threshold",
			mutate: func(obs *observation.Response) { obs.StrictTransportSecurity = "max-age=15768000; includeSubDomains" },
		},
		{
			name:   "hsts without max age",
			mutate: func(obs *observation.Response) { obs.StrictTransportSecurity = "includeSubDomains" },
			want:   map[findings.Indicator]bool{findings.MisconfigHSTSWeak: true},
		},
		{
			name: "http origin skips hsts checks",
			mutate: func(obs *observation.Response) {
				obs.URL = "http://example.test/"
				obs.StrictTransportSecurity = ""
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := secureResponse("https://example.test/")
			tt.mutate(&obs)
			found := analyze(t, misconfigInput(obs))
			byType := findingsByIndicator(found)
			for _, indicator := range headerIndicators {
				_, got := byType[indicator]
				if got != tt.want[indicator] {
					t.Fatalf("%s present = %v, want %v; findings = %+v", indicator, got, tt.want[indicator], found)
				}
			}
		})
	}
}

func TestHSTSWithoutMaxAgeIsReportedAccurately(t *testing.T) {
	obs := secureResponse("https://example.test/")
	obs.StrictTransportSecurity = "includeSubDomains"
	found := analyze(t, misconfigInput(obs))
	finding, ok := findingsByIndicator(found)[findings.MisconfigHSTSWeak]
	if !ok {
		t.Fatalf("weak HSTS finding missing: %+v", found)
	}
	if finding.Evidence.Details["max_age_parsed"] != "false" {
		t.Fatalf("max_age_parsed = %q", finding.Evidence.Details["max_age_parsed"])
	}
	if !strings.Contains(finding.Evidence.Details["observed"], "without a parseable max-age") {
		t.Fatalf("observed = %q", finding.Evidence.Details["observed"])
	}
	if !strings.Contains(finding.Evidence.Details["observed_value"], "includeSubDomains") {
		t.Fatalf("observed_value = %q", finding.Evidence.Details["observed_value"])
	}
}

func TestPermissiveCORS(t *testing.T) {
	tests := []struct {
		name        string
		acao        string
		credentials string
		want        findings.Indicator
		status      findings.Status
		severity    findings.Severity
		confidence  findings.Confidence
	}{
		{
			name:        "wildcard with credentials",
			acao:        "*",
			credentials: "true",
			want:        findings.MisconfigCORSWildcardCredentialed,
			status:      findings.StatusPotential,
			severity:    findings.SeverityMedium,
			confidence:  findings.ConfidenceHigh,
		},
		{
			name:        "wildcard with credentials uppercase",
			acao:        "*",
			credentials: "TRUE",
			want:        findings.MisconfigCORSWildcardCredentialed,
			status:      findings.StatusPotential,
			severity:    findings.SeverityMedium,
			confidence:  findings.ConfidenceHigh,
		},
		{
			name:        "wildcard without credentials",
			acao:        "*",
			credentials: "false",
			want:        findings.MisconfigCORSWildcard,
			status:      findings.StatusDiscovered,
			severity:    findings.SeverityInformational,
			confidence:  findings.ConfidenceHigh,
		},
		{
			name:       "wildcard alone",
			acao:       "*",
			want:       findings.MisconfigCORSWildcard,
			status:     findings.StatusDiscovered,
			severity:   findings.SeverityInformational,
			confidence: findings.ConfidenceHigh,
		},
		{
			name:        "specific origin with credentials",
			acao:        "https://app.example.test",
			credentials: "true",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := secureResponse("https://example.test/")
			obs.AccessControlAllowOrigin = tt.acao
			obs.AccessControlAllowCredentials = tt.credentials
			found := analyze(t, misconfigInput(obs))
			byType := findingsByIndicator(found)
			finding, got := byType[tt.want]
			if tt.want == "" {
				if got {
					t.Fatalf("unexpected CORS finding: %+v", found)
				}
				return
			}
			if !got {
				t.Fatalf("missing %s in %+v", tt.want, found)
			}
			if finding.Status != tt.status || finding.Severity != tt.severity || finding.Confidence != tt.confidence {
				t.Fatalf("scoring = %s/%s/%s, want %s/%s/%s",
					finding.Status, finding.Severity, finding.Confidence, tt.status, tt.severity, tt.confidence)
			}
		})
	}
}

func TestVerboseErrorDisclosure(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		want      bool
		framework string
	}{
		{name: "http 500", status: 500, body: `<html><body>error</body></html>`, want: true},
		{name: "python traceback", status: 200, body: "<html><body>Traceback (most recent call last):\n  File \"/app/secret.py\", line 10\nRuntimeError: SECRET_STACK_TAIL\n</body></html>", want: true, framework: "Python"},
		{name: "php fatal error", status: 200, body: `<html><body>Fatal error: Uncaught Exception in /var/www/index.php:3</body></html>`, want: true, framework: "PHP"},
		{name: "php mysql warning", status: 200, body: `<html><body>Warning: mysql_connect(): Access denied for user</body></html>`, want: true, framework: "PHP/MySQL"},
		{name: "dotnet stack", status: 200, body: `<html><body>at System.Web.HttpApplication.ExecuteStepImpl(IExecutionStep step)</body></html>`, want: true, framework: ".NET"},
		{name: "oracle error", status: 200, body: `<html><body>ORA-01756: quoted string not properly terminated</body></html>`, want: true, framework: "Oracle Database"},
		{name: "aspnet error", status: 200, body: `<html><body>Server Error in '/' Application.</body></html>`, want: true, framework: "ASP.NET"},
		{name: "benign 200", status: 200, body: `<html><body>welcome</body></html>`},
		{name: "benign 404", status: 404, body: `<html><body>not found</body></html>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := secureResponse("https://example.test/error")
			obs.StatusCode = tt.status
			obs.Body = []byte(tt.body)
			found := analyze(t, misconfigInput(obs))
			finding, got := findingsByIndicator(found)[findings.MisconfigVerboseError]
			if got != tt.want {
				t.Fatalf("verbose finding present = %v, want %v; findings = %+v", got, tt.want, found)
			}
			if !tt.want {
				return
			}
			if finding.Status != findings.StatusPotential || finding.Severity != findings.SeverityMedium || finding.Confidence != findings.ConfidenceMedium {
				t.Fatalf("scoring = %s/%s/%s", finding.Status, finding.Severity, finding.Confidence)
			}
			if tt.framework != "" && finding.Evidence.Details["framework"] != tt.framework {
				t.Fatalf("framework = %q, want %q", finding.Evidence.Details["framework"], tt.framework)
			}
			for _, value := range finding.Evidence.Details {
				if strings.Contains(value, "SECRET_STACK_TAIL") {
					t.Fatalf("full stack trace leaked in evidence: %q", value)
				}
			}
		})
	}
}

func TestOutdatedServerBanners(t *testing.T) {
	tests := []struct {
		name      string
		server    string
		poweredBy string
		want      bool
		contains  string
	}{
		{name: "apache 2.2", server: "Apache/2.2.15 (Ubuntu)", want: true, contains: "Apache/2.2.15"},
		{name: "apache 2.4.6", server: "Apache/2.4.6", want: true, contains: "Apache/2.4.6"},
		{name: "apache 2.4.7", server: "Apache/2.4.7"},
		{name: "apache without patch", server: "Apache/2.4"},
		{name: "nginx 1.9", server: "nginx/1.9.9", want: true, contains: "nginx/1.9.9"},
		{name: "nginx 1.10", server: "nginx/1.10.0"},
		{name: "php 5", poweredBy: "PHP/5.6.40", want: true, contains: "PHP/5.6.40"},
		{name: "php 7.2", poweredBy: "PHP/7.2.1", want: true, contains: "PHP/7.2.1"},
		{name: "php 7.3", poweredBy: "PHP/7.3.0"},
		{name: "benign", server: "Caddy", poweredBy: "Express"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := secureResponse("https://example.test/")
			obs.Server = tt.server
			obs.XPoweredBy = tt.poweredBy
			found := analyze(t, misconfigInput(obs))
			finding, got := findingsByIndicator(found)[findings.MisconfigOutdatedBanner]
			if got != tt.want {
				t.Fatalf("banner finding present = %v, want %v; findings = %+v", got, tt.want, found)
			}
			if !tt.want {
				return
			}
			if finding.Status != findings.StatusDiscovered || finding.Severity != findings.SeverityLow || finding.Confidence != findings.ConfidenceHigh {
				t.Fatalf("scoring = %s/%s/%s", finding.Status, finding.Severity, finding.Confidence)
			}
			if !strings.Contains(finding.Evidence.Details["banners"], tt.contains) {
				t.Fatalf("banners = %q, want %q", finding.Evidence.Details["banners"], tt.contains)
			}
			if finding.Evidence.Details["cve_applicability"] != "not checked" {
				t.Fatalf("cve_applicability = %q", finding.Evidence.Details["cve_applicability"])
			}
		})
	}
}

func TestDirectoryListing(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{
			name: "apache title",
			body: `<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1><table><tr><th><a href="?C=N;O=D">Name</a></th></tr></table></body></html>`,
			want: true,
		},
		{
			name: "nginx autoindex",
			body: `<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1><pre><a href="../">../</a></pre></body></html>`,
			want: true,
		},
		{
			name: "heading and parent link",
			body: `<html><body><h1>Index of /files</h1><a href="../">up</a></body></html>`,
			want: true,
		},
		{
			name: "benign blog index",
			body: `<html><head><title>Blog index</title></head><body><h1>Latest posts</h1></body></html>`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := secureResponse("https://example.test/files/")
			obs.Body = []byte(tt.body)
			found := analyze(t, misconfigInput(obs))
			finding, got := findingsByIndicator(found)[findings.MisconfigDirectoryListing]
			if got != tt.want {
				t.Fatalf("directory finding present = %v, want %v; findings = %+v", got, tt.want, found)
			}
			if !tt.want {
				return
			}
			if finding.Status != findings.StatusPotential || finding.Severity != findings.SeverityMedium || finding.Confidence != findings.ConfidenceHigh {
				t.Fatalf("scoring = %s/%s/%s", finding.Status, finding.Severity, finding.Confidence)
			}
			if finding.Evidence.Details["marker"] == "" {
				t.Fatal("marker evidence is empty")
			}
		})
	}
}

func TestTLSChecks(t *testing.T) {
	tests := []struct {
		name     string
		rawURL   string
		tls      *observation.TLSState
		wantCert bool
		wantOld  bool
		expired  bool
	}{
		{
			name:   "certificate expiring in 10 days",
			rawURL: "https://example.test/",
			tls: &observation.TLSState{
				Version:             tls.VersionTLS12,
				CertificatePresent:  true,
				CertificateNotAfter: misconfigNow.Add(10 * 24 * time.Hour),
			},
			wantCert: true,
		},
		{
			name:   "certificate valid for 60 days",
			rawURL: "https://example.test/",
			tls: &observation.TLSState{
				Version:             tls.VersionTLS12,
				CertificatePresent:  true,
				CertificateNotAfter: misconfigNow.Add(60 * 24 * time.Hour),
			},
		},
		{
			name:   "certificate expired yesterday",
			rawURL: "https://example.test/",
			tls: &observation.TLSState{
				Version:             tls.VersionTLS12,
				CertificatePresent:  true,
				CertificateNotAfter: misconfigNow.Add(-24 * time.Hour),
			},
			wantCert: true,
			expired:  true,
		},
		{
			name:   "tls 1.1",
			rawURL: "https://example.test/",
			tls: &observation.TLSState{
				Version:             tls.VersionTLS11,
				CertificatePresent:  true,
				CertificateNotAfter: misconfigNow.Add(60 * 24 * time.Hour),
			},
			wantOld: true,
		},
		{
			name:   "tls 1.2",
			rawURL: "https://example.test/",
			tls: &observation.TLSState{
				Version:             tls.VersionTLS12,
				CertificatePresent:  true,
				CertificateNotAfter: misconfigNow.Add(60 * 24 * time.Hour),
			},
		},
		{
			name:   "tls 1.3",
			rawURL: "https://example.test/",
			tls: &observation.TLSState{
				Version:             tls.VersionTLS13,
				CertificatePresent:  true,
				CertificateNotAfter: misconfigNow.Add(60 * 24 * time.Hour),
			},
		},
		{
			name:   "http origin ignores tls state",
			rawURL: "http://example.test/",
			tls: &observation.TLSState{
				Version:             tls.VersionTLS11,
				CertificatePresent:  true,
				CertificateNotAfter: misconfigNow.Add(-24 * time.Hour),
			},
		},
		{
			name:   "https without tls state",
			rawURL: "https://example.test/",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := secureResponse(tt.rawURL)
			obs.TLS = tt.tls
			found := analyze(t, misconfigInput(obs))
			byType := findingsByIndicator(found)
			cert, gotCert := byType[findings.MisconfigTLSCertExpiring]
			old, gotOld := byType[findings.MisconfigTLSVersionOld]
			if gotCert != tt.wantCert {
				t.Fatalf("certificate finding present = %v, want %v; findings = %+v", gotCert, tt.wantCert, found)
			}
			if gotOld != tt.wantOld {
				t.Fatalf("tls version finding present = %v, want %v; findings = %+v", gotOld, tt.wantOld, found)
			}
			if gotCert {
				if cert.Status != findings.StatusDiscovered || cert.Severity != findings.SeverityMedium || cert.Confidence != findings.ConfidenceHigh {
					t.Fatalf("certificate scoring = %s/%s/%s", cert.Status, cert.Severity, cert.Confidence)
				}
				if tt.expired && !strings.Contains(cert.Evidence.Details["observed"], "expired") {
					t.Fatalf("expired certificate evidence = %q", cert.Evidence.Details["observed"])
				}
			}
			if gotOld {
				if old.Status != findings.StatusDiscovered || old.Severity != findings.SeverityLow || old.Confidence != findings.ConfidenceHigh {
					t.Fatalf("tls scoring = %s/%s/%s", old.Status, old.Severity, old.Confidence)
				}
				if old.Evidence.Details["tls_version"] == "" {
					t.Fatal("tls_version evidence is empty")
				}
			}
		})
	}
}

func TestTLSStateFromRealHandshake(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)

	resp, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	defer resp.Body.Close()
	state := observation.TLSStateFromConnection(resp.TLS)
	if state == nil {
		t.Fatal("TLS state was not captured from the real handshake")
	}
	if state.Version < tls.VersionTLS12 {
		t.Fatalf("test server negotiated old TLS version 0x%04x", state.Version)
	}
	if !state.CertificatePresent || state.CertificateNotAfter.IsZero() {
		t.Fatal("leaf certificate expiry was not captured")
	}

	obs := secureResponse(server.URL)
	obs.TLS = state
	found := analyze(t, misconfigInput(obs))
	byType := findingsByIndicator(found)
	if _, ok := byType[findings.MisconfigTLSVersionOld]; ok {
		t.Fatalf("modern TLS handshake produced an old-version finding: %+v", found)
	}
	if _, ok := byType[findings.MisconfigTLSCertExpiring]; ok {
		t.Fatalf("valid test certificate produced an expiry finding: %+v", found)
	}
}

func TestDeduplicatesPerOrigin(t *testing.T) {
	first := secureResponse("https://one.example.test/a")
	second := secureResponse("https://one.example.test/b")
	for _, obs := range []*observation.Response{&first, &second} {
		obs.ContentSecurityPolicy = ""
		obs.XFrameOptions = ""
		obs.XContentTypeOptions = ""
		obs.StrictTransportSecurity = ""
		obs.AccessControlAllowOrigin = "*"
		obs.Server = "nginx/1.9.9"
		obs.StatusCode = 500
		obs.Body = []byte(`<html><head><title>Index of /files</title></head></html>`)
		obs.TLS = &observation.TLSState{
			Version:             tls.VersionTLS11,
			CertificatePresent:  true,
			CertificateNotAfter: misconfigNow.Add(-time.Hour),
		}
	}
	third := secureResponse("https://two.example.test/a")
	third.ContentSecurityPolicy = ""

	found := analyze(t, misconfigInput(first, second))
	counts := make(map[findings.Indicator]int)
	for _, finding := range found {
		counts[findings.Indicator(finding.Evidence.Details["finding_type"])]++
	}
	if counts[findings.MisconfigCSPMissing] != 1 {
		t.Fatalf("CSP findings = %d, want 1: %+v", counts[findings.MisconfigCSPMissing], found)
	}
	if counts[findings.MisconfigXFrameOptionsMissing] != 1 {
		t.Fatalf("XFO findings = %d, want 1: %+v", counts[findings.MisconfigXFrameOptionsMissing], found)
	}
	if counts[findings.MisconfigXContentTypeMissing] != 1 {
		t.Fatalf("XCTO findings = %d, want 1: %+v", counts[findings.MisconfigXContentTypeMissing], found)
	}
	if counts[findings.MisconfigHSTSMissing] != 1 {
		t.Fatalf("HSTS findings = %d, want 1: %+v", counts[findings.MisconfigHSTSMissing], found)
	}
	if counts[findings.MisconfigCORSWildcard] != 1 {
		t.Fatalf("CORS wildcard findings = %d, want 1: %+v", counts[findings.MisconfigCORSWildcard], found)
	}
	if counts[findings.MisconfigCORSWildcardCredentialed] != 0 {
		t.Fatalf("unexpected credentialed CORS finding: %+v", found)
	}
	if counts[findings.MisconfigVerboseError] != 1 {
		t.Fatalf("verbose error findings = %d, want 1: %+v", counts[findings.MisconfigVerboseError], found)
	}
	if counts[findings.MisconfigOutdatedBanner] != 1 {
		t.Fatalf("banner findings = %d, want 1: %+v", counts[findings.MisconfigOutdatedBanner], found)
	}
	if counts[findings.MisconfigDirectoryListing] != 1 {
		t.Fatalf("directory findings = %d, want 1: %+v", counts[findings.MisconfigDirectoryListing], found)
	}
	if counts[findings.MisconfigTLSCertExpiring] != 1 {
		t.Fatalf("certificate findings = %d, want 1: %+v", counts[findings.MisconfigTLSCertExpiring], found)
	}
	if counts[findings.MisconfigTLSVersionOld] != 1 {
		t.Fatalf("TLS version findings = %d, want 1: %+v", counts[findings.MisconfigTLSVersionOld], found)
	}

	other := secureResponse("https://two.example.test/b")
	other.ContentSecurityPolicy = ""
	found = analyze(t, misconfigInput(third, other))
	counts = make(map[findings.Indicator]int)
	for _, finding := range found {
		counts[findings.Indicator(finding.Evidence.Details["finding_type"])]++
	}
	if counts[findings.MisconfigCSPMissing] != 1 {
		t.Fatalf("two-origin CSP findings = %d, want 1: %+v", counts[findings.MisconfigCSPMissing], found)
	}
}

func TestHostileHeaderValuesAreSanitized(t *testing.T) {
	obs := secureResponse("https://example.test/")
	obs.Server = "Apache/2.2.15\r\n\x1b[31mEVIL\x1b[0m"
	obs.XPoweredBy = "PHP/5.6.40\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\"

	found := analyze(t, misconfigInput(obs))
	finding, ok := findingsByIndicator(found)[findings.MisconfigOutdatedBanner]
	if !ok {
		t.Fatalf("banner finding missing: %+v", found)
	}
	for _, value := range append([]string{finding.Evidence.Summary, finding.Evidence.Location}, mapValues(finding.Evidence.Details)...) {
		if strings.ContainsAny(value, "\x1b\r\n") {
			t.Fatalf("hostile header reached evidence unsanitized: %q", value)
		}
	}
	if !strings.Contains(finding.Evidence.Details["banners"], "Apache/2.2.15") {
		t.Fatalf("sanitized banner missing Apache version: %q", finding.Evidence.Details["banners"])
	}
	if !strings.Contains(finding.Evidence.Details["banners"], "PHP/5.6.40") {
		t.Fatalf("sanitized banner missing PHP version: %q", finding.Evidence.Details["banners"])
	}
}

func TestAnalyzeSendsNoRequests(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("unexpected"))
	}))
	t.Cleanup(server.Close)

	in := misconfigInput(secureResponse("https://example.test/"))
	in.HTTP = server.Client()
	before := hits.Load()
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("unexpected findings: %+v", found)
	}
	if after := hits.Load(); after != before {
		t.Fatalf("module made %d HTTP request(s)", after-before)
	}
}

func TestAnalyzeContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().Analyze(ctx, misconfigInput(secureResponse("https://example.test/"))); err == nil {
		t.Fatal("canceled context was accepted")
	}
}

func TestFindingEvidenceContract(t *testing.T) {
	obs := misconfigResponse("https://example.test/", `<html><body>Traceback (most recent call last):\nRuntimeError: boom\n</body></html>`)
	obs.StatusCode = 500
	obs.Server = "nginx/1.9.9"
	obs.ContentSecurityPolicy = ""
	obs.XFrameOptions = ""
	obs.XContentTypeOptions = ""
	obs.StrictTransportSecurity = ""
	found := analyze(t, misconfigInput(obs))
	if len(found) < 5 {
		t.Fatalf("findings = %d, want several: %+v", len(found), found)
	}
	for _, finding := range found {
		if finding.Module != "misconfig" {
			t.Fatalf("module = %q", finding.Module)
		}
		if finding.Validated || finding.Status == findings.StatusValidated {
			t.Fatalf("passive finding validated: %+v", finding)
		}
		for _, key := range []string{"detection_method", "source_url", "location", "observed", "cannot_conclude", "finding_type"} {
			if strings.TrimSpace(finding.Evidence.Details[key]) == "" {
				t.Fatalf("%s missing evidence key %q: %+v", finding.Evidence.Details["finding_type"], key, finding.Evidence)
			}
		}
		if finding.Evidence.Details["source_url"] != finding.URL {
			t.Fatalf("source_url = %q, finding URL = %q", finding.Evidence.Details["source_url"], finding.URL)
		}
	}
}

func TestMisconfigIndicatorsAreRegistered(t *testing.T) {
	for _, indicator := range []findings.Indicator{
		findings.MisconfigCSPMissing,
		findings.MisconfigXFrameOptionsMissing,
		findings.MisconfigXContentTypeMissing,
		findings.MisconfigHSTSMissing,
		findings.MisconfigHSTSWeak,
		findings.MisconfigCORSWildcardCredentialed,
		findings.MisconfigCORSWildcard,
		findings.MisconfigVerboseError,
		findings.MisconfigOutdatedBanner,
		findings.MisconfigDirectoryListing,
		findings.MisconfigTLSCertExpiring,
		findings.MisconfigTLSVersionOld,
	} {
		if _, ok := findings.RuleFor(indicator); !ok {
			t.Errorf("scoring rule %q is missing", indicator)
		}
	}
}

func mapValues(values map[string]string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, value)
	}
	return out
}
