package cli

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/observation"
)

func TestCapturingClientEnrichesResponseMetadata(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Server", "Apache/2.4.7")
		w.Header().Set("X-Powered-By", "PHP/8.2.1")
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)

	client := newCapturingClient(server.Client())
	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}

	observations := client.Enrich([]observation.Response{{
		URL:         resp.Request.URL.String(),
		ContentType: resp.Header.Get("Content-Type"),
		Body:        []byte("ok"),
	}})
	if len(observations) != 1 {
		t.Fatalf("observations = %d", len(observations))
	}
	obs := observations[0]
	if obs.XContentTypeOptions != "nosniff" {
		t.Fatalf("XContentTypeOptions = %q", obs.XContentTypeOptions)
	}
	if obs.StrictTransportSecurity != "max-age=31536000" {
		t.Fatalf("StrictTransportSecurity = %q", obs.StrictTransportSecurity)
	}
	if obs.AccessControlAllowCredentials != "true" {
		t.Fatalf("AccessControlAllowCredentials = %q", obs.AccessControlAllowCredentials)
	}
	if obs.Server != "Apache/2.4.7" {
		t.Fatalf("Server = %q", obs.Server)
	}
	if obs.XPoweredBy != "PHP/8.2.1" {
		t.Fatalf("XPoweredBy = %q", obs.XPoweredBy)
	}
	if obs.TLS == nil {
		t.Fatal("TLS state was not captured")
	}
	if obs.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("TLS version = 0x%04x", obs.TLS.Version)
	}
	if !obs.TLS.CertificatePresent || obs.TLS.CertificateNotAfter.IsZero() {
		t.Fatal("certificate expiry was not captured")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("server hits = %d, want 1", got)
	}

	before := hits.Load()
	client.Enrich(observations)
	if got := hits.Load(); got != before {
		t.Fatalf("Enrich made %d request(s)", got-before)
	}
}

func TestCapturingClientEnrichesFinalRedirectURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.Header().Set("Server", "nginx/1.9.9")
		_, _ = io.WriteString(w, "done")
	}))
	t.Cleanup(server.Close)

	client := newCapturingClient(server.Client())
	resp, err := client.Do(mustRequest(t, server.URL+"/start"))
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer resp.Body.Close()
	if resp.Request.URL.Path != "/final" {
		t.Fatalf("final path = %q", resp.Request.URL.Path)
	}

	observations := client.Enrich([]observation.Response{{URL: resp.Request.URL.String()}})
	if observations[0].Server != "nginx/1.9.9" {
		t.Fatalf("redirect final URL was not enriched: %+v", observations[0])
	}
}

func mustRequest(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return req
}
