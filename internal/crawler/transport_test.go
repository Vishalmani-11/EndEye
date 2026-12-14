package crawler

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/scope"
)

type noopLimiter struct{}

func (noopLimiter) Wait(context.Context) error { return nil }

type countingLimiter struct {
	waits atomic.Int64
}

func (l *countingLimiter) Wait(context.Context) error {
	l.waits.Add(1)
	return nil
}

type fakeResolver struct {
	addrs map[string][]netip.Addr
	err   error
}

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.addrs[host], nil
}

func testScope(t *testing.T, lab bool, targets ...string) *scope.Manager {
	t.Helper()
	if len(targets) == 0 {
		t.Fatal("test scope requires a target")
	}
	profile := scope.Profile{
		Name:                   "crawler-test",
		Authorized:             true,
		AuthorizationReference: "ENG-TEST",
		LabMode:                lab,
		Targets:                targets,
	}
	manager, err := scope.NewManager(profile, targets[0], false)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	return manager
}

func testClient(t *testing.T, manager *scope.Manager, mutate func(*ClientOptions)) *Client {
	t.Helper()
	opts := ClientOptions{
		Scope:        manager,
		Timeout:      2 * time.Second,
		MaxRedirects: 5,
		UserAgent:    "EndEye-test",
		Limiter:      noopLimiter{},
	}
	if mutate != nil {
		mutate(&opts)
	}
	client, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func mustRequest(t *testing.T, method, rawURL string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	return req
}

func TestNewClientValidation(t *testing.T) {
	manager := testScope(t, false, "https://example.com")
	tests := []struct {
		name   string
		mutate func(*ClientOptions)
	}{
		{name: "nil scope", mutate: func(o *ClientOptions) { o.Scope = nil }},
		{name: "proxy credentials", mutate: func(o *ClientOptions) {
			o.Proxy = mustURL(t, "http://user:secret@proxy.example:8080")
		}},
		{name: "proxy bad scheme", mutate: func(o *ClientOptions) {
			o.Proxy = mustURL(t, "socks5://proxy.example:1080")
		}},
		{name: "proxy missing host", mutate: func(o *ClientOptions) {
			o.Proxy = mustURL(t, "http://:8080")
		}},
		{name: "proxy bad port", mutate: func(o *ClientOptions) {
			o.Proxy = mustURL(t, "http://proxy.example:99999")
		}},
		{name: "proxy path", mutate: func(o *ClientOptions) {
			o.Proxy = mustURL(t, "http://proxy.example:8080/path")
		}},
		{name: "proxy query", mutate: func(o *ClientOptions) {
			o.Proxy = mustURL(t, "http://proxy.example:8080/?token=secret")
		}},
		{name: "tls verification disabled", mutate: func(o *ClientOptions) {
			o.TLSConfig = &tls.Config{InsecureSkipVerify: true}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := ClientOptions{Scope: manager, Limiter: noopLimiter{}}
			tt.mutate(&opts)
			if _, err := NewClient(opts); err == nil {
				t.Fatal("invalid client options accepted")
			}
		})
	}

	valid := ClientOptions{
		Scope:   manager,
		Proxy:   mustURL(t, "http://proxy.example:8080"),
		Limiter: noopLimiter{},
	}
	client, err := NewClient(valid)
	if err != nil {
		t.Fatalf("valid proxy rejected: %v", err)
	}
	client.CloseIdleConnections()
}

func TestClientRejectsUnsafeRequests(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	client := testClient(t, testScope(t, true, server.URL), nil)

	tests := []struct {
		name string
		req  func() *http.Request
		want error
	}{
		{name: "POST", req: func() *http.Request {
			return mustRequest(t, http.MethodPost, server.URL, nil)
		}, want: ErrMethodNotAllowed},
		{name: "PUT", req: func() *http.Request {
			return mustRequest(t, http.MethodPut, server.URL, nil)
		}, want: ErrMethodNotAllowed},
		{name: "PATCH", req: func() *http.Request {
			return mustRequest(t, http.MethodPatch, server.URL, nil)
		}, want: ErrMethodNotAllowed},
		{name: "DELETE", req: func() *http.Request {
			return mustRequest(t, http.MethodDelete, server.URL, nil)
		}, want: ErrMethodNotAllowed},
		{name: "GET body", req: func() *http.Request {
			return mustRequest(t, http.MethodGet, server.URL, strings.NewReader("state-changing"))
		}, want: ErrRequestBodyNotAllowed},
		{name: "declared body", req: func() *http.Request {
			req := mustRequest(t, http.MethodGet, server.URL, nil)
			req.ContentLength = 4
			return req
		}, want: ErrRequestBodyNotAllowed},
		{name: "host override", req: func() *http.Request {
			req := mustRequest(t, http.MethodGet, server.URL, nil)
			req.Host = "evil.example"
			return req
		}, want: ErrInvalidRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.Do(tt.req())
			if !errors.Is(err, tt.want) {
				t.Fatalf("Do() error = %v, want %v", err, tt.want)
			}
		})
	}
	if _, err := client.Do(nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil request error = %v", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("unsafe requests reached the server: %d", got)
	}

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		req := mustRequest(t, method, server.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s error = %v", method, err)
		}
		resp.Body.Close()
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("safe requests = %d, want 3", got)
	}
}

func TestClientScopeAndUserAgent(t *testing.T) {
	var userAgent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgent = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html>ok</html>")
	}))
	t.Cleanup(server.Close)
	client := testClient(t, testScope(t, true, server.URL), nil)

	resp, err := client.Do(mustRequest(t, http.MethodGet, server.URL+"/page?token=TOPSECRET", nil))
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	resp.Body.Close()
	if userAgent != "EndEye-test" {
		t.Fatalf("User-Agent = %q", userAgent)
	}

	_, err = client.Do(mustRequest(t, http.MethodGet, "https://example.com/", nil))
	if !errors.Is(err, scope.ErrOutOfScope) {
		t.Fatalf("out-of-scope error = %v", err)
	}
	if strings.Contains(err.Error(), "example.com") {
		t.Fatalf("scope error leaked URL: %v", err)
	}

	_, err = client.Do(mustRequest(t, http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil))
	if !errors.Is(err, scope.ErrBlockedAddress) {
		t.Fatalf("metadata error = %v", err)
	}
}

func TestClientCookieJarsAreIsolated(t *testing.T) {
	var mu sync.Mutex
	seen := make(map[string]string)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("sid")
		value := ""
		if err == nil {
			value = cookie.Value
		}
		mu.Lock()
		seen[r.URL.Query().Get("identity")] = value
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	base, err := url.Parse(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	jarA, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	jarB, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	jarA.SetCookies(base, []*http.Cookie{{Name: "sid", Value: "A_SECRET", Path: "/"}})
	jarB.SetCookies(base, []*http.Cookie{{Name: "sid", Value: "B_SECRET", Path: "/"}})

	manager := testScope(t, true, server.URL)
	clientA := testClient(t, manager, func(opts *ClientOptions) { opts.Jar = jarA })
	clientB := testClient(t, manager, func(opts *ClientOptions) { opts.Jar = jarB })

	for identity, client := range map[string]*Client{"a": clientA, "b": clientB} {
		resp, err := client.Do(mustRequest(t, http.MethodGet, server.URL+"/?identity="+identity, nil))
		if err != nil {
			t.Fatalf("%s Do() error = %v", identity, err)
		}
		resp.Body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["a"] != "A_SECRET" {
		t.Fatalf("identity a cookie = %q", seen["a"])
	}
	if seen["b"] != "B_SECRET" {
		t.Fatalf("identity b cookie = %q", seen["b"])
	}
}

func TestClientRedirectPolicy(t *testing.T) {
	var finalMethod string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			finalMethod = r.Method
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "final")
		case "/blocked":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/secret":
			http.Redirect(w, r, "https://evil.example/?token=REDIRECT_SECRET", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	limiter := &countingLimiter{}
	client := testClient(t, testScope(t, true, server.URL), func(o *ClientOptions) {
		o.MaxRedirects = 2
		o.Limiter = limiter
	})

	resp, err := client.Do(mustRequest(t, http.MethodGet, server.URL+"/start", nil))
	if err != nil {
		t.Fatalf("redirect error = %v", err)
	}
	resp.Body.Close()
	if resp.Request == nil || resp.Request.URL.Path != "/final" {
		t.Fatalf("final request = %+v", resp.Request)
	}
	if finalMethod != http.MethodGet {
		t.Fatalf("redirect method = %q", finalMethod)
	}
	if got := limiter.waits.Load(); got != 2 {
		t.Fatalf("limiter waits = %d, want 2", got)
	}

	_, err = client.Do(mustRequest(t, http.MethodGet, server.URL+"/blocked", nil))
	if !errors.Is(err, ErrBlockedRedirect) {
		t.Fatalf("blocked redirect error = %v", err)
	}

	_, err = client.Do(mustRequest(t, http.MethodGet, server.URL+"/secret", nil))
	if !errors.Is(err, ErrBlockedRedirect) {
		t.Fatalf("secret redirect error = %v", err)
	}
	if strings.Contains(err.Error(), "REDIRECT_SECRET") {
		t.Fatalf("redirect error leaked secret: %v", err)
	}

	_, err = client.Do(mustRequest(t, http.MethodGet, server.URL+"/loop", nil))
	if !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("loop error = %v", err)
	}
	if strings.Contains(err.Error(), server.URL) {
		t.Fatalf("redirect error leaked URL: %v", err)
	}
}

func TestClientDoesNotFetchOutOfScopeRedirect(t *testing.T) {
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(outside.Close)

	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/private?token=REDIRECT_SECRET", http.StatusFound)
	}))
	t.Cleanup(inside.Close)

	client := testClient(t, testScope(t, true, inside.URL), nil)
	_, err := client.Do(mustRequest(t, http.MethodGet, inside.URL+"/start", nil))
	if !errors.Is(err, ErrBlockedRedirect) {
		t.Fatalf("redirect error = %v, want ErrBlockedRedirect", err)
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("out-of-scope redirect target was fetched %d times", got)
	}
	if strings.Contains(err.Error(), "REDIRECT_SECRET") || strings.Contains(err.Error(), outside.URL) {
		t.Fatalf("redirect error leaked destination details: %v", err)
	}
}

func TestClientDialTimeSSRF(t *testing.T) {
	tests := []struct {
		name     string
		resolver fakeResolver
		want     error
	}{
		{
			name:     "loopback",
			resolver: fakeResolver{addrs: map[string][]netip.Addr{"rebind.example": {netip.MustParseAddr("127.0.0.1")}}},
			want:     scope.ErrBlockedAddress,
		},
		{
			name:     "private",
			resolver: fakeResolver{addrs: map[string][]netip.Addr{"rebind.example": {netip.MustParseAddr("10.0.0.5")}}},
			want:     scope.ErrBlockedAddress,
		},
		{
			name: "mixed public and private",
			resolver: fakeResolver{addrs: map[string][]netip.Addr{
				"rebind.example": {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")},
			}},
			want: scope.ErrBlockedAddress,
		},
		{
			name:     "metadata",
			resolver: fakeResolver{addrs: map[string][]netip.Addr{"rebind.example": {netip.MustParseAddr("169.254.169.254")}}},
			want:     scope.ErrBlockedAddress,
		},
		{
			name:     "resolution failure",
			resolver: fakeResolver{err: errors.New("dns failed")},
			want:     ErrResolutionFailed,
		},
		{
			name:     "empty resolution",
			resolver: fakeResolver{addrs: map[string][]netip.Addr{}},
			want:     ErrResolutionFailed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager := testScope(t, false, "http://rebind.example:8080")
			client := testClient(t, manager, func(o *ClientOptions) { o.Resolver = tt.resolver })
			_, err := client.Do(mustRequest(t, http.MethodGet, "http://rebind.example:8080/", nil))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Do() error = %v, want %v", err, tt.want)
			}
		})
	}

	manager := testScope(t, false, "http://example.com")
	client := testClient(t, manager, nil)
	_, err := client.Do(mustRequest(t, http.MethodGet, "http://127.0.0.1:8080/", nil))
	if !errors.Is(err, scope.ErrBlockedAddress) {
		t.Fatalf("literal loopback error = %v", err)
	}
}

func TestClientProxyPreflightValidation(t *testing.T) {
	manager := testScope(t, false, "http://rebind.example:8080")
	client := testClient(t, manager, func(o *ClientOptions) {
		o.Proxy = mustURL(t, "http://127.0.0.1:1")
		o.Resolver = fakeResolver{addrs: map[string][]netip.Addr{
			"rebind.example": {netip.MustParseAddr("169.254.169.254")},
		}}
	})
	_, err := client.Do(mustRequest(t, http.MethodGet, "http://rebind.example:8080/", nil))
	if !errors.Is(err, scope.ErrBlockedAddress) {
		t.Fatalf("proxy preflight error = %v", err)
	}
}

func TestClientProxyAllowsTrustedLocalListener(t *testing.T) {
	var proxied atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		if r.URL.Host != "target.example" {
			t.Errorf("proxy request host = %q", r.URL.Host)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "via proxy")
	}))
	t.Cleanup(proxy.Close)

	manager := testScope(t, false, "http://target.example")
	client := testClient(t, manager, func(o *ClientOptions) {
		o.Proxy = mustURL(t, proxy.URL)
		o.Resolver = fakeResolver{addrs: map[string][]netip.Addr{
			"target.example": {netip.MustParseAddr("93.184.216.34")},
		}}
	})
	resp, err := client.Do(mustRequest(t, http.MethodGet, "http://target.example/", nil))
	if err != nil {
		t.Fatalf("proxied request error = %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "via proxy" {
		t.Fatalf("body = %q", body)
	}
	if got := proxied.Load(); got != 1 {
		t.Fatalf("proxy requests = %d, want 1", got)
	}
}

func TestClientProxyStillBlocksPrivateTarget(t *testing.T) {
	var proxied atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(proxy.Close)

	manager := testScope(t, false, "http://target.example")
	client := testClient(t, manager, func(o *ClientOptions) {
		o.Proxy = mustURL(t, proxy.URL)
		o.Resolver = fakeResolver{addrs: map[string][]netip.Addr{
			"target.example": {netip.MustParseAddr("10.0.0.7")},
		}}
	})
	_, err := client.Do(mustRequest(t, http.MethodGet, "http://target.example/", nil))
	if !errors.Is(err, scope.ErrBlockedAddress) {
		t.Fatalf("private target error = %v", err)
	}
	if got := proxied.Load(); got != 0 {
		t.Fatalf("private target reached the proxy: %d", got)
	}
}

func TestClientTLSVerification(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "secure")
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	manager := testScope(t, true, server.URL)

	unverified := testClient(t, manager, nil)
	if _, err := unverified.Do(mustRequest(t, http.MethodGet, server.URL, nil)); err == nil {
		t.Fatal("self-signed certificate was accepted")
	}

	tlsConfig := server.Client().Transport.(*http.Transport).TLSClientConfig
	verified := testClient(t, manager, func(o *ClientOptions) { o.TLSConfig = tlsConfig })
	resp, err := verified.Do(mustRequest(t, http.MethodGet, server.URL, nil))
	if err != nil {
		t.Fatalf("verified TLS error = %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "secure" {
		t.Fatalf("body = %q", body)
	}
}

func TestClientTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	t.Cleanup(server.Close)
	client := testClient(t, testScope(t, true, server.URL), func(o *ClientOptions) {
		o.Timeout = 200 * time.Millisecond
	})
	_, err := client.Do(mustRequest(t, http.MethodGet, server.URL, nil))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error = %v", err)
	}
	if strings.Contains(err.Error(), server.URL) {
		t.Fatalf("timeout error leaked URL: %v", err)
	}
}

func TestClientContextCanceled(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	client := testClient(t, testScope(t, true, server.URL), nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := mustRequest(t, http.MethodGet, server.URL, nil).WithContext(ctx)
	_, err := client.Do(req)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled error = %v", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("canceled request reached the server: %d", got)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	return parsed
}
