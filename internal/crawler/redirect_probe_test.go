package crawler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/scope"
)

// recordingResolver records every hostname lookup so a test can prove that a
// redirect destination was never resolved.
type recordingResolver struct {
	mu      sync.Mutex
	lookups []string
	addrs   map[string][]netip.Addr
	err     error
}

func (r *recordingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.lookups = append(r.lookups, host)
	r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	return r.addrs[host], nil
}

func (r *recordingResolver) count(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, got := range r.lookups {
		if got == host {
			n++
		}
	}
	return n
}

func (r *recordingResolver) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lookups)
}

func TestClientRedirectProbeObservesOutOfScope(t *testing.T) {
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
	probe, err := client.DoRedirectProbe(mustRequest(t, http.MethodGet, inside.URL+"/start?token=SOURCE_SECRET", nil))
	if err != nil {
		t.Fatalf("DoRedirectProbe() error = %v", err)
	}
	if !probe.Observed {
		t.Fatal("Observed = false, want true")
	}
	if probe.StatusCode != http.StatusFound {
		t.Fatalf("StatusCode = %d, want %d", probe.StatusCode, http.StatusFound)
	}
	if probe.DestinationOrigin != outside.URL {
		t.Fatalf("DestinationOrigin = %q, want %q", probe.DestinationOrigin, outside.URL)
	}
	if probe.InScope {
		t.Fatal("InScope = true, want false")
	}
	if probe.SourceURL != inside.URL+"/start" {
		t.Fatalf("SourceURL = %q, want %q", probe.SourceURL, inside.URL+"/start")
	}
	if got, want := probe.LocationForMatching(), outside.URL+"/private?token=REDIRECT_SECRET"; got != want {
		t.Fatalf("LocationForMatching() = %q, want %q", got, want)
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("out-of-scope destination was fetched %d times", got)
	}
}

func TestClientRedirectProbeDoesNotFollowInScope(t *testing.T) {
	var finalHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			finalHits.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	client := testClient(t, testScope(t, true, server.URL), nil)
	probe, err := client.DoRedirectProbe(mustRequest(t, http.MethodGet, server.URL+"/start", nil))
	if err != nil {
		t.Fatalf("DoRedirectProbe() error = %v", err)
	}
	if !probe.Observed {
		t.Fatal("Observed = false, want true")
	}
	if probe.StatusCode != http.StatusFound {
		t.Fatalf("StatusCode = %d, want %d", probe.StatusCode, http.StatusFound)
	}
	if probe.DestinationOrigin != server.URL {
		t.Fatalf("DestinationOrigin = %q, want %q", probe.DestinationOrigin, server.URL)
	}
	if !probe.InScope {
		t.Fatal("InScope = false, want true")
	}
	if got, want := probe.LocationForMatching(), server.URL+"/final"; got != want {
		t.Fatalf("LocationForMatching() = %q, want %q", got, want)
	}
	if got := finalHits.Load(); got != 0 {
		t.Fatalf("in-scope redirect destination was fetched %d times", got)
	}
}

func TestClientRedirectProbeDoesNotResolveDestination(t *testing.T) {
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://outside.invalid/private?token=REDIRECT_SECRET", http.StatusFound)
	}))
	t.Cleanup(inside.Close)

	resolver := &recordingResolver{err: errors.New("unexpected DNS lookup")}
	client := testClient(t, testScope(t, true, inside.URL), func(o *ClientOptions) {
		o.Resolver = resolver
	})
	probe, err := client.DoRedirectProbe(mustRequest(t, http.MethodGet, inside.URL+"/start", nil))
	if got := resolver.count("outside.invalid"); got != 0 {
		t.Fatalf("redirect destination was resolved %d times", got)
	}
	if got := resolver.total(); got != 0 {
		t.Fatalf("DNS lookups = %d, want 0", got)
	}
	if err != nil {
		t.Fatalf("DoRedirectProbe() error = %v", err)
	}
	if probe.InScope {
		t.Fatal("InScope = true, want false")
	}
}

func TestClientRedirectProbeDefaultDoUnchanged(t *testing.T) {
	var finalHits atomic.Int64
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(outside.Close)

	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/in-scope":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			finalHits.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/external":
			http.Redirect(w, r, outside.URL+"/private?token=REDIRECT_SECRET", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(inside.Close)

	client := testClient(t, testScope(t, true, inside.URL), nil)

	resp, err := client.Do(mustRequest(t, http.MethodGet, inside.URL+"/in-scope", nil))
	if err != nil {
		t.Fatalf("Do(in-scope) error = %v", err)
	}
	resp.Body.Close()
	if resp.Request == nil || resp.Request.URL.Path != "/final" {
		t.Fatalf("final request = %+v, want /final", resp.Request)
	}
	if got := finalHits.Load(); got != 1 {
		t.Fatalf("in-scope redirect followed %d times, want 1", got)
	}

	resp, err = client.Do(mustRequest(t, http.MethodGet, inside.URL+"/external", nil))
	if !errors.Is(err, ErrBlockedRedirect) {
		t.Fatalf("Do(external) error = %v, want ErrBlockedRedirect", err)
	}
	if resp != nil {
		resp.Body.Close()
		t.Fatal("Do(external) returned a response, want nil")
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("out-of-scope destination was fetched %d times", got)
	}
}

func TestClientRedirectProbeRedaction(t *testing.T) {
	const destination = "https://evil.example/private?token=REDIRECT_SECRET#fragment"
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination, http.StatusFound)
	}))
	t.Cleanup(inside.Close)

	client := testClient(t, testScope(t, true, inside.URL), nil)
	probe, err := client.DoRedirectProbe(mustRequest(t, http.MethodGet, inside.URL+"/start", nil))
	if err != nil {
		t.Fatalf("DoRedirectProbe() error = %v", err)
	}
	if probe.DestinationOrigin != "https://evil.example" {
		t.Fatalf("DestinationOrigin = %q", probe.DestinationOrigin)
	}
	for _, rendered := range []string{probe.String(), fmt.Sprintf("%v", probe), fmt.Sprintf("%+v", probe)} {
		for _, secret := range []string{"REDIRECT_SECRET", "/private", "evil.example/private", "#fragment"} {
			if strings.Contains(rendered, secret) {
				t.Fatalf("rendered probe leaked %q: %s", secret, rendered)
			}
		}
	}
	if got, want := probe.LocationForMatching(), "https://evil.example/private?token=REDIRECT_SECRET"; got != want {
		t.Fatalf("LocationForMatching() = %q, want %q", got, want)
	}
}

func TestClientRedirectProbeMalformedLocation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://[::1")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(server.Close)

	client := testClient(t, testScope(t, true, server.URL), nil)
	probe, err := client.DoRedirectProbe(mustRequest(t, http.MethodGet, server.URL+"/start", nil))
	if !errors.Is(err, ErrRequestFailed) {
		t.Fatalf("DoRedirectProbe() error = %v, want ErrRequestFailed", err)
	}
	if probe != (RedirectProbe{}) {
		t.Fatalf("probe = %+v, want zero value", probe)
	}
	if strings.Contains(err.Error(), "[::1") || strings.Contains(err.Error(), server.URL) {
		t.Fatalf("error leaked malformed location: %v", err)
	}
}

func TestClientRedirectProbeInitialOutOfScope(t *testing.T) {
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(outside.Close)

	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(inside.Close)

	client := testClient(t, testScope(t, true, inside.URL), nil)
	probe, err := client.DoRedirectProbe(mustRequest(t, http.MethodGet, outside.URL+"/start", nil))
	if !errors.Is(err, scope.ErrOutOfScope) {
		t.Fatalf("DoRedirectProbe() error = %v, want ErrOutOfScope", err)
	}
	if probe != (RedirectProbe{}) {
		t.Fatalf("probe = %+v, want zero value", probe)
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("out-of-scope initial request reached the server %d times", got)
	}
}

func TestClientRedirectProbeConcurrentIsolation(t *testing.T) {
	const workers = 8
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var id int
		if _, err := fmt.Sscanf(r.URL.Query().Get("id"), "%d", &id); err != nil {
			http.Error(w, "bad id", http.StatusBadRequest)
			return
		}
		status := http.StatusMovedPermanently
		if id%2 == 1 {
			status = http.StatusFound
		}
		http.Redirect(w, r, fmt.Sprintf("https://dest%d.example/secret?token=SECRET_%d", id, id), status)
	}))
	t.Cleanup(server.Close)

	client := testClient(t, testScope(t, true, server.URL), nil)
	type outcome struct {
		id    int
		probe RedirectProbe
		err   error
	}
	outcomes := make(chan outcome, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		req := mustRequest(t, http.MethodGet, fmt.Sprintf("%s/start?id=%d", server.URL, i), nil)
		wg.Add(1)
		go func(id int, req *http.Request) {
			defer wg.Done()
			probe, err := client.DoRedirectProbe(req)
			outcomes <- outcome{id: id, probe: probe, err: err}
		}(i, req)
	}
	wg.Wait()
	close(outcomes)

	seen := make(map[int]bool, workers)
	for out := range outcomes {
		if out.err != nil {
			t.Errorf("worker %d error = %v", out.id, out.err)
			continue
		}
		if !out.probe.Observed {
			t.Errorf("worker %d Observed = false", out.id)
		}
		wantStatus := http.StatusMovedPermanently
		if out.id%2 == 1 {
			wantStatus = http.StatusFound
		}
		if out.probe.StatusCode != wantStatus {
			t.Errorf("worker %d StatusCode = %d, want %d", out.id, out.probe.StatusCode, wantStatus)
		}
		if out.probe.InScope {
			t.Errorf("worker %d InScope = true, want false", out.id)
		}
		if want := fmt.Sprintf("https://dest%d.example", out.id); out.probe.DestinationOrigin != want {
			t.Errorf("worker %d DestinationOrigin = %q, want %q", out.id, out.probe.DestinationOrigin, want)
		}
		if want := fmt.Sprintf("https://dest%d.example/secret?token=SECRET_%d", out.id, out.id); out.probe.LocationForMatching() != want {
			t.Errorf("worker %d LocationForMatching() = %q, want %q", out.id, out.probe.LocationForMatching(), want)
		}
		if want := server.URL + "/start"; out.probe.SourceURL != want {
			t.Errorf("worker %d SourceURL = %q, want %q", out.id, out.probe.SourceURL, want)
		}
		seen[out.id] = true
	}
	if len(seen) != workers {
		t.Fatalf("distinct results = %d, want %d", len(seen), workers)
	}
}

func TestClientRedirectProbeProxyNoResolution(t *testing.T) {
	var proxyHits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.Header().Set("Location", "http://redirect.example/next")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(proxy.Close)

	resolver := &recordingResolver{addrs: map[string][]netip.Addr{
		"target.example": {netip.MustParseAddr("93.184.216.34")},
	}}
	client := testClient(t, testScope(t, false, "http://target.example"), func(o *ClientOptions) {
		o.Proxy = mustURL(t, proxy.URL)
		o.Resolver = resolver
	})

	probe, err := client.DoRedirectProbe(mustRequest(t, http.MethodGet, "http://target.example/start", nil))
	if got := resolver.count("redirect.example"); got != 0 {
		t.Fatalf("redirect destination was resolved %d times", got)
	}
	if err != nil {
		t.Fatalf("DoRedirectProbe() error = %v", err)
	}
	if !probe.Observed {
		t.Fatal("Observed = false, want true")
	}
	if probe.DestinationOrigin != "http://redirect.example" {
		t.Fatalf("DestinationOrigin = %q", probe.DestinationOrigin)
	}
	if probe.InScope {
		t.Fatal("InScope = true, want false")
	}
	if got := proxyHits.Load(); got != 1 {
		t.Fatalf("proxy requests = %d, want 1 (initial request only)", got)
	}
}

func TestClientRedirectProbeStopsAtFirstHop(t *testing.T) {
	var secondHits atomic.Int64
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(outside.Close)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/second", http.StatusFound)
		case "/second":
			secondHits.Add(1)
			http.Redirect(w, r, outside.URL+"/external", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	client := testClient(t, testScope(t, true, server.URL), nil)
	probe, err := client.DoRedirectProbe(mustRequest(t, http.MethodGet, server.URL+"/start", nil))
	if err != nil {
		t.Fatalf("DoRedirectProbe() error = %v", err)
	}
	if !probe.Observed {
		t.Fatal("Observed = false, want true")
	}
	if probe.StatusCode != http.StatusFound {
		t.Fatalf("StatusCode = %d, want %d", probe.StatusCode, http.StatusFound)
	}
	if !probe.InScope {
		t.Fatal("InScope = false, want true")
	}
	if got, want := probe.LocationForMatching(), server.URL+"/second"; got != want {
		t.Fatalf("LocationForMatching() = %q, want %q", got, want)
	}
	if got := secondHits.Load(); got != 0 {
		t.Fatalf("second hop was fetched %d times", got)
	}
	if got := outsideHits.Load(); got != 0 {
		t.Fatalf("external destination was fetched %d times", got)
	}
}
