package crawler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/discovery"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

var crawlTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

type routeRecorder struct {
	mu     sync.Mutex
	counts map[string]int
}

func newRouteRecorder() *routeRecorder {
	return &routeRecorder{counts: make(map[string]int)}
}

func (r *routeRecorder) record(path string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counts[path]++
}

func (r *routeRecorder) count(path string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts[path]
}

func (r *routeRecorder) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := 0
	for _, n := range r.counts {
		total += n
	}
	return total
}

func testCrawl(t *testing.T, manager *scope.Manager, opts Options) (*Crawler, *discovery.Registry) {
	t.Helper()
	client := testClient(t, manager, nil)
	registry := discovery.NewRegistry()
	engine, err := New(opts, client, manager, registry)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return engine, registry
}

func TestCrawlerBoundedDiscovery(t *testing.T) {
	recorder := newRouteRecorder()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			_, _ = io.WriteString(w, `<html><body>
				<a href="/a">a</a>
				<a href="/b">b</a>
				<a href="/a#fragment">a again</a>
				<a href="/b">b again</a>
				<form action="/submit" method="post">
					<input name="user">
					<input type="password" name="pass">
				</form>
			</body></html>`)
		case "/a":
			_, _ = io.WriteString(w, `<a href="/c">c</a>`)
		case "/b":
			_, _ = io.WriteString(w, `<a href="/c">c</a>`)
		case "/c":
			_, _ = io.WriteString(w, `<a href="/d">d</a>`)
		case "/d", "/submit":
			_, _ = io.WriteString(w, `<html>unexpected</html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	manager := testScope(t, true, server.URL)
	engine, registry := testCrawl(t, manager, Options{
		MaxDepth:  1,
		MaxPages:  50,
		Threads:   4,
		UserAgent: "EndEye-test",
		Clock:     fixedClock{now: crawlTime},
	})
	result, err := engine.Run(context.Background(), server.URL+"/?q=1")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result.Pages != 3 {
		t.Fatalf("Pages = %d, want 3", result.Pages)
	}
	if result.Endpoints != 4 {
		t.Fatalf("Endpoints = %d, want 4 (3 pages + 1 form)", result.Endpoints)
	}
	if result.Errors != 0 {
		t.Fatalf("Errors = %d, want 0", result.Errors)
	}
	if result.Truncated {
		t.Fatal("unexpected truncation")
	}
	for _, path := range []string{"/", "/a", "/b"} {
		if got := recorder.count(path); got != 1 {
			t.Fatalf("request count %q = %d, want 1", path, got)
		}
	}
	for _, path := range []string{"/c", "/d", "/submit"} {
		if got := recorder.count(path); got != 0 {
			t.Fatalf("request count %q = %d, want 0", path, got)
		}
	}

	root, ok := findEndpoint(registry, "GET", server.URL+"/?q=1")
	if !ok {
		t.Fatalf("root endpoint missing: %+v", registry.All())
	}
	if !hasParam(root.Parameters, "q", endpoint.LocationQuery) {
		t.Fatalf("root parameters = %+v", root.Parameters)
	}
	if len(root.Forms) != 1 || root.Forms[0].Action != server.URL+"/submit" {
		t.Fatalf("root forms = %+v", root.Forms)
	}
	if !root.DiscoveredAt.Equal(crawlTime) {
		t.Fatalf("DiscoveredAt = %v, want %v", root.DiscoveredAt, crawlTime)
	}

	form, ok := findEndpoint(registry, "POST", server.URL+"/submit")
	if !ok {
		t.Fatalf("form endpoint missing: %+v", registry.All())
	}
	if form.Source != endpoint.SourceForm {
		t.Fatalf("form source = %q", form.Source)
	}
	if !hasParam(form.Parameters, "user", endpoint.LocationBody) ||
		!hasParam(form.Parameters, "pass", endpoint.LocationBody) {
		t.Fatalf("form parameters = %+v", form.Parameters)
	}
}

func TestCrawlerMaxPagesAndDepth(t *testing.T) {
	recorder := newRouteRecorder()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			for i := 1; i <= 5; i++ {
				fmt.Fprintf(w, `<a href="/%d">%d</a>`, i, i)
			}
			return
		}
		_, _ = io.WriteString(w, `<html>leaf</html>`)
	}))
	t.Cleanup(server.Close)
	manager := testScope(t, true, server.URL)

	engine, _ := testCrawl(t, manager, Options{
		MaxDepth: 2,
		MaxPages: 3,
		Threads:  1,
		Clock:    fixedClock{now: crawlTime},
	})
	result, err := engine.Run(context.Background(), server.URL+"/")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result.Pages != 3 || !result.Truncated {
		t.Fatalf("result = %+v, want 3 pages and truncation", result)
	}
	if got := recorder.total(); got != 3 {
		t.Fatalf("total requests = %d, want 3", got)
	}

	recorder = newRouteRecorder()
	depthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<a href="/child">child</a>`)
	}))
	t.Cleanup(depthServer.Close)
	depthManager := testScope(t, true, depthServer.URL)
	depthEngine, _ := testCrawl(t, depthManager, Options{
		MaxDepth: 0,
		MaxPages: 10,
		Threads:  1,
		Clock:    fixedClock{now: crawlTime},
	})
	result, err = depthEngine.Run(context.Background(), depthServer.URL+"/")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result.Pages != 1 || result.Truncated {
		t.Fatalf("result = %+v, want exactly the root page", result)
	}
	if got := recorder.total(); got != 1 {
		t.Fatalf("total requests = %d, want 1", got)
	}
}

func TestCrawlerExclusions(t *testing.T) {
	recorder := newRouteRecorder()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = io.WriteString(w, `<a href="/skip">skip</a>
				<a href="/re-skip">regex skip</a>
				<a href="/asset.png">asset</a>
				<a href="/keep">keep</a>`)
			return
		}
		_, _ = io.WriteString(w, `<html>ok</html>`)
	}))
	t.Cleanup(server.Close)
	manager := testScope(t, true, server.URL)
	engine, _ := testCrawl(t, manager, Options{
		MaxDepth: 1,
		MaxPages: 10,
		Threads:  2,
		Exclude:  []string{"/skip", "re:^/re-", "*.png"},
		Clock:    fixedClock{now: crawlTime},
	})
	result, err := engine.Run(context.Background(), server.URL+"/")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result.Pages != 2 {
		t.Fatalf("Pages = %d, want 2", result.Pages)
	}
	for _, path := range []string{"/skip", "/re-skip", "/asset.png"} {
		if got := recorder.count(path); got != 0 {
			t.Fatalf("excluded path %q requested %d times", path, got)
		}
	}
	if got := recorder.count("/keep"); got != 1 {
		t.Fatalf("/keep requested %d times", got)
	}
}

func TestCrawlerSkipsOutOfScopeLinks(t *testing.T) {
	recorder := newRouteRecorder()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = io.WriteString(w, `<a href="https://evil.example/">evil</a>
				<a href="http://169.254.169.254/latest/meta-data/">metadata</a>
				<a href="/ok">ok</a>`)
			return
		}
		_, _ = io.WriteString(w, `<html>ok</html>`)
	}))
	t.Cleanup(server.Close)
	manager := testScope(t, true, server.URL)
	engine, _ := testCrawl(t, manager, Options{
		MaxDepth: 1,
		MaxPages: 10,
		Threads:  2,
		Clock:    fixedClock{now: crawlTime},
	})
	result, err := engine.Run(context.Background(), server.URL+"/")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result.Pages != 2 || result.Errors != 0 {
		t.Fatalf("result = %+v, want 2 pages and no errors", result)
	}
	if got := recorder.count("/ok"); got != 1 {
		t.Fatalf("/ok requested %d times", got)
	}
}

func TestCrawlerNonHTMLAndBodyLimit(t *testing.T) {
	recorder := newRouteRecorder()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path)
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<a href="/data">data</a><a href="/big">big</a>`)
		case "/data":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `<a href="/hidden">not a link</a>`)
		case "/big":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, strings.Repeat("<p>large</p>", 100))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	manager := testScope(t, true, server.URL)
	engine, registry := testCrawl(t, manager, Options{
		MaxDepth:     1,
		MaxPages:     10,
		Threads:      2,
		MaxBodyBytes: 64,
		Clock:        fixedClock{now: crawlTime},
	})
	result, err := engine.Run(context.Background(), server.URL+"/")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result.Pages != 3 || result.Errors != 0 {
		t.Fatalf("result = %+v, want 3 pages and no errors", result)
	}
	if got := recorder.count("/hidden"); got != 0 {
		t.Fatalf("non-HTML links were followed: %d", got)
	}
	if _, ok := findEndpoint(registry, "GET", server.URL+"/big"); !ok {
		t.Fatal("truncated HTML page was not recorded")
	}
}

type stubClient struct {
	do    func(*http.Request) (*http.Response, error)
	calls atomic.Int64
}

func (c *stubClient) Do(req *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return c.do(req)
}

func TestCrawlerInitialErrors(t *testing.T) {
	manager := testScope(t, false, "https://example.com")
	tests := []struct {
		name string
		err  error
		want error
	}{
		{name: "generic", err: errors.New("connection detail"), want: ErrInitialFetch},
		{name: "context canceled", err: context.Canceled, want: context.Canceled},
		{name: "out of scope", err: scope.ErrOutOfScope, want: scope.ErrOutOfScope},
		{name: "blocked redirect", err: ErrBlockedRedirect, want: ErrBlockedRedirect},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &stubClient{do: func(*http.Request) (*http.Response, error) {
				return nil, tt.err
			}}
			engine, err := New(Options{
				MaxDepth: 1,
				MaxPages: 5,
				Threads:  1,
				Clock:    fixedClock{now: crawlTime},
			}, client, manager, discovery.NewRegistry())
			if err != nil {
				t.Fatal(err)
			}
			_, err = engine.Run(context.Background(), "https://example.com/")
			if !errors.Is(err, tt.want) {
				t.Fatalf("Run() error = %v, want %v", err, tt.want)
			}
			if strings.Contains(err.Error(), "connection detail") {
				t.Fatalf("error leaked detail: %v", err)
			}
			if got := client.calls.Load(); got != 1 {
				t.Fatalf("client calls = %d, want 1", got)
			}
		})
	}
}

func TestCrawlerOutOfScopeStartAndCanceledContext(t *testing.T) {
	manager := testScope(t, false, "https://example.com")
	client := &stubClient{do: func(*http.Request) (*http.Response, error) {
		t.Fatal("out-of-scope start performed a request")
		return nil, nil
	}}
	engine, err := New(Options{MaxDepth: 1, MaxPages: 5, Threads: 1}, client, manager, discovery.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Run(context.Background(), "https://evil.example/"); !errors.Is(err, scope.ErrOutOfScope) {
		t.Fatalf("out-of-scope start error = %v", err)
	}
	if got := client.calls.Load(); got != 0 {
		t.Fatalf("out-of-scope start made %d requests", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := engine.Run(ctx, "https://example.com/"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled run error = %v", err)
	}
	if got := client.calls.Load(); got != 0 {
		t.Fatalf("canceled run made %d requests", got)
	}
}

func TestCrawlerNewValidation(t *testing.T) {
	manager := testScope(t, false, "https://example.com")
	client := &stubClient{do: func(*http.Request) (*http.Response, error) {
		return nil, errors.New("unused")
	}}
	registry := discovery.NewRegistry()
	tests := []struct {
		name     string
		opts     Options
		client   core.HTTPClient
		scope    core.Scope
		registry *discovery.Registry
	}{
		{name: "nil client", opts: Options{MaxPages: 1, Threads: 1}, client: nil, scope: manager, registry: registry},
		{name: "nil scope", opts: Options{MaxPages: 1, Threads: 1}, client: client, scope: nil, registry: registry},
		{name: "nil registry", opts: Options{MaxPages: 1, Threads: 1}, client: client, scope: manager, registry: nil},
		{name: "negative depth", opts: Options{MaxDepth: -1, MaxPages: 1, Threads: 1}, client: client, scope: manager, registry: registry},
		{name: "zero pages", opts: Options{MaxPages: 0, Threads: 1}, client: client, scope: manager, registry: registry},
		{name: "zero threads", opts: Options{MaxPages: 1}, client: client, scope: manager, registry: registry},
		{name: "negative body", opts: Options{MaxPages: 1, Threads: 1, MaxBodyBytes: -1}, client: client, scope: manager, registry: registry},
		{name: "bad glob", opts: Options{MaxPages: 1, Threads: 1, Exclude: []string{"["}}, client: client, scope: manager, registry: registry},
		{name: "bad regex", opts: Options{MaxPages: 1, Threads: 1, Exclude: []string{"re:("}}, client: client, scope: manager, registry: registry},
		{name: "empty exclude", opts: Options{MaxPages: 1, Threads: 1, Exclude: []string{""}}, client: client, scope: manager, registry: registry},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.opts, tt.client, tt.scope, tt.registry); err == nil {
				t.Fatal("invalid crawler options accepted")
			}
		})
	}
}

type concurrencyClient struct {
	inFlight atomic.Int64
	max      atomic.Int64
	started  chan string
	release  chan struct{}
}

func (c *concurrencyClient) Do(req *http.Request) (*http.Response, error) {
	current := c.inFlight.Add(1)
	defer c.inFlight.Add(-1)
	for {
		max := c.max.Load()
		if current <= max || c.max.CompareAndSwap(max, current) {
			break
		}
	}
	c.started <- req.URL.Path
	<-c.release
	body := `<html><body>concurrency fixture</body></html>`
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func TestCrawlerFetchLevelHonorsThreadBound(t *testing.T) {
	const threads = 3
	const urls = 10
	client := &concurrencyClient{
		started: make(chan string, urls),
		release: make(chan struct{}),
	}
	engine := &Crawler{
		opts: Options{
			Threads:          threads,
			MaxBodyBytes:     defaultMaxBodyBytes,
			MaxAnalysisBytes: defaultMaxAnalysisBytes,
		},
		client: client,
		clock:  fixedClock{now: crawlTime},
	}
	targets := make([]string, urls)
	for i := range targets {
		targets[i] = fmt.Sprintf("https://example.com/%d", i)
	}

	done := make(chan []pageResult, 1)
	go func() { done <- engine.fetchLevel(context.Background(), targets) }()

	for i := 0; i < threads; i++ {
		select {
		case <-client.started:
		case <-time.After(5 * time.Second):
			close(client.release)
			t.Fatalf("only %d of %d workers started", i, threads)
		}
	}
	select {
	case path := <-client.started:
		close(client.release)
		t.Fatalf("more than %d workers started concurrently (extra path %q)", threads, path)
	default:
	}
	close(client.release)

	results := <-done
	if len(results) != urls {
		t.Fatalf("fetchLevel returned %d results, want %d", len(results), urls)
	}
	if got := client.max.Load(); got > threads {
		t.Fatalf("max concurrent requests = %d, want at most %d", got, threads)
	}
}

func TestCrawlerFragmentDeduplication(t *testing.T) {
	recorder := newRouteRecorder()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = io.WriteString(w, `<a href="/page#one">one</a>
				<a href="/page#two">two</a>
				<a href="/page">three</a>`)
			return
		}
		_, _ = io.WriteString(w, `<html>page</html>`)
	}))
	t.Cleanup(server.Close)
	manager := testScope(t, true, server.URL)
	engine, _ := testCrawl(t, manager, Options{
		MaxDepth: 1,
		MaxPages: 10,
		Threads:  3,
		Clock:    fixedClock{now: crawlTime},
	})
	if _, err := engine.Run(context.Background(), server.URL+"/"); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if got := recorder.count("/page"); got != 1 {
		t.Fatalf("/page requested %d times, want 1", got)
	}
}

func TestReadLimited(t *testing.T) {
	data, truncated, err := readLimited(strings.NewReader("abcdef"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "abcd" || !truncated {
		t.Fatalf("data = %q, truncated = %v", data, truncated)
	}
	data, truncated, err = readLimited(strings.NewReader("abc"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "abc" || truncated {
		t.Fatalf("data = %q, truncated = %v", data, truncated)
	}
}

func findEndpoint(registry *discovery.Registry, method, rawURL string) (endpoint.Endpoint, bool) {
	for _, e := range registry.All() {
		if string(e.Method) == method && e.URL == rawURL {
			return e, true
		}
	}
	return endpoint.Endpoint{}, false
}

func hasParam(params []endpoint.Parameter, name string, location endpoint.ParameterLocation) bool {
	for _, p := range params {
		if p.Name == name && p.Location == location {
			return true
		}
	}
	return false
}
