package crawler

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCrawlerCapturesObservationsAndScripts(t *testing.T) {
	var scriptHits atomic.Int64
	var offsiteHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Access-Control-Allow-Origin", "https://example.com")
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "SUPER_SECRET_COOKIE", SameSite: http.SameSiteLaxMode, Secure: true, HttpOnly: true})
			_, _ = io.WriteString(w, `<html><head>
				<script src="/app.js"></script>
				<script src="https://evil.example/track.js"></script>
				<script>const q = location.hash; document.body.innerHTML = q;</script>
			</head><body>hello</body></html>`)
		case "/app.js":
			scriptHits.Add(1)
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, `fetch("/api/users", {method: "POST"});`)
		default:
			offsiteHits.Add(1)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	manager := testScope(t, true, server.URL)
	engine, _ := testCrawl(t, manager, Options{
		MaxDepth: 0,
		MaxPages: 5,
		Threads:  1,
		Clock:    fixedClock{now: crawlTime},
	})
	result, err := engine.Run(context.Background(), server.URL+"/")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result.Pages != 1 || result.Errors != 0 {
		t.Fatalf("result = %+v", result)
	}
	if len(result.Observations) != 1 {
		t.Fatalf("observations = %+v", result.Observations)
	}
	obs := result.Observations[0]
	if obs.URL != server.URL+"/" || obs.StatusCode != 200 {
		t.Fatalf("observation = %+v", obs)
	}
	if !strings.Contains(string(obs.Body), "hello") {
		t.Fatalf("observation body = %q", obs.Body)
	}
	if obs.ContentSecurityPolicy == "" || obs.XFrameOptions != "DENY" || obs.AccessControlAllowOrigin == "" {
		t.Fatalf("security headers = %+v", obs)
	}
	if len(obs.Cookies) != 1 {
		t.Fatalf("cookies = %+v", obs.Cookies)
	}
	cookie := obs.Cookies[0]
	if cookie.Name != "session" || cookie.SameSite != "Lax" || !cookie.Secure || !cookie.HttpOnly {
		t.Fatalf("cookie metadata = %+v", cookie)
	}
	if strings.Contains(string(obs.Body), "SUPER_SECRET_COOKIE") {
		t.Fatal("cookie value leaked into the observation body")
	}

	if len(result.Scripts) != 2 {
		t.Fatalf("scripts = %+v, want external and inline", result.Scripts)
	}
	external := result.Scripts[0]
	if external.Inline || external.URL != server.URL+"/app.js" {
		t.Fatalf("external script = %+v", external)
	}
	if !strings.Contains(external.Source, "/api/users") || external.Truncated {
		t.Fatalf("external source = %+v", external)
	}
	inline := result.Scripts[1]
	if !inline.Inline || !strings.Contains(inline.Source, "innerHTML") {
		t.Fatalf("inline script = %+v", inline)
	}
	if got := scriptHits.Load(); got != 1 {
		t.Fatalf("script hits = %d, want 1", got)
	}
	if got := offsiteHits.Load(); got != 0 {
		t.Fatalf("out-of-scope script hits = %d, want 0", got)
	}
}

func TestCrawlerScriptCapsAndContentTypes(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<script src="/a.js"></script>
				<script src="/b.js"></script>
				<script src="/c.js"></script>
				<script src="/style.css"></script>`)
		case "/a.js", "/b.js", "/c.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, strings.Repeat("x", 100))
		case "/style.css":
			w.Header().Set("Content-Type", "text/css")
			_, _ = io.WriteString(w, "body{}")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	manager := testScope(t, true, server.URL)
	engine, _ := testCrawl(t, manager, Options{
		MaxDepth:            0,
		MaxPages:            5,
		Threads:             1,
		MaxScripts:          2,
		MaxScriptSourceSize: 10,
		Clock:               fixedClock{now: crawlTime},
	})
	result, err := engine.Run(context.Background(), server.URL+"/")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(result.Scripts) != 2 || !result.ScriptsCapped {
		t.Fatalf("scripts = %+v capped = %v", result.Scripts, result.ScriptsCapped)
	}
	for _, script := range result.Scripts {
		if !script.Truncated || len(script.Source) != 10 {
			t.Fatalf("script truncation = %+v", script)
		}
	}
	if result.ScriptErrors != 0 {
		t.Fatalf("script errors = %d", result.ScriptErrors)
	}
}

func TestCrawlerObservationAnalysisLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, strings.Repeat("<p>body</p>", 100))
	}))
	t.Cleanup(server.Close)

	manager := testScope(t, true, server.URL)
	engine, _ := testCrawl(t, manager, Options{
		MaxDepth:         0,
		MaxPages:         1,
		Threads:          1,
		MaxAnalysisBytes: 32,
		Clock:            fixedClock{now: crawlTime},
	})
	result, err := engine.Run(context.Background(), server.URL+"/")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(result.Observations) != 1 {
		t.Fatalf("observations = %+v", result.Observations)
	}
	if len(result.Observations[0].Body) != 32 || !result.Observations[0].Truncated {
		t.Fatalf("observation = %+v", result.Observations[0])
	}
}

func TestCrawlerScriptFetchErrorsAreCounted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<script src="/not-js"></script><script src="/missing.js"></script>`)
		case "/not-js":
			w.Header().Set("Content-Type", "text/css")
			_, _ = io.WriteString(w, "body{}")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	manager := testScope(t, true, server.URL)
	engine, _ := testCrawl(t, manager, Options{
		MaxDepth: 0,
		MaxPages: 1,
		Threads:  1,
		Clock:    fixedClock{now: crawlTime},
	})
	result, err := engine.Run(context.Background(), server.URL+"/")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(result.Scripts) != 0 {
		t.Fatalf("scripts = %+v", result.Scripts)
	}
	if result.ScriptErrors != 2 {
		t.Fatalf("script errors = %d, want 2", result.ScriptErrors)
	}
}
