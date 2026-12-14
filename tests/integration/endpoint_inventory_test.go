package integration

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/cli"
)

func TestEndpointIntelligenceSection(t *testing.T) {
	var (
		mu     sync.Mutex
		log    []string
		benign atomic.Bool
	)
	record := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		log = append(log, r.Method+" "+r.URL.Path)
	}
	takeLog := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := append([]string(nil), log...)
		log = nil
		sort.Strings(out)
		return out
	}

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body>
				<a href="/page">page</a>
				<a href="/observed">observed</a>
				<script src="/app.js"></script>
				<script src="/jquery.min.js"></script>
			</body></html>`)
		case "/page", "/observed":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body>plain page</body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			if benign.Load() {
				_, _ = io.WriteString(w, `const benign = 1;`)
				return
			}
			_, _ = io.WriteString(w, fmt.Sprintf(`fetch("/observed");
				axios.get("/observed");
				fetch("/api/items", {method: verb});
				axios.post("/api/orders", body);
				fetch(`+"`"+`/api/users/${id}`+"`"+`);
				fetch("/api/search?q=hello&lang=en");
				window.location.href = "/page";
				const login = "#/login";
				fetch("%s/api/abs");
				fetch("https://cdn.example.net/lib/x?token=SECRET");
				fetch("//cdn2.example.net/y");`, server.URL))
		case "/jquery.min.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, `$.ajax("/vendor/hidden");`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	args := func(threads string) []string {
		return []string{"-u", server.URL + "/", "--scope", scopePath, "--depth", "1", "--threads", threads}
	}

	full := runCLIRealCrawl(t, args("1"))
	if full.code != cli.ExitClean && full.code != cli.ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", full.code, full.stdout, full.stderr)
	}
	wantLog := []string{
		"GET /",
		"GET /app.js",
		"GET /jquery.min.js",
		"GET /observed",
		"GET /page",
	}
	checkLog := func(name string, got []string) {
		t.Helper()
		if !reflect.DeepEqual(got, wantLog) {
			t.Fatalf("%s request log = %v, want %v", name, got, wantLog)
		}
	}
	checkLog("initial", takeLog())

	section := endpointIntelligenceSection(full.stdout)
	if section == "" {
		t.Fatalf("ENDPOINT INTELLIGENCE section missing:\n%s", full.stdout)
	}
	for _, want := range []string{
		"ENDPOINT INTELLIGENCE",
		"Endpoints: 10 | Pages: 3 | Forms: 0 | JS-derived: 7",
		"Client routes: 1 | WebSockets: 0 | Partial routes: 1",
		"Query parameter names: 2 | Leads: 6 | External references: 2",
		"Vendor files skipped: 1 | Static assets not listed: 0 | Unattached findings: 0",
		"Legend: GET (default)",
	} {
		if !strings.Contains(section, want) {
			t.Fatalf("section missing %q:\n%s", want, section)
		}
	}
	if !strings.Contains(full.stdout, "Findings: 1") {
		t.Fatalf("leads changed the findings count:\n%s", full.stdout)
	}
	if strings.ContainsRune(full.stdout, '\x1b') {
		t.Fatalf("non-TTY output contains ESC: %q", full.stdout)
	}

	checks := []struct {
		needle string
		wants  []string
	}{
		{needle: "/api/items", wants: []string{"?"}},
		{needle: "/api/orders", wants: []string{"POST"}},
		{needle: "/api/search", wants: []string{"GET (default)", "lang,q"}},
		{needle: "/api/users/{id}", wants: []string{"GET (default)"}},
		{needle: "#/login", wants: []string{"route"}},
		{needle: "/api/abs", wants: []string{"GET (default)"}},
		{needle: "/observed", wants: []string{"GET", "+1 more"}},
	}
	for _, check := range checks {
		row := endpointRowContaining(section, check.needle)
		if row == "" {
			t.Fatalf("section missing endpoint %q:\n%s", check.needle, section)
		}
		for _, want := range check.wants {
			if !strings.Contains(row, want) {
				t.Fatalf("endpoint row %q missing %q:\n%s", row, want, section)
			}
		}
	}

	for _, forbidden := range []string{
		"cdn.example.net",
		"cdn2.example.net",
		"SECRET",
		"/lib/x",
		"/y",
		"token",
		"hello",
	} {
		if strings.Contains(section, forbidden) {
			t.Fatalf("section leaked %q:\n%s", forbidden, section)
		}
	}
	for _, forbidden := range []string{"SECRET", "/lib/x", "cdn.example.net", "cdn2.example.net", "/vendor/hidden", "hello"} {
		if strings.Contains(full.stdout+full.stderr, forbidden) {
			t.Fatalf("terminal output leaked %q:\nstdout=%s\nstderr=%s", forbidden, full.stdout, full.stderr)
		}
	}

	// The same fixture with a route-free script has the same observed
	// findings, so removing all inferred leads must not change the exit code.
	benign.Store(true)
	benignRun := runCLIRealCrawl(t, args("1"))
	benign.Store(false)
	if benignRun.code != full.code {
		t.Fatalf("leads changed the exit code: full=%d benign=%d", full.code, benignRun.code)
	}
	checkLog("benign", takeLog())

	threaded := runCLIRealCrawl(t, args("4"))
	checkLog("threaded", takeLog())
	if threaded.code != full.code {
		t.Fatalf("thread count changed the exit code: threads=1 %d threads=4 %d", full.code, threaded.code)
	}
	if got := endpointIntelligenceSection(threaded.stdout); got != section {
		t.Fatalf("sections differ across thread counts:\n--- threads=1 ---\n%s\n--- threads=4 ---\n%s", section, got)
	}

	// A TTY must color findings, but the inventory itself stays plain because
	// there is no module-to-severity mapping. This proves the no-color runs
	// below are not vacuously plain.
	colored := runCLIRealCrawlWithTTY(t, args("1"), map[string]string{"TERM": "xterm"}, true)
	checkLog("colored", takeLog())
	if !strings.ContainsRune(colored.stdout, '\x1b') {
		t.Fatal("TTY output has no ANSI color; color-gating checks would be vacuous")
	}
	if strings.ContainsRune(endpointIntelligenceSection(colored.stdout), '\x1b') {
		t.Fatalf("endpoint inventory contains ANSI color: %q", endpointIntelligenceSection(colored.stdout))
	}

	noColor := runCLIRealCrawlWithTTY(t, append(args("1"), "--no-color"), map[string]string{"TERM": "xterm"}, true)
	checkLog("--no-color", takeLog())
	if got := strings.Count(noColor.stdout, "\x1b"); got != 0 {
		t.Fatalf("--no-color output has %d ESC characters: %q", got, noColor.stdout)
	}

	noColorEnv := runCLIRealCrawlWithTTY(t, args("1"), map[string]string{"NO_COLOR": "1", "TERM": "xterm"}, true)
	checkLog("NO_COLOR", takeLog())
	if got := strings.Count(noColorEnv.stdout, "\x1b"); got != 0 {
		t.Fatalf("NO_COLOR output has %d ESC characters: %q", got, noColorEnv.stdout)
	}
}

func endpointIntelligenceSection(stdout string) string {
	start := strings.Index(stdout, "ENDPOINT INTELLIGENCE")
	if start < 0 {
		return ""
	}
	rest := stdout[start:]
	for _, marker := range []string{"\nFINDING SUMMARY", "\nNo findings match", "\nAnalysis:"} {
		if end := strings.Index(rest, marker); end >= 0 {
			return rest[:end]
		}
	}
	return rest
}

func endpointRowContaining(text, needle string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if !strings.Contains(line, needle) {
			continue
		}
		if i+1 < len(lines) && strings.HasPrefix(lines[i+1], "  ") {
			return line + "\n" + lines[i+1]
		}
		return line
	}
	return ""
}
