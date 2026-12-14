package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/cli"
	"github.com/Vishalmani-11/EndEye/internal/config"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

type result struct {
	code   int
	stdout string
	stderr string
}

func stubCrawl(context.Context, config.Config, *scope.Manager) (cli.CrawlResult, error) {
	return cli.CrawlResult{Pages: 1, Endpoints: 1}, nil
}

func runCLI(t *testing.T, args []string, env map[string]string) result {
	t.Helper()
	return runCLIContext(t, context.Background(), args, env)
}

func runCLIContext(t *testing.T, ctx context.Context, args []string, env map[string]string) result {
	t.Helper()
	return runCLIWithCrawl(t, ctx, args, env, stubCrawl)
}

func runCLIWithCrawl(t *testing.T, ctx context.Context, args []string, env map[string]string, crawl func(context.Context, config.Config, *scope.Manager) (cli.CrawlResult, error)) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	runner := cli.Runner{
		Version: "test-version",
		LookupEnv: func(key string) (string, bool) {
			value, ok := env[key]
			return value, ok
		},
		Stdout: &stdout,
		Stderr: &stderr,
		Crawl:  crawl,
	}
	code := runner.Run(ctx, args)
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func runCLIRealCrawl(t *testing.T, args []string) result {
	t.Helper()
	return runCLIWithCrawl(t, context.Background(), args, nil, nil)
}

func writeScope(t *testing.T, allowActive bool, lab bool, targets ...string) string {
	t.Helper()
	profile := scope.Profile{
		Name:                   "integration-test",
		Authorized:             true,
		AuthorizationReference: "ENG-TEST",
		AllowActive:            allowActive,
		LabMode:                lab,
		Targets:                targets,
	}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVersion(t *testing.T) {
	got := runCLI(t, []string{"--version"}, nil)
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, "test-version") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	if strings.Contains(got.stdout, "-v,") {
		t.Fatalf("unexpected -v version shorthand: %q", got.stdout)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestRuntimeExitCode(t *testing.T) {
	var stderr bytes.Buffer
	runner := cli.Runner{
		Version:   "test-version",
		LookupEnv: func(string) (string, bool) { return "", false },
		Stdout:    failingWriter{},
		Stderr:    &stderr,
		Crawl:     stubCrawl,
	}
	code := runner.Run(context.Background(), []string{"-u", "https://example.com"})
	if code != cli.ExitRuntime {
		t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
	}
}

func TestDeadlineExitCode(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	got := runCLIContext(t, ctx, []string{"-u", "https://example.com"}, nil)
	if got.code != cli.ExitRuntime {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
}

func TestHelp(t *testing.T) {
	got := runCLI(t, []string{"--help"}, nil)
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	for _, want := range []string{"--active", "-V, --vulnerability", "-O, --output", "--scope", "-vul"} {
		if !strings.Contains(got.stdout, want) {
			t.Fatalf("help missing %q:\n%s", want, got.stdout)
		}
	}
	if strings.Contains(got.stdout, "-v, --version") {
		t.Fatal("version must not claim the -v shorthand")
	}
}

func TestPassiveDefaultsAndNoSecretOutput(t *testing.T) {
	got := runCLI(t, []string{"-u", "https://example.com/path?token=TOPSECRET", "--no-color"}, nil)
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, "Mode: passive") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	if !strings.Contains(got.stdout, "Modules: xss, csrf, gdpr, pii, redirect") {
		t.Fatalf("default modules missing: %q", got.stdout)
	}
	if strings.Contains(got.stdout+got.stderr, "TOPSECRET") {
		t.Fatal("query token leaked")
	}
	if strings.Contains(got.stdout, "\x1b[") {
		t.Fatal("ANSI color emitted with --no-color")
	}
	if !strings.Contains(got.stdout, "Crawl complete") {
		t.Fatalf("summary did not report crawl completion: %q", got.stdout)
	}
	if !strings.Contains(got.stdout, "Analysis: passive M3 analyzers only") {
		t.Fatalf("summary did not disclose analysis status: %q", got.stdout)
	}
	if !strings.Contains(got.stdout, "Findings: 0") {
		t.Fatalf("summary did not report findings count: %q", got.stdout)
	}
}

func TestLegacyVulAndShortAlias(t *testing.T) {
	got := runCLI(t, []string{"-u", "https://example.com", "-vul", "pii"}, nil)
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, "Modules: pii") {
		t.Fatalf("legacy -vul not applied: %q", got.stdout)
	}
	got = runCLI(t, []string{"-u", "https://example.com", "-V", "xss,gdpr"}, nil)
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, "Modules: xss, gdpr") {
		t.Fatalf("-V not applied: %q", got.stdout)
	}
}

func TestMutuallyExclusiveModes(t *testing.T) {
	got := runCLI(t, []string{"-u", "https://example.com", "--passive", "--active"}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "mutually exclusive") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestActiveRequiresScope(t *testing.T) {
	got := runCLI(t, []string{"-u", "https://example.com", "--active"}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "requires --scope") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestActiveScopeMustAllow(t *testing.T) {
	scopePath := writeScope(t, false, false, "https://example.com")
	got := runCLI(t, []string{"-u", "https://example.com", "--active", "--scope", scopePath}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stderr, "allow_active") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestActiveAllowed(t *testing.T) {
	scopePath := writeScope(t, true, false, "https://example.com")
	got := runCLI(t, []string{"-u", "https://example.com", "--active", "--scope", scopePath}, nil)
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stdout, "Mode: active") || !strings.Contains(got.stdout, "Scope: explicit") {
		t.Fatalf("stdout = %q", got.stdout)
	}
}

func TestActiveEnvRequiresExplicitFlag(t *testing.T) {
	scopePath := writeScope(t, true, false, "https://example.com")
	got := runCLI(t, []string{"-u", "https://example.com", "--scope", scopePath}, map[string]string{"ENDEYE_MODE": "active"})
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "explicit --active") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestConfigModeActiveWithExplicitFlag(t *testing.T) {
	scopePath := writeScope(t, true, false, "https://example.com")
	configPath := writeTemp(t, "config.json", `{
		"url":"https://example.com",
		"mode":"active",
		"scope":"`+scopePath+`"
	}`)
	got := runCLI(t, []string{"--config", configPath, "--active"}, nil)
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stdout, "Mode: active") {
		t.Fatalf("stdout = %q", got.stdout)
	}
}

func TestActivePrivateTargetBlocked(t *testing.T) {
	scopePath := writeScope(t, true, false, "http://127.0.0.1:8080")
	got := runCLI(t, []string{"-u", "http://127.0.0.1:8080/", "--active", "--scope", scopePath}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stderr, "SSRF") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestIACRequiresAuthProfiles(t *testing.T) {
	got := runCLI(t, []string{"-u", "https://example.com", "-V", "iac"}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "--auth-a") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestIACWithAuthProfiles(t *testing.T) {
	a := writeTemp(t, "a.json", `{}`)
	b := writeTemp(t, "b.json", `{}`)
	got := runCLI(t, []string{"-u", "https://example.com", "-V", "iac", "--auth-a", a, "--auth-b", b}, nil)
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, "Modules: iac") {
		t.Fatalf("stdout = %q", got.stdout)
	}
}

func TestMissingAuthFile(t *testing.T) {
	a := filepath.Join(t.TempDir(), "missing.json")
	b := writeTemp(t, "b.json", `{}`)
	got := runCLI(t, []string{"-u", "https://example.com", "-V", "iac", "--auth-a", a, "--auth-b", b}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "auth-a file") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestOutputExtension(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"report.txt", "REPORT.TXT"} {
		path := filepath.Join(dir, name)
		got := runCLI(t, []string{"-u", "https://example.com", "-O", path}, nil)
		if got.code != cli.ExitClean {
			t.Fatalf("TXT output %q: exit = %d, stderr = %q", name, got.code, got.stderr)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("synthetic crawl wrote %s", name)
		}
	}
	got := runCLI(t, []string{"-u", "https://example.com", "-O", filepath.Join(dir, "report.pdf")}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("PDF output: exit = %d, stderr = %q", got.code, got.stderr)
	}
	path := filepath.Join(dir, "report.json")
	got = runCLI(t, []string{"-u", "https://example.com", "-O", path}, nil)
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("crawl wrote a report file")
	}
}

func TestSecretValuesNeverEchoed(t *testing.T) {
	const urlSecret = "URL_SUPER_SECRET"
	const flagSecret = "FLAG_SUPER_SECRET"
	got := runCLI(t, []string{"-u", "https://user:" + urlSecret + "@example.com/?token=" + urlSecret}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d", got.code)
	}
	if strings.Contains(got.stdout+got.stderr, urlSecret) {
		t.Fatal("URL secret leaked")
	}

	got = runCLI(t, []string{"-u", "https://example.com", "--depth", flagSecret}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d", got.code)
	}
	if strings.Contains(got.stdout+got.stderr, flagSecret) {
		t.Fatal("invalid flag value leaked")
	}

	got = runCLI(t, []string{"-u", "https://example.com", flagSecret}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d", got.code)
	}
	if strings.Contains(got.stdout+got.stderr, flagSecret) {
		t.Fatal("positional secret leaked")
	}
}

func TestConfigPrecedenceVisibleInSummary(t *testing.T) {
	configPath := writeTemp(t, "config.json", `{"depth":3}`)
	got := runCLI(t, []string{
		"--config", configPath,
		"-u", "https://example.com",
		"--depth", "5",
	}, map[string]string{"ENDEYE_DEPTH": "4"})
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, "Depth: 5") {
		t.Fatalf("precedence failed: %q", got.stdout)
	}
}

func TestConfigFileError(t *testing.T) {
	got := runCLI(t, []string{"-u", "https://example.com", "--config", filepath.Join(t.TempDir(), "missing.json")}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
}

func TestScopeOutOfScope(t *testing.T) {
	scopePath := writeScope(t, false, false, "https://example.com")
	got := runCLI(t, []string{"-u", "https://evil.example/", "--scope", scopePath}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "outside the authorized scope") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestCookieFileMustExist(t *testing.T) {
	got := runCLI(t, []string{"-u", "https://example.com", "--cookie-file", filepath.Join(t.TempDir(), "missing.txt")}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
}

func TestAuthPairMustBeComplete(t *testing.T) {
	a := writeTemp(t, "a.json", `{}`)
	got := runCLI(t, []string{"-u", "https://example.com", "--auth-a", a}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
}

func TestProxyCredentialsRejectedWithoutLeak(t *testing.T) {
	const secret = "PROXY_SUPER_SECRET"
	got := runCLI(t, []string{"-u", "https://example.com", "--proxy", "http://user:" + secret + "@proxy.example:8080"}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if strings.Contains(got.stdout+got.stderr, secret) {
		t.Fatal("proxy secret leaked")
	}
}

func TestCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := runCLIContext(t, ctx, []string{"-u", "https://example.com"}, nil)
	if got.code != cli.ExitInterrupted {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "interrupted") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestUnknownFlagIsGeneric(t *testing.T) {
	const secret = "UNKNOWN_FLAG_SECRET"
	got := runCLI(t, []string{"--" + secret}, nil)
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if strings.Contains(got.stdout+got.stderr, secret) {
		t.Fatal("unknown flag name leaked into output")
	}
}

func TestEndToEndCrawlWithScope(t *testing.T) {
	var userAgent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgent = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><body>
			<form action="/login" method="post">
				<input name="user">
				<input type="password" name="pass">
			</form>
		</body></html>`)
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	got := runCLIRealCrawl(t, []string{
		"-u", server.URL + "/?token=TOPSECRET",
		"--scope", scopePath,
		"--depth", "0",
	})
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stdout, "Pages crawled: 1") {
		t.Fatalf("pages missing: %q", got.stdout)
	}
	if !strings.Contains(got.stdout, "Endpoints discovered: 2") {
		t.Fatalf("endpoints missing: %q", got.stdout)
	}
	if !strings.HasPrefix(userAgent, "EndEye/test-version") {
		t.Fatalf("User-Agent = %q", userAgent)
	}
	if strings.Contains(got.stdout+got.stderr, "TOPSECRET") {
		t.Fatal("target query secret leaked")
	}
}

func TestEndToEndPassiveFindingsAndNoPII(t *testing.T) {
	var postRequests atomic.Int64
	var scriptRequests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			postRequests.Add(1)
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><body>
				<a href="/search?q=hello">search</a>
				<a href="/profile">profile</a>
				<form action="/save" method="post"><input name="title"></form>
				<script src="/app.js"></script>
			</body></html>`)
		case "/search":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><body>hello</body></html>`)
		case "/profile":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><body>alice@example.com</body></html>`)
		case "/app.js":
			scriptRequests.Add(1)
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, `const q = location.hash; document.body.innerHTML = q; fetch("/api/users", {method:"POST"});`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	got := runCLIRealCrawl(t, []string{
		"-u", server.URL + "/?token=TOPSECRET",
		"--scope", scopePath,
		"--depth", "1",
	})
	if got.code != cli.ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	for _, want := range []string{
		"Pages crawled: 3",
		"Endpoints discovered: 4",
		"Forms analyzed: 1",
		"JavaScript files analyzed: 1",
		"JavaScript routes observed: 1",
		"JavaScript methods observed: 1",
		"Crawl errors: 0",
		"Script errors: 0",
		"Findings: 5",
		"Reflected input in an executable HTML context",
		"State-changing form without an observed anti-CSRF token in an unauthenticated context",
		"No privacy indicators observed across a meaningful crawl",
		"Email address pattern observed",
		"Potential DOM source-to-sink flow",
	} {
		if !strings.Contains(got.stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, got.stdout)
		}
	}
	for _, secret := range []string{"TOPSECRET", "alice@example.com", "Status: validated"} {
		if strings.Contains(got.stdout+got.stderr, secret) {
			t.Fatalf("sensitive or validated output %q leaked:\nstdout=%s\nstderr=%s", secret, got.stdout, got.stderr)
		}
	}
	if got := postRequests.Load(); got != 0 {
		t.Fatalf("POST requests = %d, want 0", got)
	}
	if got := scriptRequests.Load(); got != 1 {
		t.Fatalf("script requests = %d, want 1", got)
	}
}

func TestEndToEndExternalRedirectParameter(t *testing.T) {
	const secret = "REDIRECT_SECRET"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><body><a href="/go?next=https%3A%2F%2Fevil.example%2Fpath%3Ftoken%3D`+secret+`">go</a></body></html>`)
		case "/go":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><body>redirect landing</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	got := runCLIRealCrawl(t, []string{
		"-u", server.URL + "/",
		"--scope", scopePath,
		"--depth", "1",
	})
	// A URL-like parameter without an observed 3xx Location is a passive lead,
	// not a potential open redirect. It is informational and does not make the
	// run reportable.
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stdout, "Redirect parameter name observed without a destination") {
		t.Fatalf("redirect parameter lead missing:\n%s", got.stdout)
	}
	if strings.Contains(got.stdout, "Potential redirect to an out-of-scope destination") {
		t.Fatalf("parameter-only lead was reported as an observed redirect:\n%s", got.stdout)
	}
	if strings.Contains(got.stdout+got.stderr, secret) {
		t.Fatalf("redirect secret leaked:\nstdout=%s\nstderr=%s", got.stdout, got.stderr)
	}
}

func TestEndToEndBlockedRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/?token=REDIRECT_SECRET", http.StatusFound)
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	got := runCLIRealCrawl(t, []string{
		"-u", server.URL + "/",
		"--scope", scopePath,
		"--depth", "0",
	})
	if got.code != cli.ExitRuntime {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stderr, "outside the authorized scope") {
		t.Fatalf("stderr = %q", got.stderr)
	}
	if strings.Contains(got.stdout+got.stderr, "REDIRECT_SECRET") {
		t.Fatal("redirect secret leaked")
	}
}
