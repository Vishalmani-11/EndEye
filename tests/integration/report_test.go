package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/cli"
)

func TestRealCrawlSanitizesDisplayedFindingFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><body>search: hello</body></html>`)
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	reportPath := filepath.Join(t.TempDir(), "report.html")
	target := server.URL + "/?q=hello" +
		"&" + url.QueryEscape("\x1b[31mowned") + "=hello" +
		"&" + url.QueryEscape("q\n    Status: validated") + "=hello"
	got := runCLIRealCrawl(t, []string{
		"-u", target,
		"--scope", scopePath,
		"--depth", "0",
		"-V", "xss",
		"-O", reportPath,
		"--no-color",
		"--quiet",
	})
	if got.code != cli.ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if strings.ContainsRune(got.stdout, '\x1b') || strings.ContainsRune(got.stdout, '\r') {
		t.Fatalf("terminal output contains a control character: %q", got.stdout)
	}
	if strings.Contains(got.stdout, "\n    Status: validated\n") {
		t.Fatalf("parameter name forged a terminal status line: %q", got.stdout)
	}

	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if strings.ContainsRune(string(data), '\x1b') {
		t.Fatalf("HTML report contains a raw escape character: %q", data)
	}
}

func runCLIRealCrawlWithTTY(t *testing.T, args []string, env map[string]string, stdoutTTY bool) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	runner := cli.Runner{
		Version: "test-version",
		LookupEnv: func(key string) (string, bool) {
			value, ok := env[key]
			return value, ok
		},
		Stdout:      &stdout,
		Stderr:      &stderr,
		StdoutIsTTY: stdoutTTY,
	}
	code := runner.Run(context.Background(), args)
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func TestFindingColorOutputAndReportIntegrity(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><body>Pay with card 4111 1111 1111 1111 today.</body></html>`)
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	dir := t.TempDir()
	argsFor := func(reportPath string, extra ...string) []string {
		args := []string{
			"-u", server.URL,
			"--scope", scopePath,
			"--depth", "0",
			"-V", "pii",
			"-O", reportPath,
			"--quiet",
		}
		return append(args, extra...)
	}
	env := map[string]string{"TERM": "xterm"}

	coloredPath := filepath.Join(dir, "colored.json")
	colored := runCLIRealCrawlWithTTY(t, argsFor(coloredPath), env, true)
	if colored.code != cli.ExitFindings {
		t.Fatalf("colored exit = %d, stdout = %q stderr = %q", colored.code, colored.stdout, colored.stderr)
	}
	for _, want := range []string{
		"\x1b[93mpotential\x1b[0m",
		"\x1b[33mhigh\x1b[0m",
		"\x1b[93mmedium\x1b[0m",
	} {
		if !strings.Contains(colored.stdout, want) {
			t.Fatalf("colored stdout missing %q: %q", want, colored.stdout)
		}
	}
	if strings.Contains(colored.stdout, "\x1b[93potential") {
		t.Fatalf("status ANSI sequence is malformed: %q", colored.stdout)
	}

	coloredReport, err := os.ReadFile(coloredPath)
	if err != nil {
		t.Fatalf("ReadFile colored report: %v", err)
	}
	if bytes.Contains(coloredReport, []byte("\x1b[")) || bytes.Contains(coloredReport, []byte(`\u001b[`)) {
		t.Fatalf("colored report contains terminal color codes: %q", coloredReport)
	}
	var decoded struct {
		Findings []struct {
			Status   string `json:"status"`
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(coloredReport, &decoded); err != nil {
		t.Fatalf("invalid colored report JSON: %v", err)
	}
	if len(decoded.Findings) == 0 {
		t.Fatal("colored report contains no findings")
	}
	if decoded.Findings[0].Status != "potential" || decoded.Findings[0].Severity != "high" {
		t.Fatalf("report finding values were altered: %+v", decoded.Findings[0])
	}

	htmlPath := filepath.Join(dir, "colored.html")
	htmlColored := runCLIRealCrawlWithTTY(t, argsFor(htmlPath), env, true)
	if htmlColored.code != cli.ExitFindings {
		t.Fatalf("HTML colored exit = %d, stdout = %q stderr = %q", htmlColored.code, htmlColored.stdout, htmlColored.stderr)
	}
	htmlReport, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("ReadFile HTML report: %v", err)
	}
	if bytes.Contains(htmlReport, []byte("\x1b[")) {
		t.Fatalf("HTML report contains terminal color codes: %q", htmlReport)
	}

	noColorPath := filepath.Join(dir, "no-color.json")
	noColor := runCLIRealCrawlWithTTY(t, argsFor(noColorPath, "--no-color"), env, true)
	if noColor.code != cli.ExitFindings {
		t.Fatalf("--no-color exit = %d, stdout = %q stderr = %q", noColor.code, noColor.stdout, noColor.stderr)
	}
	if strings.Contains(noColor.stdout, "\x1b[") || !strings.Contains(noColor.stdout, "Status: potential") {
		t.Fatalf("--no-color output is not plain: %q", noColor.stdout)
	}

	noColorEnvPath := filepath.Join(dir, "no-color-env.json")
	noColorEnv := runCLIRealCrawlWithTTY(t, argsFor(noColorEnvPath), map[string]string{"TERM": "xterm", "NO_COLOR": "1"}, true)
	if strings.Contains(noColorEnv.stdout, "\x1b[") || !strings.Contains(noColorEnv.stdout, "Status: potential") {
		t.Fatalf("NO_COLOR output is not plain: %q", noColorEnv.stdout)
	}

	nonTTYPath := filepath.Join(dir, "non-tty.json")
	nonTTY := runCLIRealCrawlWithTTY(t, argsFor(nonTTYPath), env, false)
	if strings.Contains(nonTTY.stdout, "\x1b[") || !strings.Contains(nonTTY.stdout, "Status: potential") {
		t.Fatalf("non-TTY output is not plain: %q", nonTTY.stdout)
	}
}

func TestEndToEndRealCrawlWritesRedactedReport(t *testing.T) {
	const secret = "REPORT_SECRET"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><body>Pay with card 4111 1111 1111 1111 for alice@example.com</body></html>`)
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	reportPath := filepath.Join(t.TempDir(), "report.json")
	got := runCLIRealCrawl(t, []string{
		"-u", server.URL + "/?token=" + secret,
		"--scope", scopePath,
		"--depth", "0",
		"-O", reportPath,
		"--no-color",
	})
	if got.code != cli.ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if strings.Contains(got.stdout+got.stderr, secret) || strings.Contains(got.stdout+got.stderr, "alice@example.com") {
		t.Fatalf("secret leaked to terminal output:\nstdout=%s\nstderr=%s", got.stdout, got.stderr)
	}

	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("report was not written: %v", err)
	}
	if strings.Contains(string(data), secret) || strings.Contains(string(data), "alice@example.com") {
		t.Fatal("secret leaked into report")
	}
	var report struct {
		Target     string         `json:"target"`
		Mode       string         `json:"mode"`
		Scope      string         `json:"scope"`
		CrawlStats map[string]int `json:"crawl_stats"`
		Findings   []struct {
			Module string `json:"module"`
			Status string `json:"status"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if report.Target != server.URL || report.Mode != "passive" || report.Scope != "explicit" {
		t.Fatalf("report metadata = %+v", report)
	}
	if report.CrawlStats["pages"] < 1 || report.CrawlStats["endpoints"] < 1 {
		t.Fatalf("crawl stats = %+v", report.CrawlStats)
	}
	if len(report.Findings) == 0 {
		t.Fatal("report contains no findings")
	}
}
