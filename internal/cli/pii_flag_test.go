package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	piiFlagRawCard    = "4111 1111 1111 1111"
	piiFlagMaskedCard = "**** **** **** 1111"
)

func piiFlagServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><body>Pay with card `+piiFlagRawCard+` today.</body></html>`)
	}))
	t.Cleanup(server.Close)
	return server
}

func piiFlagArgs(serverURL, scopePath string, extra ...string) []string {
	args := []string{
		"-u", serverURL,
		"--scope", scopePath,
		"--depth", "0",
		"-V", "pii",
		"--no-color",
		"--quiet",
	}
	return append(args, extra...)
}

func runPIIFlagCLI(t *testing.T, args []string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	runner := Runner{
		Version:   "test-version",
		LookupEnv: func(string) (string, bool) { return "", false },
		Stdout:    &stdout,
		Stderr:    &stderr,
	}
	code := runner.Run(context.Background(), args)
	return code, stdout.String(), stderr.String()
}

func TestShowPIIDefaultsOffAndKeepsMasking(t *testing.T) {
	server := piiFlagServer(t)
	scopePath := selectorScope(t, server.URL)

	code, stdout, stderr := runPIIFlagCLI(t, piiFlagArgs(server.URL, scopePath))
	if code != ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
	}
	if strings.Contains(stdout, piiFlagRawCard) {
		t.Fatalf("default terminal output leaked the full value: %q", stdout)
	}
	if !strings.Contains(stdout, "Detail[sample]: "+piiFlagMaskedCard) {
		t.Fatalf("default terminal output lost the masked sample: %q", stdout)
	}
	if strings.Contains(stderr, showPIIWarning) {
		t.Fatalf("default run printed the --show-pii warning: %q", stderr)
	}

	code, stdout, stderr = runPIIFlagCLI(t, piiFlagArgs(server.URL, scopePath, "--show-pii=false"))
	if code != ExitFindings {
		t.Fatalf("explicit false exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
	}
	if strings.Contains(stdout, piiFlagRawCard) {
		t.Fatalf("--show-pii=false leaked the full value: %q", stdout)
	}
	if strings.Contains(stderr, showPIIWarning) {
		t.Fatalf("--show-pii=false printed the warning: %q", stderr)
	}
}

func TestShowPIIPrintsFullValueOnceAndKeepsMaskedSample(t *testing.T) {
	server := piiFlagServer(t)
	scopePath := selectorScope(t, server.URL)

	code, stdout, stderr := runPIIFlagCLI(t, piiFlagArgs(server.URL, scopePath, "--show-pii"))
	if code != ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
	}
	if got := strings.Count(stdout, piiFlagRawCard); got != 1 {
		t.Fatalf("full value printed %d times, want 1: %q", got, stdout)
	}
	if !strings.Contains(stdout, "Detail[unmasked_value]: "+piiFlagRawCard+"\n") {
		t.Fatalf("unmasked value line missing or has trailing whitespace: %q", stdout)
	}
	if !strings.Contains(stdout, "Detail[sample]: "+piiFlagMaskedCard) {
		t.Fatalf("masked sample line missing: %q", stdout)
	}
	if got := strings.Count(stderr, showPIIWarning); got != 1 {
		t.Fatalf("warning printed %d times, want exactly once: %q", got, stderr)
	}
}

func TestShowPIIDoesNotReachReports(t *testing.T) {
	server := piiFlagServer(t)
	scopePath := selectorScope(t, server.URL)

	for _, ext := range []string{".json", ".html", ".txt"} {
		t.Run(ext, func(t *testing.T) {
			reportPath := filepath.Join(t.TempDir(), "results"+ext)
			code, stdout, stderr := runPIIFlagCLI(t, piiFlagArgs(server.URL, scopePath,
				"--show-pii", "-O", reportPath))
			if code != ExitFindings {
				t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
			}
			if !strings.Contains(stdout, piiFlagRawCard) {
				t.Fatalf("terminal did not show the opted-in full value: %q", stdout)
			}
			if got := strings.Count(stderr, showPIIWarning); got != 1 {
				t.Fatalf("warning printed %d times, want exactly once: %q", got, stderr)
			}

			data, err := os.ReadFile(reportPath)
			if err != nil {
				t.Fatalf("ReadFile report: %v", err)
			}
			report := string(data)
			if strings.Contains(report, piiFlagRawCard) {
				t.Fatalf("%s report leaked the full value: %s", ext, report)
			}
			if strings.Contains(report, "unmasked_value") {
				t.Fatalf("%s report contains the terminal-only detail key: %s", ext, report)
			}
			if !strings.Contains(report, piiFlagMaskedCard) {
				t.Fatalf("%s report lost the masked sample: %s", ext, report)
			}
		})
	}
}

func TestShowPIIWarningPrintedExactlyOncePerRun(t *testing.T) {
	server := piiFlagServer(t)
	scopePath := selectorScope(t, server.URL)

	code, stdout, stderr := runPIIFlagCLI(t, piiFlagArgs(server.URL, scopePath, "--show-pii"))
	if code != ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", code, stdout, stderr)
	}
	if got := strings.Count(stderr, showPIIWarning); got != 1 {
		t.Fatalf("warning printed %d times, want exactly once: %q", got, stderr)
	}

	helpCode, helpOut, helpErr := runPIIFlagCLI(t, []string{"--help"})
	if helpCode != ExitClean {
		t.Fatalf("--help exit = %d, stderr = %q", helpCode, helpErr)
	}
	if !strings.Contains(helpOut, "--show-pii") {
		t.Fatalf("--help does not document --show-pii: %q", helpOut)
	}
	if strings.Contains(helpErr, showPIIWarning) {
		t.Fatalf("--help printed the warning banner: %q", helpErr)
	}
}
