package integration

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/cli"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/modules/pii"
	"github.com/Vishalmani-11/EndEye/internal/observation"
	"github.com/Vishalmani-11/EndEye/internal/redact"
	"github.com/Vishalmani-11/EndEye/internal/reporting"
)

var canaryTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func assertNoCanary(t *testing.T, label, output string, canaries ...string) {
	t.Helper()
	for _, canary := range canaries {
		if strings.Contains(output, canary) {
			t.Fatalf("%s leaked canary %q: %q", label, canary, output)
		}
	}
}

func TestCanaryValuesNeverAppearUnmaskedInAnySink(t *testing.T) {
	const emailCanary = "canary.person@example.com"
	const cardCanary = "4111 1111 1111 1111"
	const cookieCanary = "COOKIE_CANARY_SECRET"
	const urlCanary = "URL_CANARY_SECRET"

	body := `<html><body>user ` + emailCanary + ` pay with card ` + cardCanary + `</body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Set-Cookie", "tracking="+cookieCanary+"; Path=/; SameSite=Lax")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	scopePath := writeScope(t, false, true, server.URL)
	dir := t.TempDir()
	canaries := []string{emailCanary, cardCanary, cookieCanary, urlCanary}

	jsonPath := filepath.Join(dir, "canary.json")
	jsonRun := runCLIRealCrawl(t, []string{
		"-u", server.URL + "/?token=" + urlCanary,
		"--scope", scopePath,
		"--depth", "0",
		"-V", "pii",
		"-O", jsonPath,
		"--no-color",
	})
	if jsonRun.code != cli.ExitFindings {
		t.Fatalf("JSON exit = %d, stdout = %q stderr = %q", jsonRun.code, jsonRun.stdout, jsonRun.stderr)
	}
	jsonData, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("ReadFile JSON: %v", err)
	}
	assertNoCanary(t, "terminal stdout", jsonRun.stdout, canaries...)
	assertNoCanary(t, "terminal stderr", jsonRun.stderr, canaries...)
	assertNoCanary(t, "JSON report", string(jsonData), canaries...)
	if strings.ContainsRune(jsonRun.stdout, '\x1b') || strings.ContainsRune(string(jsonData), '\x1b') {
		t.Fatal("canary run emitted an escape byte")
	}
	if !strings.Contains(string(jsonData), "**** **** **** 1111") ||
		!strings.Contains(string(jsonData), "c***@e***.com") {
		t.Fatalf("masked canary samples missing from JSON report: %s", jsonData)
	}

	htmlPath := filepath.Join(dir, "canary.html")
	htmlRun := runCLIRealCrawl(t, []string{
		"-u", server.URL + "/?token=" + urlCanary,
		"--scope", scopePath,
		"--depth", "0",
		"-V", "pii",
		"-O", htmlPath,
		"--no-color",
	})
	if htmlRun.code != cli.ExitFindings {
		t.Fatalf("HTML exit = %d, stdout = %q stderr = %q", htmlRun.code, htmlRun.stdout, htmlRun.stderr)
	}
	htmlData, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("ReadFile HTML: %v", err)
	}
	assertNoCanary(t, "HTML terminal stdout", htmlRun.stdout, canaries...)
	assertNoCanary(t, "HTML terminal stderr", htmlRun.stderr, canaries...)
	assertNoCanary(t, "HTML report", string(htmlData), canaries...)
	if strings.ContainsRune(string(htmlData), '\x1b') {
		t.Fatal("HTML report emitted an escape byte")
	}
	if !strings.Contains(string(htmlData), "**** **** **** 1111") {
		t.Fatalf("masked card sample missing from HTML report: %s", htmlData)
	}

	page := endpoint.Endpoint{
		URL:          server.URL + "/",
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: canaryTime,
		Classes:      []endpoint.Class{endpoint.ClassPage},
	}
	in := core.ScanInput{
		Endpoints: endpoint.NewSnapshot([]endpoint.Endpoint{page}),
		Observations: []observation.Response{{
			URL:         server.URL + "/",
			Method:      endpoint.MethodGET,
			StatusCode:  200,
			ContentType: "text/html; charset=utf-8",
			Body:        []byte(body),
			Cookies:     []observation.Cookie{{Name: "tracking"}},
		}},
		Clock: core.SystemClock{},
	}
	found, err := pii.New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("pii.Analyze() error = %v", err)
	}
	if len(found) == 0 {
		t.Fatal("PII analyzer produced no findings for canary body")
	}
	var txt bytes.Buffer
	txtReport := reporting.NewTXTReport().
		SetTarget(redact.URLOrigin(server.URL)).
		SetFindings(found).
		SetLimitations("passive only")
	if err := txtReport.Write(&txt); err != nil {
		t.Fatalf("TXT report Write() error = %v", err)
	}
	assertNoCanary(t, "TXT report", txt.String(), canaries...)
	if strings.ContainsRune(txt.String(), '\x1b') {
		t.Fatal("TXT report emitted an escape byte")
	}
	if !strings.Contains(txt.String(), "**** **** **** 1111") {
		t.Fatalf("masked card sample missing from TXT report: %s", txt.String())
	}

	errorRun := runCLI(t, []string{
		"-u", "https://example.com/?token=" + emailCanary,
		"--depth", cardCanary,
	}, nil)
	if errorRun.code != cli.ExitUsage {
		t.Fatalf("error exit = %d, stdout = %q stderr = %q", errorRun.code, errorRun.stdout, errorRun.stderr)
	}
	assertNoCanary(t, "error stdout", errorRun.stdout, canaries...)
	assertNoCanary(t, "error stderr", errorRun.stderr, canaries...)
}
