package gdpr

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

var gdprTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

type gdprClock struct{ now time.Time }

func (c gdprClock) Now() time.Time { return c.now }

func gdprResponse(pageURL, body string, cookies ...observation.Cookie) observation.Response {
	return observation.Response{
		URL:          pageURL,
		Method:       endpoint.MethodGET,
		StatusCode:   200,
		ContentType:  "text/html; charset=utf-8",
		Body:         []byte(body),
		Cookies:      cookies,
		DiscoveredAt: gdprTime,
	}
}

func gdprInput(observations ...observation.Response) core.ScanInput {
	endpoints := make([]endpoint.Endpoint, 0, len(observations))
	for _, obs := range observations {
		endpoints = append(endpoints, endpoint.Endpoint{
			URL:          obs.URL,
			Method:       endpoint.MethodGET,
			Source:       endpoint.SourceHTML,
			AuthContext:  endpoint.AuthAnonymous,
			DiscoveredAt: gdprTime,
			Classes:      []endpoint.Class{endpoint.ClassPage},
		})
	}
	return core.ScanInput{
		Endpoints:    endpoint.NewSnapshot(endpoints),
		Observations: observations,
		Clock:        gdprClock{now: gdprTime},
	}
}

func findingsByType(items []findings.Finding) map[findings.Indicator]findings.Finding {
	out := make(map[findings.Indicator]findings.Finding, len(items))
	for _, finding := range items {
		out[findings.Indicator(finding.Evidence.Details["finding_type"])] = finding
	}
	return out
}

func TestAnalyzePolicyConsentIndicators(t *testing.T) {
	body := `<html><body>
		<a href="/privacy">Privacy policy</a>
		<a href="/cookies">Cookie settings</a>
		<button>Accept all cookies</button>
	</body></html>`
	found, err := New().Analyze(context.Background(), gdprInput(gdprResponse("https://example.com/", body)))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 3 {
		t.Fatalf("findings = %+v, want privacy, cookie, and consent", found)
	}
	byType := findingsByType(found)
	for _, indicator := range []findings.Indicator{
		findings.GDPRPrivacyPolicy,
		findings.GDPRCookiePolicy,
		findings.GDPRConsentInterface,
	} {
		finding, ok := byType[indicator]
		if !ok {
			t.Fatalf("missing %s in %+v", indicator, found)
		}
		if finding.Module != "gdpr" {
			t.Fatalf("module = %q", finding.Module)
		}
		if finding.Status != findings.StatusDiscovered ||
			finding.Severity != findings.SeverityInformational ||
			finding.Confidence != findings.ConfidenceMedium {
			t.Fatalf("%s scoring = %s/%s/%s", indicator, finding.Status, finding.Severity, finding.Confidence)
		}
		if finding.Validated || finding.Status == findings.StatusValidated {
			t.Fatalf("passive finding was validated: %+v", finding)
		}
		for _, key := range []string{"detection_method", "source_url", "location", "observed", "cannot_conclude", "finding_type"} {
			if strings.TrimSpace(finding.Evidence.Details[key]) == "" {
				t.Fatalf("%s missing evidence detail %q: %+v", indicator, key, finding.Evidence.Details)
			}
		}
	}
	if got := byType[findings.GDPRPrivacyPolicy].Evidence.Details["markers"]; !strings.Contains(got, "link") && !strings.Contains(got, "text") {
		t.Fatalf("privacy markers = %q", got)
	}
	if got := byType[findings.GDPRConsentInterface].Evidence.Details["markers"]; got == "" {
		t.Fatal("consent markers are empty")
	}
}

func TestAnalyzeScriptCMPDetection(t *testing.T) {
	body := `<html><body><script src="https://cdn.cookiebot.com/cookiebot.js"></script>hello</body></html>`
	found, err := New().Analyze(context.Background(), gdprInput(gdprResponse("https://example.com/", body)))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	byType := findingsByType(found)
	finding, ok := byType[findings.GDPRConsentInterface]
	if !ok || len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	if finding.Evidence.Details["markers"] != "cmp" {
		t.Fatalf("markers = %q", finding.Evidence.Details["markers"])
	}
}

func TestAnalyzeAmbiguousText(t *testing.T) {
	body := `<html><body><p>We may use cookies to improve your experience.</p></body></html>`
	found, err := New().Analyze(context.Background(), gdprInput(gdprResponse("https://example.com/", body)))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v, want one ambiguous-text finding", found)
	}
	finding := found[0]
	if finding.Evidence.Details["finding_type"] != string(findings.GDPRAmbiguousText) {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != findings.StatusInconclusive ||
		finding.Severity != findings.SeverityInformational ||
		finding.Confidence != findings.ConfidenceLow {
		t.Fatalf("scoring = %s/%s/%s", finding.Status, finding.Severity, finding.Confidence)
	}
}

func TestAnalyzePolicySuppressesAmbiguousFinding(t *testing.T) {
	body := `<html><body><p>We may use cookies.</p><a href="/privacy">Privacy policy</a></body></html>`
	found, err := New().Analyze(context.Background(), gdprInput(gdprResponse("https://example.com/", body)))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	byType := findingsByType(found)
	if _, ok := byType[findings.GDPRAmbiguousText]; ok {
		t.Fatalf("ambiguous finding emitted alongside a policy: %+v", found)
	}
	if _, ok := byType[findings.GDPRPrivacyPolicy]; !ok {
		t.Fatalf("privacy finding missing: %+v", found)
	}
}

func TestAnalyzeNoIndicatorsAcrossMeaningfulCrawl(t *testing.T) {
	found, err := New().Analyze(context.Background(), gdprInput(
		gdprResponse("https://example.com/a", `<html><body>alpha</body></html>`),
		gdprResponse("https://example.com/b", `<html><body>beta</body></html>`),
		gdprResponse("https://example.com/c", `<html><body>gamma</body></html>`),
	))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v, want one", found)
	}
	finding := found[0]
	if finding.Evidence.Details["finding_type"] != string(findings.GDPRNoIndicators) {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != findings.StatusPotential ||
		finding.Severity != findings.SeverityLow ||
		finding.Confidence != findings.ConfidenceLow {
		t.Fatalf("scoring = %s/%s/%s", finding.Status, finding.Severity, finding.Confidence)
	}
	if finding.URL != "https://example.com/a" {
		t.Fatalf("URL = %q", finding.URL)
	}
	if finding.Evidence.Details["html_pages"] != "3" {
		t.Fatalf("details = %+v", finding.Evidence.Details)
	}
}

func TestAnalyzeNoIndicatorsRequiresMeaningfulCrawl(t *testing.T) {
	found, err := New().Analyze(context.Background(), gdprInput(
		gdprResponse("https://example.com/a", `<html><body>alpha</body></html>`),
		gdprResponse("https://example.com/b", `<html><body>beta</body></html>`),
	))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("findings = %+v, want none", found)
	}
}

func TestAnalyzeTrackingCookiesWithoutConsent(t *testing.T) {
	body := `<html><body>hello</body></html>`
	found, err := New().Analyze(context.Background(), gdprInput(
		gdprResponse("https://example.com/", body,
			observation.Cookie{Name: "_ga"},
			observation.Cookie{Name: "sessionid"},
			observation.Cookie{Name: "_fbp"},
		),
	))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v, want one", found)
	}
	finding := found[0]
	if finding.Evidence.Details["finding_type"] != string(findings.GDPRAdCookieNoConsent) {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != findings.StatusPotential ||
		finding.Severity != findings.SeverityLow ||
		finding.Confidence != findings.ConfidenceLow {
		t.Fatalf("scoring = %s/%s/%s", finding.Status, finding.Severity, finding.Confidence)
	}
	if finding.Evidence.Details["cookie_names"] != "_fbp, _ga" {
		t.Fatalf("cookie names = %q", finding.Evidence.Details["cookie_names"])
	}
	if finding.Evidence.Details["consent_interface_observed"] != "false" {
		t.Fatalf("details = %+v", finding.Evidence.Details)
	}
}

func TestAnalyzeTrackingCookiesWithConsentAreObservationOnly(t *testing.T) {
	body := `<html><body><button>Accept all cookies</button></body></html>`
	var observations []endpoint.Observation
	in := gdprInput(gdprResponse("https://example.com/", body, observation.Cookie{Name: "_ga"}))
	in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	byType := findingsByType(found)
	if _, ok := byType[findings.GDPRAdCookieNoConsent]; ok {
		t.Fatalf("ad-cookie finding emitted with consent interface: %+v", found)
	}
	if _, ok := byType[findings.GDPRConsentInterface]; !ok {
		t.Fatalf("consent finding missing: %+v", found)
	}
	if len(observations) != 1 || !strings.Contains(observations[0].Text, "ordering was not proven") {
		t.Fatalf("observations = %+v", observations)
	}
	if strings.Contains(observations[0].Text, "\x1b") {
		t.Fatalf("observation contains an escape character: %q", observations[0].Text)
	}
}

func TestAnalyzeNonTrackingCookieIsIgnored(t *testing.T) {
	found, err := New().Analyze(context.Background(), gdprInput(
		gdprResponse("https://example.com/", `<html><body>hello</body></html>`, observation.Cookie{Name: "sessionid"}),
	))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("findings = %+v, want none", found)
	}
}

func TestAnalyzeIgnoresNonHTMLResponses(t *testing.T) {
	obs := gdprResponse("https://example.com/api", `{"privacy":"privacy policy","consent":"accept all cookies"}`)
	obs.ContentType = "application/json"
	found, err := New().Analyze(context.Background(), gdprInput(obs))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("findings = %+v, want none", found)
	}
}

func TestAnalyzeDoesNotRetainRawBodyText(t *testing.T) {
	const canary = "GDPR_CANARY_SECRET"
	body := `<html><body><a href="/privacy">Privacy policy ` + canary + `</a><p>We may use cookies ` + canary + `</p></body></html>`
	found, err := New().Analyze(context.Background(), gdprInput(gdprResponse("https://example.com/", body)))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) == 0 {
		t.Fatal("expected at least one finding")
	}
	data, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), canary) {
		t.Fatalf("raw body text leaked into findings: %s", data)
	}
}

func TestAnalyzeSanitizesCookieNames(t *testing.T) {
	body := `<html><body>hello</body></html>`
	found, err := New().Analyze(context.Background(), gdprInput(
		gdprResponse("https://example.com/", body,
			observation.Cookie{Name: "_ga_\x1b[31m\nStatus: validated"},
		),
	))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	data, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(string(data), '\x1b') || strings.Contains(string(data), "\nStatus: validated") {
		t.Fatalf("cookie name was not sanitized: %s", data)
	}
}

func TestAnalyzeDeterministic(t *testing.T) {
	in := gdprInput(
		gdprResponse("https://example.com/b", `<html><body>beta</body></html>`),
		gdprResponse("https://example.com/a", `<html><body><a href="/privacy">Privacy policy</a></body></html>`),
		gdprResponse("https://example.com/c", `<html><body>gamma</body></html>`),
	)
	first, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	second, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(first) != len(second) || len(first) == 0 {
		t.Fatalf("findings = %+v / %+v", first, second)
	}
	for i := range first {
		if first[i].ID != second[i].ID {
			t.Fatalf("non-deterministic IDs: %q vs %q", first[i].ID, second[i].ID)
		}
	}
}

func TestAnalyzeMalformedHTML(t *testing.T) {
	bodies := []string{
		"",
		"<html><body><a href=",
		"<script>",
		"\x00\x01\x02",
		strings.Repeat("<a href='/privacy'>", 200),
	}
	for _, body := range bodies {
		found, err := New().Analyze(context.Background(), gdprInput(gdprResponse("https://example.com/", body)))
		if err != nil {
			t.Fatalf("Analyze(%q) error = %v", body, err)
		}
		for _, finding := range found {
			if finding.Module != "gdpr" || finding.ID == "" {
				t.Fatalf("malformed input produced an invalid finding: %+v", finding)
			}
		}
	}
}

func FuzzAnalyze(f *testing.F) {
	f.Add([]byte(`<html><a href="/privacy">Privacy policy</a></html>`))
	f.Add([]byte(""))
	f.Add([]byte("<script src='https://cdn.cookiebot.com/c.js'>"))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 64<<10 {
			t.Skip()
		}
		in := gdprInput(gdprResponse("https://example.com/", string(body)))
		first, err := New().Analyze(context.Background(), in)
		if err != nil {
			t.Fatalf("Analyze() error = %v", err)
		}
		second, err := New().Analyze(context.Background(), in)
		if err != nil {
			t.Fatalf("Analyze() error = %v", err)
		}
		if len(first) != len(second) {
			t.Fatalf("non-deterministic findings")
		}
		for i := range first {
			if first[i].ID != second[i].ID {
				t.Fatalf("non-deterministic findings")
			}
		}
	})
}
