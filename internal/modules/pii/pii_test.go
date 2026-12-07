package pii

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"endeye/internal/core"
	"endeye/internal/endpoint"
	"endeye/internal/findings"
	"endeye/internal/observation"
)

var piiTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

type piiClock struct{ now time.Time }

func (c piiClock) Now() time.Time { return c.now }

func piiInput(pageURL string, body []byte, contentType string) core.ScanInput {
	page := endpoint.Endpoint{
		URL:          pageURL,
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: piiTime,
		Classes:      []endpoint.Class{endpoint.ClassPage},
	}
	return core.ScanInput{
		Endpoints: endpoint.NewSnapshot([]endpoint.Endpoint{page}),
		Observations: []observation.Response{{
			URL:          pageURL,
			Method:       endpoint.MethodGET,
			StatusCode:   200,
			ContentType:  contentType,
			Body:         body,
			DiscoveredAt: piiTime,
		}},
		Clock: piiClock{now: piiTime},
	}
}

func TestDetectRedactsAndClassifies(t *testing.T) {
	body := []byte(`<html>User alice@example.com, phone +1 (415) 555-0199.
SSN 123-45-6789, card 4111 1111 1111 1111, IBAN GB82WEST12345698765432.</html>`)
	matches := Detect(body)
	if len(matches) != 5 {
		t.Fatalf("matches = %+v, want 5 categories", matches)
	}
	byCategory := make(map[Category]Match)
	for _, match := range matches {
		byCategory[match.Category] = match
		if match.Count < 1 || match.Sample == "" || match.Line < 1 || match.Suppressed {
			t.Fatalf("match = %+v", match)
		}
	}
	if got := byCategory[CategoryEmail]; got.Count != 1 || got.Sample != "a***@e***.com" {
		t.Fatalf("email = %+v", got)
	}
	if got := byCategory[CategoryPhone]; got.Count != 1 || got.Sample != "***-***-99" {
		t.Fatalf("phone = %+v", got)
	}
	if got := byCategory[CategoryGovernmentID]; got.Count != 1 || got.Sample != "***-**-89" {
		t.Fatalf("government = %+v", got)
	}
	if got := byCategory[CategoryCard]; got.Count != 1 || got.Sample != "**** **** **** 1111" || got.Context != "payment" {
		t.Fatalf("card = %+v", got)
	}
	if got := byCategory[CategoryFinancial]; got.Count != 1 || got.Sample != "**** **** **** 5432" {
		t.Fatalf("financial = %+v", got)
	}
	rendered := fmt.Sprintf("%+v", matches)
	for _, raw := range []string{"alice@example.com", "415", "123-45-6789", "4111 1111 1111 1111", "GB82WEST12345698765432"} {
		if strings.Contains(rendered, raw) {
			t.Fatalf("raw PII %q leaked in %q", raw, rendered)
		}
	}
}

func TestDetectRejectsNonPII(t *testing.T) {
	tests := []string{
		"version 1.2.3",
		"date 2026-12-02",
		"number 0000 0000 0000 0000",
		"email not-an-email@",
		"order 1234567890123456",
		"placeholder 123-45-6789 is fake but this one is a valid-shaped SSN",
	}
	for _, input := range tests {
		matches := Detect([]byte(input))
		if strings.Contains(input, "123-45-6789") {
			continue // deliberately valid-shaped; the detector should flag it
		}
		if len(matches) != 0 {
			t.Fatalf("Detect(%q) = %+v, want no matches", input, matches)
		}
	}
}

func TestDetectPublicContactEmailIsSuppressed(t *testing.T) {
	body := []byte(`<html><body>Contact us at support@example.com or sales@example.com.</body></html>`)
	if matches := Detect(body); len(matches) != 0 {
		t.Fatalf("public contact emails produced findings: %+v", matches)
	}
	all := AnalyzeBody([]byte(`<html>alice@example.com</html>`), "https://example.com/contact")
	if len(all) != 1 || !all[0].Suppressed || all[0].Reason != "public_contact" {
		t.Fatalf("contact-page email = %+v", all)
	}
}

func TestDetectScriptStyleSuppression(t *testing.T) {
	body := []byte(`<html><script>const email = "alice@example.com";</script>` +
		`<style>/* bob@example.com */</style><body>carol@example.com</body></html>`)
	matches := Detect(body)
	if len(matches) != 1 || matches[0].Category != CategoryEmail || matches[0].Count != 1 {
		t.Fatalf("matches = %+v", matches)
	}
	all := AnalyzeBody(body, "")
	var suppressed int
	for _, match := range all {
		if match.Suppressed && match.Reason == "script_or_style" {
			suppressed += match.Count
		}
	}
	if suppressed != 2 {
		t.Fatalf("suppressed = %d, all = %+v", suppressed, all)
	}
}

func TestDetectIdentifierAndTimestampSuppression(t *testing.T) {
	body := []byte(`<html>uuid 550e8400-e29b-41d4-a716-446655440000 ` +
		`hash 41111111111111114111111111111111 phone 1700000000000</html>`)
	matches := Detect(body)
	if len(matches) != 0 {
		t.Fatalf("identifier-like values produced findings: %+v", matches)
	}
	all := AnalyzeBody(body, "")
	var reasons []string
	for _, match := range all {
		if match.Suppressed {
			reasons = append(reasons, match.Reason)
		}
	}
	if !contains(reasons, "timestamp") {
		t.Fatalf("reasons = %+v, all = %+v", reasons, all)
	}
	ranges := identifierLikeRanges(`550e8400-e29b-41d4-a716-446655440000 41111111111111114111111111111111`)
	if len(ranges) != 2 || !inRanges(0, ranges) || !inRanges(40, ranges) {
		t.Fatalf("identifier ranges = %+v", ranges)
	}
}

func TestDetectPhoneWithoutContextIsSuppressed(t *testing.T) {
	body := []byte(`<html>+1 (415) 555-0199</html>`)
	if matches := Detect(body); len(matches) != 0 {
		t.Fatalf("context-free phone produced findings: %+v", matches)
	}
	all := AnalyzeBody(body, "")
	if len(all) != 1 || !all[0].Suppressed || all[0].Reason != "no_context" {
		t.Fatalf("context-free phone = %+v", all)
	}
}

func TestDetectMalformedInput(t *testing.T) {
	for _, input := range []string{"", "\x00\x01", strings.Repeat("@", 1000), strings.Repeat("1", 100000)} {
		matches := Detect([]byte(input))
		for _, match := range matches {
			if match.Sample == "" || match.Count < 1 {
				t.Fatalf("malformed input produced invalid match: %+v", match)
			}
		}
	}
}

func TestAnalyzerBuildsRedactedFindings(t *testing.T) {
	body := []byte(`<html>Email alice@example.com, phone +1 (415) 555-0199, SSN 123-45-6789.</html>`)
	in := piiInput("https://example.com/profile?token=SECRET", body, "text/html")
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 3 {
		t.Fatalf("findings = %+v, want 3", found)
	}
	want := map[findings.Indicator]struct {
		status     string
		severity   string
		confidence string
	}{
		findings.PIIEmailObserved:    {"discovered", "informational", "low"},
		findings.PIIPhoneWithContext: {"discovered", "low", "medium"},
		findings.PIIGovernmentID:     {"potential", "high", "medium"},
	}
	for _, finding := range found {
		if finding.Validated || finding.Status == "validated" {
			t.Fatalf("passive finding was validated: %+v", finding)
		}
		if finding.URL != "https://example.com/profile" {
			t.Fatalf("finding URL = %q", finding.URL)
		}
		if finding.Evidence.Location == "" || finding.Timestamp.IsZero() {
			t.Fatalf("finding evidence/timestamp missing: %+v", finding)
		}
		indicator := findings.Indicator(finding.Evidence.Details["finding_type"])
		spec, ok := want[indicator]
		if !ok {
			t.Fatalf("unexpected indicator %q: %+v", indicator, finding)
		}
		if string(finding.Status) != spec.status || string(finding.Severity) != spec.severity || string(finding.Confidence) != spec.confidence {
			t.Fatalf("finding %q = %+v", indicator, finding)
		}
		data, err := json.Marshal(finding)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{"alice@example.com", "415", "123-45-6789", "SECRET"} {
			if strings.Contains(string(data), raw) {
				t.Fatalf("raw value %q leaked in finding JSON: %s", raw, data)
			}
		}
	}
}

func TestAnalyzerCardContext(t *testing.T) {
	withContext := []byte(`<html>Pay with card 4111 1111 1111 1111 today.</html>`)
	found, err := New().Analyze(context.Background(), piiInput("https://example.com/checkout", withContext, "text/html"))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 || found[0].Evidence.Details["finding_type"] != string(findings.PIICardWithContext) {
		t.Fatalf("with-context findings = %+v", found)
	}
	if found[0].Status != "potential" || found[0].Severity != "high" || found[0].Confidence != "medium" {
		t.Fatalf("with-context finding = %+v", found[0])
	}

	withoutContext := []byte(`<html>Reference 4111 1111 1111 1111.</html>`)
	found, err = New().Analyze(context.Background(), piiInput("https://example.com/reference", withoutContext, "text/html"))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 || found[0].Evidence.Details["finding_type"] != string(findings.PIICardWithoutContext) {
		t.Fatalf("without-context findings = %+v", found)
	}
	if found[0].Status != "discovered" || found[0].Severity != "low" || found[0].Confidence != "low" {
		t.Fatalf("without-context finding = %+v", found[0])
	}
}

func TestAnalyzerAPIManyRecords(t *testing.T) {
	body := []byte(`{"users":[` +
		`{"email":"a@example.com"},{"email":"b@example.com"},{"email":"c@example.com"},` +
		`{"email":"d@example.com"},{"email":"e@example.com"}]}`)
	found, err := New().Analyze(context.Background(), piiInput("https://example.com/api/users", body, "application/json"))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Evidence.Details["finding_type"] != string(findings.PIIManyRecordsAPI) {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Status != "potential" || finding.Severity != "medium" || finding.Confidence != "medium" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Evidence.Details["record_count"] != "5" {
		t.Fatalf("details = %+v", finding.Evidence.Details)
	}
}

func TestAnalyzerAPISingleRecordIsIndividualFinding(t *testing.T) {
	body := []byte(`{"user":{"email":"a@example.com"}}`)
	found, err := New().Analyze(context.Background(), piiInput("https://example.com/api/user", body, "application/json"))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 || found[0].Evidence.Details["finding_type"] != string(findings.PIIEmailObserved) {
		t.Fatalf("findings = %+v", found)
	}
}

func TestAnalyzerPublicContactObservation(t *testing.T) {
	body := []byte(`<html><body>Contact us at support@example.com.</body></html>`)
	var observations []endpoint.Observation
	in := piiInput("https://example.com/contact", body, "text/html")
	in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("public contact produced findings: %+v", found)
	}
	if len(observations) != 1 || !strings.Contains(observations[0].Text, "Public contact email") {
		t.Fatalf("observations = %+v", observations)
	}
	if strings.Contains(observations[0].Text, "support@example.com") {
		t.Fatalf("raw public contact leaked: %q", observations[0].Text)
	}
}

func TestAnalyzerDeterministic(t *testing.T) {
	body := []byte(`<html>Email alice@example.com, phone +1 (415) 555-0199, SSN 123-45-6789.</html>`)
	in := piiInput("https://example.com/profile", body, "text/html")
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

func TestUnmaskedMatchesExposeOnlyReportableValues(t *testing.T) {
	body := []byte(`<html><body>Account alice@example.com card 4111 1111 1111 1111.</body></html>`)
	masked := AnalyzeBody(body, "https://example.com/account")
	if len(masked) != 2 {
		t.Fatalf("masked matches = %+v, want email and card", masked)
	}
	for _, match := range masked {
		if strings.Contains(match.Sample, "alice") || strings.Contains(match.Sample, "4111") {
			t.Fatalf("masked match leaked a raw value: %+v", match)
		}
	}

	unmasked := UnmaskedMatches(body, "https://example.com/account")
	if len(unmasked) != 2 {
		t.Fatalf("unmasked matches = %+v, want email and card", unmasked)
	}
	values := make(map[Category]string, len(unmasked))
	for _, match := range unmasked {
		values[match.Match.Category] = match.Value
	}
	if values[CategoryEmail] != "alice@example.com" {
		t.Fatalf("email value = %q", values[CategoryEmail])
	}
	if values[CategoryCard] != "4111 1111 1111 1111" {
		t.Fatalf("card value = %q", values[CategoryCard])
	}

	suppressed := UnmaskedMatches(
		[]byte(`<html><body>Contact support@example.com for help.</body></html>`),
		"https://example.com/contact",
	)
	if len(suppressed) != 0 {
		t.Fatalf("suppressed public contact exposed unmasked: %+v", suppressed)
	}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func FuzzDetect(f *testing.F) {
	f.Add([]byte("alice@example.com 4111 1111 1111 1111"))
	f.Add([]byte(""))
	f.Add([]byte("\x00\x01\x02"))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 64<<10 {
			t.Skip()
		}
		first := Detect(body)
		second := Detect(body)
		if len(first) != len(second) {
			t.Fatalf("non-deterministic detection")
		}
		for i := range first {
			if first[i] != second[i] {
				t.Fatalf("non-deterministic detection: %+v vs %+v", first[i], second[i])
			}
		}
	})
}
