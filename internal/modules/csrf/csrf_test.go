package csrf

import (
	"context"
	"strings"
	"testing"
	"time"

	"endeye/internal/core"
	"endeye/internal/endpoint"
	"endeye/internal/observation"
)

var csrfTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

type csrfClock struct{ now time.Time }

func (c csrfClock) Now() time.Time { return c.now }

func csrfPage(auth endpoint.AuthContext, forms []endpoint.Form) endpoint.Endpoint {
	return endpoint.Endpoint{
		URL:          "https://example.com/account",
		Method:       endpoint.MethodGET,
		Source:       endpoint.SourceHTML,
		AuthContext:  auth,
		DiscoveredAt: csrfTime,
		Forms:        forms,
		Classes:      []endpoint.Class{endpoint.ClassPage, endpoint.ClassForm},
	}
}

func csrfInput(forms []endpoint.Form) core.ScanInput {
	return csrfInputWith(csrfPage(endpoint.AuthAnonymous, forms), nil, nil)
}

func csrfInputWith(page endpoint.Endpoint, obs []observation.Response, scripts []observation.Script) core.ScanInput {
	if obs == nil {
		obs = []observation.Response{{
			URL:         page.URL,
			Method:      endpoint.MethodGET,
			StatusCode:  200,
			ContentType: "text/html",
			Cookies: []observation.Cookie{{
				Name: "session", SameSite: "Lax", Secure: true, HttpOnly: true,
			}},
			DiscoveredAt: csrfTime,
		}}
	}
	return core.ScanInput{
		Endpoints:    endpoint.NewSnapshot([]endpoint.Endpoint{page}),
		Observations: obs,
		Scripts:      scripts,
		Clock:        csrfClock{now: csrfTime},
	}
}

func TestAnalyzeStateChangingFormWithoutTokenUnauthenticated(t *testing.T) {
	form := endpoint.Form{
		Action:  "https://example.com/account/delete?token=SECRET",
		Method:  endpoint.MethodPOST,
		Enctype: "application/x-www-form-urlencoded",
		Parameters: []endpoint.Parameter{
			{Name: "confirm", Location: endpoint.LocationBody, Type: endpoint.TypeString},
			{Name: "mode", Location: endpoint.LocationBody, Type: endpoint.TypeString, Hidden: true},
		},
	}
	found, err := New().Analyze(context.Background(), csrfInput([]endpoint.Form{form}))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Status != "suspected" || finding.Severity != "low" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.URL != "https://example.com/account/delete" {
		t.Fatalf("URL = %q", finding.URL)
	}
	if finding.Parameter != "" {
		t.Fatalf("form-level finding should not have a single parameter: %q", finding.Parameter)
	}
	if finding.Evidence.Details["hidden_fields"] != "mode" {
		t.Fatalf("hidden fields = %q", finding.Evidence.Details["hidden_fields"])
	}
	if finding.Evidence.Details["auth_context"] != "anonymous" {
		t.Fatalf("auth context = %q", finding.Evidence.Details["auth_context"])
	}
	if finding.Validated || finding.Timestamp.IsZero() || finding.Evidence.Location == "" {
		t.Fatalf("finding invariants = %+v", finding)
	}
}

func TestAnalyzeStateChangingFormWithoutTokenAuthenticated(t *testing.T) {
	form := endpoint.Form{
		Action: "https://example.com/account/password",
		Method: endpoint.MethodPOST,
		Parameters: []endpoint.Parameter{
			{Name: "new_password", Location: endpoint.LocationBody, Type: endpoint.TypeString},
		},
	}
	found, err := New().Analyze(context.Background(), csrfInputWith(csrfPage(endpoint.AuthA, []endpoint.Form{form}), nil, nil))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Status != "suspected" || finding.Severity != "medium" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Evidence.Details["auth_context"] != "auth_a" {
		t.Fatalf("auth context = %q", finding.Evidence.Details["auth_context"])
	}
}

func TestAnalyzeStateChangingFormWithNamedTokenIsObservationOnly(t *testing.T) {
	form := endpoint.Form{
		Action: "https://example.com/account/save",
		Method: endpoint.MethodPOST,
		Parameters: []endpoint.Parameter{
			{Name: "csrf_token", Location: endpoint.LocationBody, Type: endpoint.TypeString, Hidden: true},
			{Name: "title", Location: endpoint.LocationBody, Type: endpoint.TypeString},
		},
	}
	var observations []endpoint.Observation
	in := csrfInput([]endpoint.Form{form})
	in.Observe = func(obs endpoint.Observation) { observations = append(observations, obs) }
	found, err := New().Analyze(context.Background(), in)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("token presence produced findings: %+v", found)
	}
	if len(observations) == 0 || !strings.Contains(observations[0].Text, "Anti-CSRF token indicator") {
		t.Fatalf("observations = %+v", observations)
	}
}

func TestAnalyzeRecognizesCustomNamedTokenStructurally(t *testing.T) {
	form := endpoint.Form{
		Action: "https://example.com/account/save",
		Method: endpoint.MethodPOST,
		Parameters: []endpoint.Parameter{
			{Name: "frobnicator", Location: endpoint.LocationBody, Type: endpoint.TypeString, Hidden: true, ValueLength: 32, ValueLooksRandom: true},
			{Name: "title", Location: endpoint.LocationBody, Type: endpoint.TypeString},
		},
	}
	found, err := New().Analyze(context.Background(), csrfInput([]endpoint.Form{form}))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("structural token produced findings: %+v", found)
	}
}

func TestAnalyzeRecognizesMetaToken(t *testing.T) {
	form := endpoint.Form{
		Action: "https://example.com/account/save",
		Method: endpoint.MethodPOST,
		Parameters: []endpoint.Parameter{
			{Name: "title", Location: endpoint.LocationBody, Type: endpoint.TypeString},
		},
	}
	page := csrfPage(endpoint.AuthAnonymous, []endpoint.Form{form})
	obs := []observation.Response{{
		URL:          page.URL,
		Method:       endpoint.MethodGET,
		StatusCode:   200,
		ContentType:  "text/html",
		Body:         []byte(`<html><head><meta name="csrf-token" content="abc123"></head></html>`),
		DiscoveredAt: csrfTime,
	}}
	found, err := New().Analyze(context.Background(), csrfInputWith(page, obs, nil))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("meta token produced findings: %+v", found)
	}
}

func TestAnalyzeRecognizesCustomHeaderMitigation(t *testing.T) {
	form := endpoint.Form{
		Action: "https://example.com/account/save",
		Method: endpoint.MethodPOST,
		Parameters: []endpoint.Parameter{
			{Name: "title", Location: endpoint.LocationBody, Type: endpoint.TypeString},
		},
	}
	page := csrfPage(endpoint.AuthAnonymous, []endpoint.Form{form})
	scripts := []observation.Script{{
		URL:       "https://example.com/app.js",
		SourceURL: page.URL,
		Source:    `fetch("/save", {headers: {"X-CSRF-Token": token}});`,
	}}
	found, err := New().Analyze(context.Background(), csrfInputWith(page, nil, scripts))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("header mitigation produced findings: %+v", found)
	}
}

func TestAnalyzeLoginFormWithoutTokenHasReducedSeverity(t *testing.T) {
	form := endpoint.Form{
		Action: "https://example.com/login",
		Method: endpoint.MethodPOST,
		Parameters: []endpoint.Parameter{
			{Name: "username", Location: endpoint.LocationBody, Type: endpoint.TypeString},
			{Name: "password", Location: endpoint.LocationBody, Type: endpoint.TypeString},
		},
	}
	found, err := New().Analyze(context.Background(), csrfInput([]endpoint.Form{form}))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Title != "Login, search, or logout form without an observed anti-CSRF token" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Severity != "low" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
	if !strings.Contains(finding.Evidence.Summary, "reduced") {
		t.Fatalf("evidence does not explain reduced impact: %q", finding.Evidence.Summary)
	}
}

func TestAnalyzeIgnoresGetFormsAndNonStateChangingMethods(t *testing.T) {
	forms := []endpoint.Form{
		{Action: "https://example.com/search", Method: endpoint.MethodGET},
		{Action: "https://example.com/head", Method: endpoint.MethodHEAD},
	}
	found, err := New().Analyze(context.Background(), csrfInput(forms))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("findings = %+v", found)
	}
}

func TestAnalyzeStateChangingGetForm(t *testing.T) {
	form := endpoint.Form{
		Action: "https://example.com/account/delete",
		Method: endpoint.MethodGET,
		Parameters: []endpoint.Parameter{
			{Name: "id", Location: endpoint.LocationQuery, Type: endpoint.TypeInteger},
		},
	}
	found, err := New().Analyze(context.Background(), csrfInput([]endpoint.Form{form}))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("findings = %+v", found)
	}
	finding := found[0]
	if finding.Status != "suspected" || finding.Severity != "medium" || finding.Confidence != "low" {
		t.Fatalf("finding = %+v", finding)
	}
}

func TestAnalyzeNonStateChangingPostIsObservationOnly(t *testing.T) {
	form := endpoint.Form{
		Action: "https://example.com/echo",
		Method: endpoint.MethodPOST,
		Parameters: []endpoint.Parameter{
			{Name: "message", Location: endpoint.LocationBody, Type: endpoint.TypeString},
		},
	}
	found, err := New().Analyze(context.Background(), csrfInput([]endpoint.Form{form}))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("non-state-changing POST produced findings: %+v", found)
	}
}

func TestAnalyzeCookieSameSiteFindings(t *testing.T) {
	tests := []struct {
		name       string
		cookie     observation.Cookie
		wantCount  int
		wantStatus string
		wantSev    string
		wantConf   string
	}{
		{
			name:       "missing SameSite",
			cookie:     observation.Cookie{Name: "sessionid", Secure: true, HttpOnly: true},
			wantCount:  1,
			wantStatus: "discovered",
			wantSev:    "informational",
			wantConf:   "medium",
		},
		{
			name:       "SameSite None Secure",
			cookie:     observation.Cookie{Name: "sessionid", SameSite: "None", Secure: true, HttpOnly: true},
			wantCount:  1,
			wantStatus: "discovered",
			wantSev:    "low",
			wantConf:   "medium",
		},
		{
			name:       "SameSite None insecure",
			cookie:     observation.Cookie{Name: "sessionid", SameSite: "None", Secure: false, HttpOnly: true},
			wantCount:  1,
			wantStatus: "discovered",
			wantSev:    "low",
			wantConf:   "medium",
		},
		{
			name:      "SameSite Lax mitigated",
			cookie:    observation.Cookie{Name: "sessionid", SameSite: "Lax", Secure: true, HttpOnly: true},
			wantCount: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			page := csrfPage(endpoint.AuthAnonymous, nil)
			obs := []observation.Response{{
				URL: page.URL, Method: endpoint.MethodGET, StatusCode: 200,
				Cookies: []observation.Cookie{tt.cookie}, DiscoveredAt: csrfTime,
			}}
			found, err := New().Analyze(context.Background(), csrfInputWith(page, obs, nil))
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			if len(found) != tt.wantCount {
				t.Fatalf("findings = %+v", found)
			}
			if tt.wantCount == 0 {
				return
			}
			finding := found[0]
			if string(finding.Status) != tt.wantStatus || string(finding.Severity) != tt.wantSev || string(finding.Confidence) != tt.wantConf {
				t.Fatalf("finding = %+v", finding)
			}
			if strings.Contains(finding.Evidence.Details["cookie_name"], "=") {
				t.Fatalf("cookie value leaked: %+v", finding.Evidence.Details)
			}
		})
	}
}

func TestAnalyzeMultipleFormsDeterministic(t *testing.T) {
	forms := []endpoint.Form{
		{Action: "https://example.com/account/delete", Method: endpoint.MethodPOST},
		{Action: "https://example.com/account/update", Method: endpoint.MethodPUT},
	}
	first, err := New().Analyze(context.Background(), csrfInput(forms))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	second, err := New().Analyze(context.Background(), csrfInput(forms))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(first) != 2 || len(second) != 2 {
		t.Fatalf("findings = %+v / %+v", first, second)
	}
	for i := range first {
		if first[i].ID != second[i].ID {
			t.Fatalf("non-deterministic IDs: %q vs %q", first[i].ID, second[i].ID)
		}
	}
}
