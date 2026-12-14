// Package csrf implements passive anti-CSRF indicator analysis. It never
// submits forms, creates state-changing requests, or tests token bypasses.
package csrf

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"golang.org/x/net/html"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

// Analyzer inspects already-discovered forms and cookie metadata.
type Analyzer struct{}

// New creates a passive CSRF analyzer.
func New() *Analyzer { return &Analyzer{} }

// Name implements core.Module.
func (*Analyzer) Name() string { return "csrf" }

// Description implements core.Module.
func (*Analyzer) Description() string {
	return "Passive state-changing form and anti-CSRF token indicators"
}

type formKind string

const (
	formGeneric formKind = "generic"
	formLogin   formKind = "login"
	formSearch  formKind = "search"
	formLogout  formKind = "logout"
)

type cookieFact struct {
	URL      string
	Method   endpoint.Method
	Name     string
	SameSite string
	Secure   bool
	HttpOnly bool
}

// Analyze implements core.Module.
func (a *Analyzer) Analyze(ctx context.Context, in core.ScanInput) ([]findings.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	metaTokens := metaTokenPages(in.Observations)
	headerMitigations, globalHeaderMitigation := scriptHeaderMitigations(in.Scripts)
	var out []findings.Finding
	seen := make(map[string]struct{})
	add := func(finding findings.Finding, err error) error {
		if err != nil {
			return err
		}
		if finding.ID == "" {
			return nil
		}
		if _, exists := seen[finding.ID]; exists {
			return nil
		}
		seen[finding.ID] = struct{}{}
		out = append(out, finding)
		return nil
	}

	for _, page := range in.Endpoints.All() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, form := range page.Forms {
			if err := a.analyzeForm(in, page, form, metaTokens, headerMitigations, globalHeaderMitigation, add); err != nil {
				return nil, fmt.Errorf("csrf: %w", err)
			}
		}
	}

	for _, cookie := range cookieFacts(in.Observations) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		finding, err := cookieFinding(in, cookie)
		if err != nil {
			return nil, fmt.Errorf("csrf: %w", err)
		}
		if err := add(finding, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (a *Analyzer) analyzeForm(in core.ScanInput, page endpoint.Endpoint, form endpoint.Form, metaTokens, headerMitigations map[string]bool, globalHeader bool, add func(findings.Finding, error) error) error {
	tokens, hidden, recognition := formFields(form.Parameters)
	kind := classifyForm(form)
	state := assessStateChanging(form)
	mitigated := len(tokens) > 0 || metaTokens[page.URL] || headerMitigations[page.URL] || globalHeader
	action := findings.SafeURL(form.Action)
	pageURL := findings.SafeURL(page.URL)
	location := "form on " + pageURL + " (action " + action + ")"
	authContext := string(page.AuthContext)
	details := map[string]string{
		"form_method":           string(form.Method),
		"form_enctype":          form.Enctype,
		"form_kind":             string(kind),
		"state_indicators":      strings.Join(state.indicators, ", "),
		"page":                  pageURL,
		"token_fields":          strings.Join(tokens, ","),
		"token_recognition":     recognition,
		"hidden_fields":         strings.Join(hidden, ","),
		"auth_context":          authContext,
		"origin_referer_checks": "not observed by the passive crawler",
	}

	if form.Method == endpoint.MethodGET {
		if !state.changing {
			in.RecordObservation(endpoint.Observation{
				URL:    page.URL,
				Method: endpoint.MethodGET,
				Text:   "GET form observed on " + action + " without state-changing indicators; not reported as a CSRF finding.",
			})
			return nil
		}
		if mitigated {
			in.RecordObservation(endpoint.Observation{
				URL:    page.URL,
				Method: endpoint.MethodGET,
				Text:   "State-changing GET form observed on " + action + " with a static anti-CSRF indicator; no finding emitted.",
			})
			return nil
		}
		evidence := findings.BuildEvidence(findings.EvidenceInput{
			DetectionMethod: "passive form-structure and method classification",
			SourceURL:       pageURL,
			Location:        location,
			Observed:        "A GET form contained state-changing indicators from " + indicatorSourceText(state) + " but no recognized anti-CSRF token. GET state changes are inherently cross-site request forgable.",
			Extra:           details,
		})
		finding, err := scoredFinding(in, findings.CSRFGetStateChanging, action, form.Method, "", evidence, "Never use GET for state-changing operations; require POST plus a validated per-session anti-CSRF token.")
		return add(finding, err)
	}

	if !stateChangingMethod(form.Method) {
		in.RecordObservation(endpoint.Observation{
			URL:    page.URL,
			Method: form.Method,
			Text:   "Form method " + string(form.Method) + " is not state-changing; not reported as a CSRF finding.",
		})
		return nil
	}

	if kind == formLogin || kind == formSearch || kind == formLogout {
		if mitigated {
			in.RecordObservation(endpoint.Observation{
				URL:    page.URL,
				Method: form.Method,
				Text:   "Reduced-impact " + string(kind) + " form observed on " + action + " with a static anti-CSRF indicator; no finding emitted.",
			})
			return nil
		}
		evidence := findings.BuildEvidence(findings.EvidenceInput{
			DetectionMethod: "passive form-structure and method classification",
			SourceURL:       pageURL,
			Location:        location,
			Observed:        "A " + string(kind) + " form was observed without a recognized anti-CSRF token. Login, search, and logout forms have reduced or different CSRF impact.",
			Extra:           details,
		})
		finding, err := scoredFinding(in, findings.CSRFLoginFormNoToken, action, form.Method, "", evidence, "Protect login and logout forms with a per-session token or a strict Origin check; login CSRF impact is lower than account-changing CSRF but still requires review.")
		return add(finding, err)
	}

	if !state.changing {
		in.RecordObservation(endpoint.Observation{
			URL:    page.URL,
			Method: form.Method,
			Text:   "Form observed on " + action + " without state-changing action or field indicators; not reported as a CSRF finding.",
		})
		return nil
	}

	if mitigated {
		in.RecordObservation(endpoint.Observation{
			URL:    page.URL,
			Method: form.Method,
			Text:   "Anti-CSRF token indicator observed on " + action + " (fields: " + strings.Join(tokens, ",") + "). Token presence does not prove server-side validation.",
		})
		return nil
	}

	indicator := findings.CSRFStateChangingNoTokenNoAuth
	observed := "A state-changing form was discovered without a recognized anti-CSRF token; indicators came from " + indicatorSourceText(state) + ". No authenticated context was observed, so the practical impact is reduced but unproven."
	if page.AuthContext != endpoint.AuthAnonymous {
		indicator = findings.CSRFStateChangingNoTokenAuth
		observed = "A state-changing form was discovered without a recognized anti-CSRF token in an authenticated context; indicators came from " + indicatorSourceText(state) + ". Token absence in one passive observation is not proof of exploitability."
	}
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive form-structure, token-field, and cookie-attribute analysis",
		SourceURL:       pageURL,
		Location:        location,
		Observed:        observed,
		Extra:           details,
	})
	finding, err := scoredFinding(in, indicator, action, form.Method, "", evidence, "Require a per-session unpredictable anti-CSRF token on every state-changing form and validate it server-side; also validate Origin/Referer and use SameSite cookies.")
	return add(finding, err)
}

func cookieFinding(in core.ScanInput, cookie cookieFact) (findings.Finding, error) {
	url := findings.SafeURL(cookie.URL)
	method := cookie.Method
	if !method.Valid() {
		method = endpoint.MethodGET
	}
	sameSite := strings.TrimSpace(cookie.SameSite)
	normalized := strings.ToLower(sameSite)
	location := "Set-Cookie header for " + url + " (cookie " + cookie.Name + ")"
	details := map[string]string{
		"cookie_name":  cookie.Name,
		"samesite":     displaySameSite(sameSite),
		"secure":       fmt.Sprintf("%t", cookie.Secure),
		"httponly":     fmt.Sprintf("%t", cookie.HttpOnly),
		"browser_note": "Modern browsers default to Lax-like behavior when SameSite is absent; this is not a vulnerability claim.",
	}
	switch normalized {
	case "", "not set", "unspecified":
		evidence := findings.BuildEvidence(findings.EvidenceInput{
			DetectionMethod: "passive Set-Cookie attribute analysis",
			SourceURL:       url,
			Location:        location,
			Observed:        "A session-like cookie was observed without an explicit SameSite attribute.",
			Extra:           details,
		})
		return scoredFinding(in, findings.CSRFSessionCookieNoSameSite, url, method, "", evidence, "Set SameSite=Lax or Strict on session cookies; do not rely on browser defaults.")
	case "none":
		if cookie.Secure {
			evidence := findings.BuildEvidence(findings.EvidenceInput{
				DetectionMethod: "passive Set-Cookie attribute analysis",
				SourceURL:       url,
				Location:        location,
				Observed:        "A session-like cookie was observed with SameSite=None and Secure.",
				Extra:           details,
			})
			return scoredFinding(in, findings.CSRFCookieSameSiteNoneSecure, url, method, "", evidence, "Use SameSite=Lax or Strict unless cross-site use is required; when None is required, set Secure and use an independent CSRF token.")
		}
		evidence := findings.BuildEvidence(findings.EvidenceInput{
			DetectionMethod: "passive Set-Cookie attribute analysis",
			SourceURL:       url,
			Location:        location,
			Observed:        "A session-like cookie was observed with SameSite=None but without Secure.",
			Extra:           details,
		})
		return scoredFinding(in, findings.CSRFCookieSameSiteNoneInsecure, url, method, "", evidence, "Set Secure on SameSite=None cookies and prefer Lax or Strict unless cross-site use is required.")
	default:
		in.RecordObservation(endpoint.Observation{
			URL:    cookie.URL,
			Method: method,
			Text:   "Session cookie " + cookie.Name + " sets SameSite=" + displaySameSite(sameSite) + "; no CSRF finding emitted for this attribute.",
		})
		return findings.Finding{}, nil
	}
}

func scoredFinding(in core.ScanInput, indicator findings.Indicator, url string, method endpoint.Method, parameter string, evidence findings.Evidence, remediation string) (findings.Finding, error) {
	rule, ok := findings.RuleFor(indicator)
	if !ok {
		return findings.Finding{}, fmt.Errorf("unknown scoring indicator %q", indicator)
	}
	if !rule.Finding {
		return findings.Finding{}, nil
	}
	params := findings.ApplyRule(rule, findings.Params{
		Module:      "csrf",
		URL:         url,
		Method:      method,
		Parameter:   parameter,
		Evidence:    evidence,
		Remediation: remediation,
		Timestamp:   in.Now(),
	})
	return findings.New(params)
}

func stateChangingMethod(method endpoint.Method) bool {
	switch method {
	case endpoint.MethodPOST, endpoint.MethodPUT, endpoint.MethodPATCH, endpoint.MethodDELETE:
		return true
	default:
		return false
	}
}

type stateAssessment struct {
	changing   bool
	indicators []string
	fromFields bool
	fromPath   bool
}

var stateKeywords = []string{
	"delete", "remove", "update", "modify", "edit", "save", "create", "add",
	"transfer", "payment", "pay", "checkout", "order", "cancel", "refund",
	"password", "email", "settings", "profile", "account", "billing", "address",
	"subscribe", "unsubscribe", "upload", "invite", "revoke", "grant", "reset",
	"confirm", "activate", "deactivate", "enable", "disable", "approve",
	"reject", "assign", "role", "permission", "username", "phone", "comment",
	"reply", "post", "publish", "archive", "restore", "purge", "destroy",
}

// getFormActionVerbs are the only field-name indicators that can make a GET
// form state-changing. Nouns such as email or account never qualify on their
// own, and a GET action path is never used as evidence.
var getFormActionVerbs = []string{
	"delete", "remove", "update", "modify", "edit", "save", "create", "add",
	"transfer", "cancel", "refund", "reset", "approve", "reject", "revoke",
	"grant", "assign", "purge", "destroy", "restore", "archive", "publish",
	"subscribe", "unsubscribe", "activate", "deactivate", "enable", "disable",
	"confirm", "invite", "checkout", "pay",
}

type stateIndicator struct {
	keyword string
	source  string
}

func assessStateChanging(form endpoint.Form) stateAssessment {
	var found []stateIndicator
	if form.Method == endpoint.MethodGET {
		found = fieldStateIndicators(form.Parameters, getFormActionVerbs)
	} else {
		found = fieldStateIndicators(form.Parameters, stateKeywords)
		if stateChangingMethod(form.Method) {
			found = append(found, pathStateIndicators(form.Action, stateKeywords)...)
		}
	}
	found = uniqueStateIndicators(found)
	sort.Slice(found, func(i, j int) bool {
		if found[i].keyword != found[j].keyword {
			return found[i].keyword < found[j].keyword
		}
		return found[i].source < found[j].source
	})
	assessment := stateAssessment{changing: len(found) > 0}
	for _, indicator := range found {
		assessment.indicators = append(assessment.indicators, indicator.keyword+"("+indicator.source+")")
		switch indicator.source {
		case "field":
			assessment.fromFields = true
		case "path":
			assessment.fromPath = true
		}
	}
	return assessment
}

func fieldStateIndicators(params []endpoint.Parameter, keywords []string) []stateIndicator {
	var out []stateIndicator
	for _, param := range params {
		name := strings.ToLower(strings.TrimSpace(param.Name))
		if name == "" {
			continue
		}
		for _, keyword := range keywords {
			if containsWord(name, keyword) {
				out = append(out, stateIndicator{keyword: keyword, source: "field"})
			}
		}
	}
	return out
}

// pathStateIndicators inspects only the action path. Host, port, and query are
// never evidence. Numeric, UUID, and {placeholder} segments are ignored.
func pathStateIndicators(action string, keywords []string) []stateIndicator {
	parsed, err := url.Parse(strings.TrimSpace(action))
	if err != nil {
		return nil
	}
	var out []stateIndicator
	for _, segment := range strings.Split(parsed.Path, "/") {
		segment = strings.TrimSpace(segment)
		if segment == "" || ignoredPathSegment(segment) {
			continue
		}
		words := strings.FieldsFunc(segment, func(r rune) bool {
			switch r {
			case '/', '-', '_', '.', ',':
				return true
			default:
				return false
			}
		})
		for _, word := range words {
			word = strings.ToLower(strings.TrimSpace(word))
			if word == "" || isNumericSegment(word) {
				continue
			}
			for _, keyword := range keywords {
				if containsWord(word, keyword) {
					out = append(out, stateIndicator{keyword: keyword, source: "path"})
				}
			}
		}
	}
	return out
}

func ignoredPathSegment(segment string) bool {
	return strings.ContainsAny(segment, "{}") || isNumericSegment(segment) || isUUID(segment)
}

func isNumericSegment(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func isUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if value[i] != '-' {
				return false
			}
			continue
		}
		c := value[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func uniqueStateIndicators(in []stateIndicator) []stateIndicator {
	seen := make(map[stateIndicator]struct{}, len(in))
	out := make([]stateIndicator, 0, len(in))
	for _, indicator := range in {
		if _, exists := seen[indicator]; exists {
			continue
		}
		seen[indicator] = struct{}{}
		out = append(out, indicator)
	}
	return out
}

func indicatorSourceText(state stateAssessment) string {
	switch {
	case state.fromFields && state.fromPath:
		return "field names and the action path"
	case state.fromPath:
		return "the action path"
	case state.fromFields:
		return "field names"
	default:
		return "no recognized source"
	}
}

func containsWord(haystack, word string) bool {
	index := 0
	for {
		pos := strings.Index(haystack[index:], word)
		if pos < 0 {
			return false
		}
		pos += index
		beforeOK := pos == 0 || !isWordByte(haystack[pos-1])
		end := pos + len(word)
		afterOK := end >= len(haystack) || !isWordByte(haystack[end])
		if beforeOK && afterOK {
			return true
		}
		index = pos + 1
	}
}

func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_'
}

func classifyForm(form endpoint.Form) formKind {
	action := strings.ToLower(form.Action)
	fields := make(map[string]bool, len(form.Parameters))
	for _, param := range form.Parameters {
		fields[strings.ToLower(strings.TrimSpace(param.Name))] = true
	}
	has := func(names ...string) bool {
		for _, name := range names {
			if fields[name] {
				return true
			}
		}
		return false
	}
	if containsAny(action, "logout", "signout", "sign-out", "log-out") {
		return formLogout
	}
	if containsAny(action, "login", "signin", "sign-in", "log-in", "oauth", "sso") ||
		(has("password") && has("username", "user", "email")) {
		return formLogin
	}
	if containsAny(action, "search", "find", "query") || has("q", "query", "search") {
		return formSearch
	}
	return formGeneric
}

func containsAny(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func formFields(params []endpoint.Parameter) (tokens, hidden []string, recognition string) {
	recognized := make(map[string]string)
	for _, param := range params {
		name := strings.TrimSpace(param.Name)
		normalized := normalizeTokenName(name)
		switch {
		case isTokenName(normalized):
			tokens = append(tokens, name)
			recognized[name] = "name"
		case param.Hidden && param.ValueLooksRandom:
			tokens = append(tokens, name)
			recognized[name] = "structure"
		}
		if param.Hidden {
			hidden = append(hidden, name)
		}
	}
	sort.Strings(tokens)
	sort.Strings(hidden)
	parts := make([]string, 0, len(tokens))
	for _, name := range tokens {
		parts = append(parts, name+"="+recognized[name])
	}
	return tokens, hidden, strings.Join(parts, ",")
}

func normalizeTokenName(name string) string {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	return normalized
}

func isTokenName(name string) bool {
	switch name {
	case "csrf", "csrf_token", "_csrf", "csrfmiddlewaretoken", "authenticity_token",
		"xsrf_token", "__requestverificationtoken", "requestverificationtoken",
		"__csrf", "_token":
		return true
	}
	return strings.Contains(name, "csrf") || strings.Contains(name, "xsrf") || strings.Contains(name, "authenticity")
}

func cookieFacts(observations []observation.Response) []cookieFact {
	seen := make(map[string]struct{})
	var out []cookieFact
	for _, obs := range observations {
		for _, cookie := range obs.Cookies {
			if !sessionCookie(cookie.Name) {
				continue
			}
			key := obs.URL + "\x00" + cookie.Name + "\x00" + cookie.SameSite +
				fmt.Sprintf("\x00%t\x00%t", cookie.Secure, cookie.HttpOnly)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, cookieFact{
				URL: obs.URL, Method: obs.Method, Name: cookie.Name,
				SameSite: cookie.SameSite, Secure: cookie.Secure, HttpOnly: cookie.HttpOnly,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func sessionCookie(name string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	for _, prefix := range []string{"ga", "gid", "fbp", "utm", "consent", "cookieyes", "optanon", "intercom", "hubspot"} {
		if strings.HasPrefix(normalized, prefix) {
			return false
		}
	}
	for _, marker := range []string{"session", "sess", "sid", "auth", "jwt"} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}

func displaySameSite(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "not set"
	}
	return value
}

// metaTokenPages finds pages with a non-empty meta CSRF token. Values are never
// retained; only the page URL and a boolean are recorded.
func metaTokenPages(observations []observation.Response) map[string]bool {
	out := make(map[string]bool)
	for _, obs := range observations {
		if len(obs.Body) == 0 {
			continue
		}
		if metaTokenInBody(obs.Body) {
			out[obs.URL] = true
			if safe, ok := findings.SafeURLValue(obs.URL); ok {
				out[safe] = true
			}
		}
	}
	return out
}

func metaTokenInBody(body []byte) bool {
	tokenizer := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch tokenizer.Next() {
		case html.ErrorToken:
			return false
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := tokenizer.TagName()
			if string(name) != "meta" || !hasAttr {
				continue
			}
			metaName, content := "", ""
			for {
				key, value, more := tokenizer.TagAttr()
				switch strings.ToLower(string(key)) {
				case "name", "property":
					metaName = string(value)
				case "content":
					content = string(value)
				}
				if !more {
					break
				}
			}
			if strings.TrimSpace(content) == "" {
				continue
			}
			normalized := normalizeTokenName(metaName)
			if strings.Contains(normalized, "csrf") || strings.Contains(normalized, "xsrf") || strings.Contains(normalized, "authenticity") {
				return true
			}
		}
	}
}

// scriptHeaderMitigations finds static evidence of custom CSRF headers in
// discovered JavaScript. The header names are indicators, not proof that the
// server validates them.
func scriptHeaderMitigations(scripts []observation.Script) (map[string]bool, bool) {
	out := make(map[string]bool)
	global := false
	for _, script := range scripts {
		lower := strings.ToLower(script.Source)
		if !strings.Contains(lower, "x-csrf-token") &&
			!strings.Contains(lower, "x-xsrf-token") &&
			!strings.Contains(lower, "x-requested-with") {
			continue
		}
		if script.SourceURL != "" {
			out[script.SourceURL] = true
			if safe, ok := findings.SafeURLValue(script.SourceURL); ok {
				out[safe] = true
			}
		} else {
			global = true
		}
	}
	return out, global
}
