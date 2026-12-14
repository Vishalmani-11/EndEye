// Package gdpr reports technical privacy-risk indicators from already-fetched
// responses. It never declares legal non-compliance and never stores raw page
// text, cookie values, or personal data.
package gdpr

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/html"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

// meaningfulHTMLPages is the minimum number of distinct successfully fetched
// HTML pages before a crawl is considered meaningful enough to report that no
// privacy indicators were observed. A single landing page is too weak a basis.
const meaningfulHTMLPages = 3

// Analyzer identifies observable privacy-policy, cookie, and consent
// indicators. It is intentionally conservative: every result is an indicator
// requiring human review, never a legal conclusion.
type Analyzer struct{}

// New creates a passive GDPR/privacy indicator analyzer.
func New() *Analyzer { return &Analyzer{} }

// Name implements core.Module.
func (*Analyzer) Name() string { return "gdpr" }

// Description implements core.Module.
func (*Analyzer) Description() string {
	return "Passive privacy-policy, cookie-policy, and consent indicators; requires human review"
}

type pageSignals struct {
	privacyPolicy    bool
	cookiePolicy     bool
	consentInterface bool
	ambiguousText    bool
	markers          map[string]struct{}
}

func (s *pageSignals) mark(kind, label string) {
	if s.markers == nil {
		s.markers = make(map[string]struct{})
	}
	s.markers[kind+":"+label] = struct{}{}
}

func (s *pageSignals) addPrivacy(label string) {
	s.privacyPolicy = true
	s.mark("privacy", label)
}

func (s *pageSignals) addCookie(label string) {
	s.cookiePolicy = true
	s.mark("cookie", label)
}

func (s *pageSignals) addConsent(label string) {
	s.consentInterface = true
	s.mark("consent", label)
}

func (s *pageSignals) addAmbiguous(label string) {
	s.ambiguousText = true
	s.mark("ambiguous", label)
}

func (s *pageSignals) merge(other pageSignals) {
	s.privacyPolicy = s.privacyPolicy || other.privacyPolicy
	s.cookiePolicy = s.cookiePolicy || other.cookiePolicy
	s.consentInterface = s.consentInterface || other.consentInterface
	s.ambiguousText = s.ambiguousText || other.ambiguousText
	if len(other.markers) == 0 {
		return
	}
	if s.markers == nil {
		s.markers = make(map[string]struct{}, len(other.markers))
	}
	for marker := range other.markers {
		s.markers[marker] = struct{}{}
	}
}

func (s pageSignals) any() bool {
	return s.privacyPolicy || s.cookiePolicy || s.consentInterface || s.ambiguousText
}

func (s pageSignals) markersFor(kind string) []string {
	prefix := kind + ":"
	var out []string
	for marker := range s.markers {
		if strings.HasPrefix(marker, prefix) {
			out = append(out, strings.TrimPrefix(marker, prefix))
		}
	}
	sort.Strings(out)
	return out
}

type page struct {
	url      string
	method   endpoint.Method
	response observation.Response
	signals  pageSignals
	html     bool
}

// Analyze implements core.Module.
func (a *Analyzer) Analyze(ctx context.Context, in core.ScanInput) ([]findings.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	pages := make([]page, 0, len(in.Observations))
	for _, obs := range in.Observations {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		safeURL, ok := findings.SafeURLValue(obs.URL)
		if !ok {
			continue
		}
		item := page{
			url:      safeURL,
			method:   methodOrGet(obs.Method),
			response: obs,
			html:     isHTMLResponse(obs),
		}
		if item.html && len(obs.Body) > 0 {
			item.signals = inspectPage(obs.Body)
		}
		pages = append(pages, item)
	}
	if len(pages) == 0 {
		return nil, nil
	}

	sort.SliceStable(pages, func(i, j int) bool {
		if pages[i].url != pages[j].url {
			return pages[i].url < pages[j].url
		}
		if pages[i].method != pages[j].method {
			return pages[i].method < pages[j].method
		}
		return len(pages[i].response.Body) < len(pages[j].response.Body)
	})
	pages = compactPages(pages)

	var out []findings.Finding
	appendFinding := func(indicator findings.Indicator, source page, observed string, extra map[string]string, remediation string) error {
		finding, err := buildFinding(in, indicator, source, observed, extra, remediation)
		if err != nil {
			return err
		}
		if finding.ID == "" {
			return nil
		}
		out = append(out, finding)
		return nil
	}

	if source, count := firstSignalPage(pages, func(s pageSignals) bool { return s.privacyPolicy }); count > 0 {
		extra := signalDetails(source, "privacy", count)
		if err := appendFinding(
			findings.GDPRPrivacyPolicy,
			source,
			"A privacy-policy link or text indicator was observed on "+strconv.Itoa(count)+" crawled HTML page(s).",
			extra,
			"Ensure the privacy policy is current, easy to find, and accurately describes the personal data actually collected and shared. This passive indicator is not a compliance determination.",
		); err != nil {
			return nil, fmt.Errorf("gdpr: %w", err)
		}
	}

	if source, count := firstSignalPage(pages, func(s pageSignals) bool { return s.cookiePolicy }); count > 0 {
		extra := signalDetails(source, "cookie", count)
		if err := appendFinding(
			findings.GDPRCookiePolicy,
			source,
			"A cookie-policy or cookie-settings indicator was observed on "+strconv.Itoa(count)+" crawled HTML page(s).",
			extra,
			"Ensure the cookie policy lists the cookies actually used, their purposes, and retention, and that it is linked from every page that sets non-essential cookies.",
		); err != nil {
			return nil, fmt.Errorf("gdpr: %w", err)
		}
	}

	if source, count := firstSignalPage(pages, func(s pageSignals) bool { return s.consentInterface }); count > 0 {
		extra := signalDetails(source, "consent", count)
		if err := appendFinding(
			findings.GDPRConsentInterface,
			source,
			"A consent-interface or consent-management indicator was observed on "+strconv.Itoa(count)+" crawled HTML page(s).",
			extra,
			"Verify that non-essential cookies are set only after valid consent, that rejection is as easy as acceptance, and that consent choices are honored across the site.",
		); err != nil {
			return nil, fmt.Errorf("gdpr: %w", err)
		}
	}

	consentObserved := false
	for _, item := range pages {
		if item.signals.consentInterface {
			consentObserved = true
			break
		}
	}

	trackingPages, trackingNames := trackingCookiePages(pages)
	if len(trackingPages) > 0 {
		names := strings.Join(trackingNames, ", ")
		if consentObserved {
			for _, item := range trackingPages {
				in.RecordObservation(endpoint.Observation{
					URL:    item.url,
					Method: item.method,
					Text: "Analytics or advertising cookie names were observed with a consent interface elsewhere in the crawl; " +
						"cookie ordering was not proven. Names: " + findings.SanitizeDisplay(names) + ".",
				})
			}
		} else {
			source := trackingPages[0]
			extra := map[string]string{
				"cookie_names":               names,
				"responses_observed":         strconv.Itoa(len(trackingPages)),
				"consent_interface_observed": "false",
				"first_response":             source.url,
				"analytics_or_advertising":   "true",
				"cookie_values_not_retained": "true",
			}
			if err := appendFinding(
				findings.GDPRAdCookieNoConsent,
				source,
				"Analytics or advertising cookie names were set on "+strconv.Itoa(len(trackingPages))+
					" crawled response(s), and no consent interface was observed anywhere in the crawl.",
				extra,
				"Audit when each cookie is set. Deploy non-essential analytics and advertising cookies only after valid consent, and document any strictly necessary cookies.",
			); err != nil {
				return nil, fmt.Errorf("gdpr: %w", err)
			}
		}
	}

	hasDefinitive := false
	for _, item := range pages {
		if item.signals.privacyPolicy || item.signals.cookiePolicy || item.signals.consentInterface {
			hasDefinitive = true
			break
		}
	}
	if !hasDefinitive {
		if source, count := firstSignalPage(pages, func(s pageSignals) bool { return s.ambiguousText }); count > 0 {
			extra := signalDetails(source, "ambiguous", count)
			if err := appendFinding(
				findings.GDPRAmbiguousText,
				source,
				"Privacy-related text without a clear policy link or consent control was observed on "+
					strconv.Itoa(count)+" crawled HTML page(s).",
				extra,
				"Replace vague privacy text with a specific privacy policy and clear cookie controls. Do not rely on implied consent.",
			); err != nil {
				return nil, fmt.Errorf("gdpr: %w", err)
			}
		}
	}

	htmlPages := successfulHTMLPages(pages)
	if len(htmlPages) >= meaningfulHTMLPages && !hasDefinitive && !anyAmbiguous(pages) && len(trackingPages) == 0 {
		source := htmlPages[0]
		extra := map[string]string{
			"html_pages":                 strconv.Itoa(len(htmlPages)),
			"privacy_policy_observed":    "false",
			"cookie_policy_observed":     "false",
			"consent_interface_observed": "false",
			"first_page":                 source.url,
		}
		if err := appendFinding(
			findings.GDPRNoIndicators,
			source,
			"No privacy-policy, cookie-policy, consent-interface, or ambiguous privacy text indicator was observed across "+
				strconv.Itoa(len(htmlPages))+" crawled HTML pages.",
			extra,
			"Publish an accessible privacy policy and cookie notice, provide a consent interface where non-essential cookies are used, and review cookie behavior with privacy and legal owners.",
		); err != nil {
			return nil, fmt.Errorf("gdpr: %w", err)
		}
	}

	return out, nil
}

func buildFinding(in core.ScanInput, indicator findings.Indicator, source page, observed string, extra map[string]string, remediation string) (findings.Finding, error) {
	rule, ok := findings.RuleFor(indicator)
	if !ok {
		return findings.Finding{}, fmt.Errorf("unknown scoring indicator %q", indicator)
	}
	location := "crawl-level evidence at " + source.url
	if source.html {
		location = "HTML response at " + source.url
	}
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive HTML link, text, script, and Set-Cookie inspection",
		SourceURL:       source.url,
		Location:        location,
		Observed:        observed,
		Extra:           extra,
	})
	params := findings.ApplyRule(rule, findings.Params{
		Module:      "gdpr",
		URL:         source.url,
		Method:      source.method,
		Evidence:    evidence,
		Remediation: remediation,
		Timestamp:   in.Now(),
	})
	if !rule.Finding {
		return findings.Finding{}, nil
	}
	return findings.New(params)
}

func signalDetails(source page, kind string, count int) map[string]string {
	extra := map[string]string{
		"pages_observed": strconv.Itoa(count),
		"first_page":     source.url,
	}
	if markers := source.signals.markersFor(kind); len(markers) > 0 {
		extra["markers"] = strings.Join(markers, ", ")
	}
	if source.response.ContentType != "" {
		extra["content_type"] = findings.SanitizeDisplay(source.response.ContentType)
	}
	return extra
}

func firstSignalPage(pages []page, match func(pageSignals) bool) (page, int) {
	var first page
	count := 0
	for _, item := range pages {
		if !item.html || !match(item.signals) {
			continue
		}
		if count == 0 {
			first = item
		}
		count++
	}
	return first, count
}

func anyAmbiguous(pages []page) bool {
	for _, item := range pages {
		if item.html && item.signals.ambiguousText {
			return true
		}
	}
	return false
}

func successfulHTMLPages(pages []page) []page {
	seen := make(map[string]struct{})
	var out []page
	for _, item := range pages {
		if !item.html || len(item.response.Body) == 0 {
			continue
		}
		if item.response.StatusCode != 0 && (item.response.StatusCode < 200 || item.response.StatusCode > 299) {
			continue
		}
		key := item.url + "\x00" + string(item.method)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	return out
}

func compactPages(pages []page) []page {
	if len(pages) == 0 {
		return nil
	}
	out := make([]page, 0, len(pages))
	for _, item := range pages {
		if len(out) > 0 && out[len(out)-1].url == item.url && out[len(out)-1].method == item.method {
			out[len(out)-1].signals.merge(item.signals)
			if item.html {
				out[len(out)-1].html = true
			}
			continue
		}
		out = append(out, item)
	}
	return out
}

func trackingCookiePages(pages []page) ([]page, []string) {
	names := make(map[string]struct{})
	var out []page
	for _, item := range pages {
		cookies := trackingCookieNames(item.response.Cookies)
		if len(cookies) == 0 {
			continue
		}
		out = append(out, item)
		for _, name := range cookies {
			names[name] = struct{}{}
		}
	}
	sortedNames := make([]string, 0, len(names))
	for name := range names {
		sortedNames = append(sortedNames, name)
	}
	sort.Strings(sortedNames)
	return out, sortedNames
}

func trackingCookieNames(cookies []observation.Cookie) []string {
	seen := make(map[string]struct{})
	for _, cookie := range cookies {
		if !isTrackingCookie(cookie.Name) {
			continue
		}
		name := findings.SanitizeDisplay(strings.TrimSpace(cookie.Name))
		if name == "" {
			continue
		}
		seen[name] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func isTrackingCookie(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	exact := map[string]struct{}{
		"fr":               {},
		"ide":              {},
		"test_cookie":      {},
		"muid":             {},
		"lidc":             {},
		"bcookie":          {},
		"bscookie":         {},
		"usermatchhistory": {},
		"_ga":              {},
		"_gid":             {},
		"_gat":             {},
		"_fbp":             {},
		"_fbc":             {},
	}
	if _, ok := exact[lower]; ok {
		return true
	}
	prefixes := []string{
		"_ga_", "_gat_", "_gac_", "_gcl_", "__utm", "_fbp", "_fbc", "_hjid", "_hj",
		"_pk_", "_clck", "_clsk", "_uet", "_ttp", "_scid", "_sn", "_shopify",
		"ajs_", "amplitude", "mp_", "mixpanel", "intercom", "matomo", "piwik",
		"hubspot", "__hstc", "analytics", "advert", "tracking", "doubleclick",
		"ttclid", "_pin", "_tt", "optimizely", "kissmetrics", "heap",
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func methodOrGet(method endpoint.Method) endpoint.Method {
	if method.Valid() {
		return method
	}
	return endpoint.MethodGET
}

func isHTMLResponse(obs observation.Response) bool {
	contentType := strings.ToLower(strings.TrimSpace(obs.ContentType))
	if contentType != "" {
		return strings.HasPrefix(contentType, "text/html") || strings.HasPrefix(contentType, "application/xhtml+xml")
	}
	if len(obs.Body) == 0 {
		return false
	}
	head := bytes.ToLower(bytes.TrimSpace(obs.Body))
	if len(head) > 1024 {
		head = head[:1024]
	}
	return bytes.HasPrefix(head, []byte("<!doctype html")) ||
		bytes.HasPrefix(head, []byte("<html")) ||
		bytes.Contains(head, []byte("<html")) ||
		bytes.Contains(head, []byte("<body"))
}

var privacyLinkMarkers = []string{
	"privacy policy", "privacy notice", "privacy statement", "privacy-policy",
	"privacy_notice", "/privacy", "data protection", "datenschutz",
}

var cookieLinkMarkers = []string{
	"cookie policy", "cookie notice", "cookie statement", "cookie-policy",
	"/cookies", "cookie preferences", "cookie settings", "manage cookies",
	"cookie declaration", "cookie_notice",
}

var consentTextMarkers = []string{
	"accept all", "accept cookies", "reject all", "manage preferences",
	"manage cookie preferences", "cookie settings", "cookie preferences",
	"we value your privacy", "privacy choices", "consent preferences",
	"allow all", "i agree",
}

var ambiguousTextMarkers = []string{
	"we may use cookies", "we use cookies", "this site uses cookies",
	"by using this site", "by continuing to use", "use of cookies",
	"we care about your privacy",
}

var cmpMarkers = []string{
	"cookiebot", "onetrust", "optanon", "didomi", "usercentrics", "trustarc",
	"quantcast", "osano", "klaro", "iubenda", "tarteaucitron", "cookieconsent",
	"consentmanager", "sourcepoint", "privacy-mgmt", "sp_message",
	"cookielaw", "gdpr-consent",
}

func inspectPage(body []byte) pageSignals {
	var signals pageSignals
	if len(body) == 0 {
		return signals
	}
	tokenizer := html.NewTokenizer(bytes.NewReader(body))
	var visible strings.Builder
	inScript := false
	inStyle := false
	anchorHref := ""
	var anchorText strings.Builder

	flushAnchor := func() {
		if anchorHref == "" && anchorText.Len() == 0 {
			return
		}
		inspectLink(&signals, anchorHref, normalizeText(anchorText.String()))
		anchorHref = ""
		anchorText.Reset()
	}

	for {
		tokenType := tokenizer.Next()
		if tokenType == html.ErrorToken {
			flushAnchor()
			break
		}
		switch tokenType {
		case html.StartTagToken:
			name, _ := tokenizer.TagName()
			tag := strings.ToLower(string(name))
			attrs := tagAttributes(tokenizer)
			switch tag {
			case "script":
				inScript = true
				inspectScript(&signals, attrs["src"])
			case "style":
				inStyle = true
			case "a":
				flushAnchor()
				anchorHref = strings.ToLower(strings.TrimSpace(attrs["href"]))
			case "button", "input":
				inspectText(&signals, attrs["value"])
				inspectText(&signals, attrs["aria-label"])
			}
		case html.TextToken:
			text := string(tokenizer.Text())
			lower := strings.ToLower(text)
			switch {
			case inScript:
				inspectScript(&signals, lower)
			case inStyle:
				// Style content is not user-facing privacy text.
			case anchorHref != "":
				anchorText.WriteString(text)
				anchorText.WriteByte(' ')
			default:
				visible.WriteString(text)
				visible.WriteByte(' ')
			}
		case html.EndTagToken:
			name, _ := tokenizer.TagName()
			switch strings.ToLower(string(name)) {
			case "script":
				inScript = false
			case "style":
				inStyle = false
			case "a":
				flushAnchor()
			}
		}
	}
	inspectText(&signals, normalizeText(visible.String()))
	return signals
}

func inspectLink(signals *pageSignals, href, text string) {
	combined := strings.ToLower(href + " " + text)
	if containsAny(combined, privacyLinkMarkers) {
		signals.addPrivacy("link")
	}
	if containsAny(combined, cookieLinkMarkers) {
		signals.addCookie("link")
	}
	if containsAny(combined, consentTextMarkers) {
		signals.addConsent("text")
	}
	if containsAny(combined, ambiguousTextMarkers) {
		signals.addAmbiguous("text")
	}
}

func inspectText(signals *pageSignals, text string) {
	if text == "" {
		return
	}
	lower := strings.ToLower(text)
	if containsAny(lower, privacyLinkMarkers) {
		signals.addPrivacy("text")
	}
	if containsAny(lower, cookieLinkMarkers) {
		signals.addCookie("text")
	}
	if containsAny(lower, consentTextMarkers) {
		signals.addConsent("text")
	}
	if containsAny(lower, ambiguousTextMarkers) {
		signals.addAmbiguous("text")
	}
}

func inspectScript(signals *pageSignals, text string) {
	if text == "" {
		return
	}
	lower := strings.ToLower(text)
	for _, marker := range cmpMarkers {
		if strings.Contains(lower, marker) {
			signals.addConsent("cmp")
			return
		}
	}
}

func containsAny(value string, markers []string) bool {
	for _, marker := range markers {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func normalizeText(value string) string {
	return strings.Join(strings.Fields(strings.ToLower(value)), " ")
}

func tagAttributes(tokenizer *html.Tokenizer) map[string]string {
	attrs := make(map[string]string)
	for {
		key, value, more := tokenizer.TagAttr()
		attrs[strings.ToLower(string(key))] = string(value)
		if !more {
			break
		}
	}
	return attrs
}
