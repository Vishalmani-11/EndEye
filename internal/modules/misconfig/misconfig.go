// Package misconfig reports passive server-configuration indicators from
// response metadata and bodies the crawler already fetched. It sends no
// requests, opens no connections, and never claims exploitability.
package misconfig

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

const (
	// hstsMinMaxAge is six months, the threshold requested for the weak-HSTS
	// check.
	hstsMinMaxAge = int64(15768000)
	// certExpiryWindow flags certificates that expire within 30 days.
	certExpiryWindow = 30 * 24 * time.Hour
	// maxEvidenceValue bounds a target-controlled value copied into evidence.
	maxEvidenceValue = 200
	// maxBodyPatternScan bounds the body prefix inspected for signatures.
	maxBodyPatternScan = 512 * 1024
)

var (
	apacheBanner = regexp.MustCompile(`(?i)\bApache/(\d+)\.(\d+)(?:\.(\d+))?`)
	nginxBanner  = regexp.MustCompile(`(?i)\bnginx/(\d+)\.(\d+)(?:\.(\d+))?`)
	phpBanner    = regexp.MustCompile(`(?i)\bPHP/(\d+)\.(\d+)(?:\.(\d+))?`)

	directoryTitle   = regexp.MustCompile(`(?i)<title>\s*index\s+of\s*/`)
	directoryHeading = regexp.MustCompile(`(?i)<h1>\s*index\s+of\s*/`)
	parentDirectory  = regexp.MustCompile(`(?i)href\s*=\s*["']\.\./`)
)

// debugSignatures are framework/language error markers. The matched line, not
// the body, is the only part copied into evidence.
var debugSignatures = []struct {
	marker    string
	framework string
}{
	{"Traceback (most recent call last)", "Python"},
	{"at System.", ".NET"},
	{"Fatal error:", "PHP"},
	{"Warning: mysql_", "PHP/MySQL"},
	{"ORA-01756", "Oracle Database"},
	{"Server Error in", "ASP.NET"},
	{"Microsoft OLE DB Provider for SQL Server", "ASP/SQL Server"},
	{"java.lang.NullPointerException", "Java"},
}

// Analyzer reports passive server-configuration indicators.
type Analyzer struct{}

// New creates a passive misconfiguration analyzer.
func New() *Analyzer { return &Analyzer{} }

// Name implements core.Module.
func (*Analyzer) Name() string { return "misconfig" }

// Description implements core.Module.
func (*Analyzer) Description() string {
	return "Passive security-header, CORS, banner, error-disclosure, directory-index, and TLS indicators"
}

// Analyze implements core.Module. It groups observations by origin so each
// origin-level check is emitted at most once.
func (a *Analyzer) Analyze(ctx context.Context, in core.ScanInput) ([]findings.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	groups := groupByOrigin(in.Observations)
	origins := make([]string, 0, len(groups))
	for origin := range groups {
		origins = append(origins, origin)
	}
	sort.Strings(origins)

	var out []findings.Finding
	for _, origin := range origins {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		observations := groups[origin]
		sort.SliceStable(observations, func(i, j int) bool {
			if observations[i].URL != observations[j].URL {
				return observations[i].URL < observations[j].URL
			}
			return observations[i].Method < observations[j].Method
		})
		found, err := a.analyzeOrigin(in, origin, observations)
		if err != nil {
			return nil, fmt.Errorf("misconfig: %w", err)
		}
		out = append(out, found...)
	}
	return out, nil
}

func (a *Analyzer) analyzeOrigin(in core.ScanInput, origin string, observations []observation.Response) ([]findings.Finding, error) {
	var out []findings.Finding
	add := func(indicator findings.Indicator, obs observation.Response, observed string, extra map[string]string) error {
		finding, err := buildFinding(in, indicator, obs, observed, extra)
		if err != nil {
			return err
		}
		out = append(out, finding)
		return nil
	}
	checked := strconv.Itoa(len(observations))

	if allEmpty(observations, func(obs observation.Response) string { return obs.ContentSecurityPolicy }) {
		if err := add(findings.MisconfigCSPMissing, observations[0],
			"No Content-Security-Policy header was observed in "+checked+" response(s) from origin "+origin+".",
			map[string]string{"origin": origin, "header": "Content-Security-Policy", "responses_checked": checked}); err != nil {
			return nil, err
		}
	}

	framingProtected := false
	for _, obs := range observations {
		if strings.TrimSpace(obs.XFrameOptions) != "" || cspHasFrameAncestors(obs.ContentSecurityPolicy) {
			framingProtected = true
			break
		}
	}
	if !framingProtected {
		if err := add(findings.MisconfigXFrameOptionsMissing, observations[0],
			"Neither X-Frame-Options nor a CSP frame-ancestors directive was observed in "+checked+" response(s) from origin "+origin+".",
			map[string]string{"origin": origin, "header": "X-Frame-Options", "responses_checked": checked}); err != nil {
			return nil, err
		}
	}

	if !anyHeader(observations, func(obs observation.Response) string { return obs.XContentTypeOptions }, hasNoSniff) {
		if err := add(findings.MisconfigXContentTypeMissing, observations[0],
			"X-Content-Type-Options: nosniff was not observed in "+checked+" response(s) from origin "+origin+".",
			map[string]string{"origin": origin, "header": "X-Content-Type-Options", "responses_checked": checked}); err != nil {
			return nil, err
		}
	}

	if strings.HasPrefix(origin, "https://") {
		if allEmpty(observations, func(obs observation.Response) string { return obs.StrictTransportSecurity }) {
			if err := add(findings.MisconfigHSTSMissing, observations[0],
				"No Strict-Transport-Security header was observed in "+checked+" HTTPS response(s) from origin "+origin+".",
				map[string]string{"origin": origin, "header": "Strict-Transport-Security", "responses_checked": checked}); err != nil {
				return nil, err
			}
		} else if weak, ok := weakHSTS(observations); ok {
			observed := "Strict-Transport-Security was observed on " + origin +
				" with max-age=" + strconv.FormatInt(weak.maxAge, 10) +
				" (below 15768000 seconds). Observed value: " + safeText(weak.value) + "."
			extra := map[string]string{
				"origin":            origin,
				"header":            "Strict-Transport-Security",
				"observed_value":    safeText(weak.value),
				"max_age_seconds":   strconv.FormatInt(weak.maxAge, 10),
				"minimum_max_age":   strconv.FormatInt(hstsMinMaxAge, 10),
				"max_age_parsed":    strconv.FormatBool(weak.parsed),
				"responses_checked": checked,
			}
			if !weak.parsed {
				observed = "Strict-Transport-Security was observed on " + origin +
					" without a parseable max-age directive (treated as 0, below 15768000 seconds). Observed value: " +
					safeText(weak.value) + "."
			}
			if err := add(findings.MisconfigHSTSWeak, weak.obs, observed, extra); err != nil {
				return nil, err
			}
		}
	}

	if obs, wildcard, credentialed := findCORS(observations); wildcard {
		if credentialed {
			if err := add(findings.MisconfigCORSWildcardCredentialed, obs,
				"Access-Control-Allow-Origin: * was observed together with Access-Control-Allow-Credentials: true on "+origin+".",
				map[string]string{
					"origin":                           origin,
					"access_control_allow_origin":      "*",
					"access_control_allow_credentials": "true",
					"responses_checked":                checked,
				}); err != nil {
				return nil, err
			}
		} else if err := add(findings.MisconfigCORSWildcard, obs,
			"Access-Control-Allow-Origin: * was observed without Access-Control-Allow-Credentials: true on "+origin+".",
			map[string]string{
				"origin":                      origin,
				"access_control_allow_origin": "*",
				"responses_checked":           checked,
			}); err != nil {
			return nil, err
		}
	}

	if obs, signature, line, ok := findVerboseError(observations); ok {
		extra := map[string]string{
			"origin":            origin,
			"status_code":       strconv.Itoa(obs.StatusCode),
			"responses_checked": checked,
			"body_truncated":    strconv.FormatBool(obs.Truncated),
		}
		observed := "An HTTP " + strconv.Itoa(obs.StatusCode) + " response was observed on " + origin + "."
		if signature.marker != "" {
			observed = "A " + signature.framework + " error signature was observed in an already-fetched response on " + origin + "."
			extra["framework"] = signature.framework
			extra["signature"] = safeText(signature.marker)
			extra["matched_line"] = safeText(line)
		}
		if err := add(findings.MisconfigVerboseError, obs, observed, extra); err != nil {
			return nil, err
		}
	}

	if obs, banners, ok := findOutdatedBanner(observations); ok {
		if err := add(findings.MisconfigOutdatedBanner, obs,
			"An end-of-life server or runtime banner was observed on "+origin+": "+strings.Join(banners, ", ")+
				". Specific CVE applicability was not checked.",
			map[string]string{
				"origin":            origin,
				"banners":           strings.Join(banners, ", "),
				"responses_checked": checked,
				"cve_applicability": "not checked",
			}); err != nil {
			return nil, err
		}
	}

	if obs, marker, ok := findDirectoryListing(observations); ok {
		if err := add(findings.MisconfigDirectoryListing, obs,
			"The response body on "+findings.SafeURL(obs.URL)+" contains a directory-index marker ("+marker+").",
			map[string]string{
				"origin":            origin,
				"marker":            marker,
				"responses_checked": checked,
				"body_truncated":    strconv.FormatBool(obs.Truncated),
			}); err != nil {
			return nil, err
		}
	}

	if strings.HasPrefix(origin, "https://") {
		now := in.Now()
		if obs, state, ok := firstTLS(observations, func(state *observation.TLSState) bool {
			return state.CertificatePresent && !state.CertificateNotAfter.After(now.Add(certExpiryWindow))
		}); ok {
			notAfter := state.CertificateNotAfter.UTC()
			days := int(notAfter.Sub(now) / (24 * time.Hour))
			observed := "The leaf TLS certificate observed on " + origin + " expires on " +
				notAfter.Format(time.RFC3339) + " (" + strconv.Itoa(days) + " day(s) remaining)."
			if days < 0 {
				observed = "The leaf TLS certificate observed on " + origin + " expired on " +
					notAfter.Format(time.RFC3339) + "."
			}
			if err := add(findings.MisconfigTLSCertExpiring, obs, observed, map[string]string{
				"origin":                origin,
				"certificate_not_after": notAfter.Format(time.RFC3339),
				"days_remaining":        strconv.Itoa(days),
				"responses_checked":     checked,
			}); err != nil {
				return nil, err
			}
		}
		if obs, state, ok := firstTLS(observations, func(state *observation.TLSState) bool {
			return state.Version != 0 && state.Version < tls.VersionTLS12
		}); ok {
			version := tlsVersionName(state.Version)
			if err := add(findings.MisconfigTLSVersionOld, obs,
				"The already-negotiated TLS connection on "+origin+" used "+version+", below TLS 1.2.",
				map[string]string{
					"origin":            origin,
					"tls_version":       version,
					"responses_checked": checked,
				}); err != nil {
				return nil, err
			}
		}
	}

	return out, nil
}

func groupByOrigin(observations []observation.Response) map[string][]observation.Response {
	groups := make(map[string][]observation.Response)
	for _, obs := range observations {
		origin := originOf(obs.URL)
		if origin == "" {
			continue
		}
		groups[origin] = append(groups[origin], obs)
	}
	return groups
}

func originOf(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(parsed.Host)
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

func allEmpty(observations []observation.Response, value func(observation.Response) string) bool {
	for _, obs := range observations {
		if strings.TrimSpace(value(obs)) != "" {
			return false
		}
	}
	return true
}

func anyHeader(observations []observation.Response, value func(observation.Response) string, match func(string) bool) bool {
	for _, obs := range observations {
		if match(value(obs)) {
			return true
		}
	}
	return false
}

func cspHasFrameAncestors(csp string) bool {
	return strings.Contains(strings.ToLower(csp), "frame-ancestors")
}

func hasNoSniff(value string) bool {
	return strings.Contains(strings.ToLower(value), "nosniff")
}

type weakHSTSResult struct {
	obs    observation.Response
	value  string
	maxAge int64
	parsed bool
}

func weakHSTS(observations []observation.Response) (weakHSTSResult, bool) {
	for _, obs := range observations {
		value := strings.TrimSpace(obs.StrictTransportSecurity)
		if value == "" {
			continue
		}
		maxAge, ok := parseHSTSMaxAge(value)
		if !ok {
			return weakHSTSResult{obs: obs, value: value}, true
		}
		if maxAge < hstsMinMaxAge {
			return weakHSTSResult{obs: obs, value: value, maxAge: maxAge, parsed: true}, true
		}
	}
	return weakHSTSResult{}, false
}

func parseHSTSMaxAge(value string) (int64, bool) {
	for _, directive := range strings.Split(value, ";") {
		name, raw, found := strings.Cut(strings.TrimSpace(directive), "=")
		if !found || !strings.EqualFold(strings.TrimSpace(name), "max-age") {
			continue
		}
		raw = strings.Trim(strings.TrimSpace(raw), `"`)
		seconds, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return 0, false
		}
		return seconds, true
	}
	return 0, false
}

func findCORS(observations []observation.Response) (observation.Response, bool, bool) {
	var wildcard, credentialed observation.Response
	for _, obs := range observations {
		if strings.TrimSpace(obs.AccessControlAllowOrigin) != "*" {
			continue
		}
		if wildcard.URL == "" {
			wildcard = obs
		}
		if strings.EqualFold(strings.TrimSpace(obs.AccessControlAllowCredentials), "true") {
			credentialed = obs
			break
		}
	}
	if credentialed.URL != "" {
		return credentialed, true, true
	}
	if wildcard.URL != "" {
		return wildcard, true, false
	}
	return observation.Response{}, false, false
}

type debugSignature struct {
	marker    string
	framework string
}

func findVerboseError(observations []observation.Response) (observation.Response, debugSignature, string, bool) {
	for _, obs := range observations {
		if !textual(obs) {
			continue
		}
		body := patternBody(obs.Body)
		for _, signature := range debugSignatures {
			index := strings.Index(body, signature.marker)
			if index < 0 {
				continue
			}
			return obs, debugSignature{marker: signature.marker, framework: signature.framework}, matchedLine(body, index), true
		}
	}
	for _, obs := range observations {
		if obs.StatusCode >= 500 {
			return obs, debugSignature{}, "", true
		}
	}
	return observation.Response{}, debugSignature{}, "", false
}

func textual(obs observation.Response) bool {
	contentType := strings.ToLower(obs.ContentType)
	if contentType != "" {
		return strings.Contains(contentType, "text/") ||
			strings.Contains(contentType, "json") ||
			strings.Contains(contentType, "xml") ||
			strings.Contains(contentType, "javascript") ||
			strings.Contains(contentType, "x-www-form-urlencoded")
	}
	body := strings.TrimSpace(string(obs.Body))
	if body == "" {
		return false
	}
	switch body[0] {
	case '<', '{', '[':
		return true
	default:
		return false
	}
}

func patternBody(body []byte) string {
	if len(body) > maxBodyPatternScan {
		body = body[:maxBodyPatternScan]
	}
	return string(body)
}

func matchedLine(body string, index int) string {
	if index < 0 || index >= len(body) {
		return ""
	}
	start := strings.LastIndexByte(body[:index], '\n') + 1
	end := strings.IndexByte(body[index:], '\n')
	if end < 0 {
		end = len(body)
	} else {
		end += index
	}
	return safeText(body[start:end])
}

func findOutdatedBanner(observations []observation.Response) (observation.Response, []string, bool) {
	var found observation.Response
	var banners []string
	for _, obs := range observations {
		for _, value := range []string{obs.Server, obs.XPoweredBy} {
			family, matched, ok := oldBanner(value)
			if !ok {
				continue
			}
			if found.URL == "" {
				found = obs
			}
			banners = appendUnique(banners, safeText(matched)+" ("+family+")")
		}
	}
	if len(banners) == 0 {
		return observation.Response{}, nil, false
	}
	sort.Strings(banners)
	return found, banners, true
}

func oldBanner(value string) (string, string, bool) {
	if match := apacheBanner.FindStringSubmatch(value); match != nil {
		major, _ := strconv.Atoi(match[1])
		minor, _ := strconv.Atoi(match[2])
		patch := -1
		if match[3] != "" {
			patch, _ = strconv.Atoi(match[3])
		}
		if major == 2 && (minor == 2 || (minor == 4 && patch >= 0 && patch <= 6)) {
			return "Apache 2.2.x or 2.4.0-2.4.6", match[0], true
		}
	}
	if match := nginxBanner.FindStringSubmatch(value); match != nil {
		major, _ := strconv.Atoi(match[1])
		minor, _ := strconv.Atoi(match[2])
		if major == 1 && minor <= 9 {
			return "nginx 1.0-1.9", match[0], true
		}
	}
	if match := phpBanner.FindStringSubmatch(value); match != nil {
		major, _ := strconv.Atoi(match[1])
		minor, _ := strconv.Atoi(match[2])
		if major == 5 || (major == 7 && minor <= 2) {
			return "PHP 5.x or 7.0-7.2", match[0], true
		}
	}
	return "", "", false
}

func findDirectoryListing(observations []observation.Response) (observation.Response, string, bool) {
	for _, obs := range observations {
		if !textual(obs) {
			continue
		}
		body := patternBody(obs.Body)
		if directoryTitle.MatchString(body) {
			return obs, "Index of / title", true
		}
		if directoryHeading.MatchString(body) && parentDirectory.MatchString(body) {
			return obs, "autoindex heading and parent-directory link", true
		}
	}
	return observation.Response{}, "", false
}

func firstTLS(observations []observation.Response, match func(*observation.TLSState) bool) (observation.Response, *observation.TLSState, bool) {
	for _, obs := range observations {
		if obs.TLS == nil || !match(obs.TLS) {
			continue
		}
		return obs, obs.TLS, true
	}
	return observation.Response{}, nil, false
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionSSL30:
		return "SSL 3.0"
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

func buildFinding(in core.ScanInput, indicator findings.Indicator, obs observation.Response, observed string, extra map[string]string) (findings.Finding, error) {
	rule, ok := findings.RuleFor(indicator)
	if !ok {
		return findings.Finding{}, fmt.Errorf("unknown scoring indicator %q", indicator)
	}
	safeURL := findings.SafeURL(obs.URL)
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive inspection of response metadata and already-fetched bodies",
		SourceURL:       safeURL,
		Location:        locationFor(indicator, safeURL),
		Observed:        observed,
		Extra:           extra,
	})
	params := findings.ApplyRule(rule, findings.Params{
		Module:      "misconfig",
		URL:         safeURL,
		Method:      methodOrGet(obs.Method),
		Evidence:    evidence,
		Remediation: remediationFor(indicator),
		Timestamp:   in.Now(),
	})
	return findings.New(params)
}

func locationFor(indicator findings.Indicator, safeURL string) string {
	switch indicator {
	case findings.MisconfigVerboseError, findings.MisconfigDirectoryListing:
		return "response body at " + safeURL
	case findings.MisconfigTLSCertExpiring, findings.MisconfigTLSVersionOld:
		return "TLS connection at " + safeURL
	default:
		return "response headers at " + safeURL
	}
}

func methodOrGet(method endpoint.Method) endpoint.Method {
	if method.Valid() {
		return method
	}
	return endpoint.MethodGET
}

func remediationFor(indicator findings.Indicator) string {
	switch indicator {
	case findings.MisconfigCSPMissing:
		return "Define a Content-Security-Policy appropriate for the application and deploy it on every response."
	case findings.MisconfigXFrameOptionsMissing:
		return "Send X-Frame-Options: DENY or SAMEORIGIN, or a CSP frame-ancestors directive that matches the intended embedding policy."
	case findings.MisconfigXContentTypeMissing:
		return "Send X-Content-Type-Options: nosniff on every response."
	case findings.MisconfigHSTSMissing:
		return "Send Strict-Transport-Security with an appropriate max-age on HTTPS responses after confirming HTTPS is fully supported."
	case findings.MisconfigHSTSWeak:
		return "Increase Strict-Transport-Security max-age to at least 15768000 seconds once HTTPS is stable."
	case findings.MisconfigCORSWildcardCredentialed:
		return "Do not combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true; allowlist trusted origins and validate them server-side."
	case findings.MisconfigCORSWildcard:
		return "Restrict Access-Control-Allow-Origin to trusted origins when responses contain non-public data."
	case findings.MisconfigVerboseError:
		return "Disable detailed error pages and stack traces in production; return a generic error and log details server-side."
	case findings.MisconfigOutdatedBanner:
		return "Remove or minimize version-revealing Server and X-Powered-By headers; keep the server and runtime patched."
	case findings.MisconfigDirectoryListing:
		return "Disable automatic directory indexes or require authentication for directory listings."
	case findings.MisconfigTLSCertExpiring:
		return "Renew the certificate before expiry and monitor certificate lifetime."
	case findings.MisconfigTLSVersionOld:
		return "Disable TLS 1.0 and 1.1 and require TLS 1.2 or newer."
	default:
		return "Review the observed server configuration and apply the vendor's current hardening guidance."
	}
}

func safeText(value string) string {
	value = findings.SanitizeDisplay(strings.TrimSpace(value))
	runes := []rune(value)
	if len(runes) <= maxEvidenceValue {
		return value
	}
	return string(runes[:maxEvidenceValue]) + "..."
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
