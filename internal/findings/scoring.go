package findings

// Indicator identifies one row of the M3 passive scoring table. Every
// analyzer classifies an observation with an Indicator and then uses RuleFor
// to obtain the status, severity, confidence, title, and whether the
// observation is a finding or only an endpoint observation.
type Indicator string

const (
	// XSS indicators.
	XSSReflectionUnencoded             Indicator = "xss.reflection.unencoded"
	XSSReflectionRCDATA                Indicator = "xss.reflection.rcdata_unencoded"
	XSSReflectionUnencodedUnattributed Indicator = "xss.reflection.unencoded_unattributed"
	XSSReflectionRCDATAUnattributed    Indicator = "xss.reflection.rcdata_unattributed"
	XSSReflectionEncoded               Indicator = "xss.reflection.encoded_neutralized"
	XSSReflectionShortOrCommon         Indicator = "xss.reflection.short_or_common"
	XSSDOMSinkOnly                     Indicator = "xss.dom.sink_only"
	XSSDOMSourceSinkFlow               Indicator = "xss.dom.source_sink_flow"
	XSSDOMSourceSinkSameFile           Indicator = "xss.dom.source_sink_same_file"
	XSSDOMSourceEval                   Indicator = "xss.dom.source_eval"
	XSSStoredLead                      Indicator = "xss.stored.lead"
	XSSEditEndpointOnly                Indicator = "xss.stored.edit_endpoint_only"

	// CSRF indicators.
	CSRFStateChangingNoTokenAuth   Indicator = "csrf.state_changing.no_token.authenticated"
	CSRFStateChangingNoTokenNoAuth Indicator = "csrf.state_changing.no_token.unauthenticated"
	CSRFLoginFormNoToken           Indicator = "csrf.login_form.no_token"
	CSRFTokenPresent               Indicator = "csrf.token.present"
	CSRFSessionCookieNoSameSite    Indicator = "csrf.cookie.session.no_samesite"
	CSRFCookieSameSiteNoneSecure   Indicator = "csrf.cookie.samesite_none_secure"
	CSRFCookieSameSiteNoneInsecure Indicator = "csrf.cookie.samesite_none_insecure"
	CSRFGetForm                    Indicator = "csrf.get_form"
	CSRFGetStateChanging           Indicator = "csrf.get_form.state_changing"
	CSRFNonStateChanging           Indicator = "csrf.non_state_changing"

	// Redirect indicators.
	RedirectParameterOnly         Indicator = "redirect.parameter_only"
	RedirectObservedSameOrigin    Indicator = "redirect.observed.same_origin"
	RedirectObservedExternal      Indicator = "redirect.observed.external"
	RedirectObservedExternalAuth  Indicator = "redirect.observed.external_auth_flow"
	RedirectNonHTTPScheme         Indicator = "redirect.non_http_scheme"
	RedirectClientSideTainted     Indicator = "redirect.client_side.tainted"
	RedirectUnrelatedURLParameter Indicator = "redirect.unrelated_url_parameter"
	RedirectMissingLocation       Indicator = "redirect.missing_location"
	RedirectUnusualDestination    Indicator = "redirect.unusual_destination"

	// GDPR indicators.
	GDPRPrivacyPolicy     Indicator = "gdpr.privacy_policy"
	GDPRCookiePolicy      Indicator = "gdpr.cookie_policy"
	GDPRConsentInterface  Indicator = "gdpr.consent_interface"
	GDPRNoIndicators      Indicator = "gdpr.no_indicators"
	GDPRAdCookieNoConsent Indicator = "gdpr.ad_cookie.before_consent"
	GDPRAmbiguousText     Indicator = "gdpr.ambiguous_text"

	// PII indicators.
	PIIPublicContactEmail Indicator = "pii.email.public_contact"
	PIIManyRecordsAPI     Indicator = "pii.records.api_many"
	PIIEmailObserved      Indicator = "pii.email.observed"
	PIICardWithContext    Indicator = "pii.card.with_context"
	PIICardWithoutContext Indicator = "pii.card.without_context"
	PIIPhoneWithContext   Indicator = "pii.phone.with_context"
	PIIGovernmentID       Indicator = "pii.government_id"
	PIIFinancialID        Indicator = "pii.financial_identifier"
	PIISuppressed         Indicator = "pii.suppressed"
)

// ReflectionAttributionNotEstablishedNote is shared by the scoring table and
// the XSS analyzer. A reflection whose value also appears in a comparison
// response is still emitted, but at lower confidence and with this limitation.
const ReflectionAttributionNotEstablishedNote = "attribution not established: the same text appears when the parameter is absent or different"

// ScoreRule is one row of the M3 scoring table. Finding is false when the
// observation is recorded as an endpoint observation instead of a finding.
type ScoreRule struct {
	Indicator      Indicator
	Status         Status
	Severity       Severity
	Confidence     Confidence
	Title          string
	Finding        bool
	CannotConclude string
}

// scoringTable is the single source of truth for passive finding scoring.
// Do not hardcode status/severity/confidence in analyzers.
var scoringTable = []ScoreRule{
	// XSS.
	{XSSReflectionUnencoded, StatusPotential, SeverityMedium, ConfidenceMedium, "Reflected input in an executable HTML context", true, "Passive reflection does not prove script execution; a browser and a controlled active check are required."},
	{XSSReflectionRCDATA, StatusPotential, SeverityMedium, ConfidenceMedium, "Reflected input in HTML RCDATA context (title/textarea)", true, "Passive reflection does not prove that the matching closing tag can be injected or that script executes; a browser and a controlled active check are required."},
	{XSSReflectionUnencodedUnattributed, StatusPotential, SeverityMedium, ConfidenceLow, "Reflected input in an executable HTML context", true, "Passive reflection does not prove script execution; a browser and a controlled active check are required. " + ReflectionAttributionNotEstablishedNote},
	{XSSReflectionRCDATAUnattributed, StatusPotential, SeverityMedium, ConfidenceLow, "Reflected input in HTML RCDATA context (title/textarea)", true, "Passive reflection does not prove that the matching closing tag can be injected or that script executes; a browser and a controlled active check are required. " + ReflectionAttributionNotEstablishedNote},
	{XSSReflectionEncoded, StatusDiscovered, SeverityInformational, ConfidenceLow, "Reflected input with observed contextual encoding", false, "Encoding was observed, but it does not prove safety in every browser or context."},
	{XSSReflectionShortOrCommon, StatusDiscovered, SeverityInformational, ConfidenceLow, "Short or common reflected value", false, "A short or numeric value is too common to attribute to the tested input."},
	{XSSDOMSinkOnly, StatusDiscovered, SeverityInformational, ConfidenceLow, "Potentially unsafe DOM sink observed", true, "A sink name alone is not evidence that attacker-controlled data reaches it."},
	{XSSDOMSourceSinkFlow, StatusSuspected, SeverityMedium, ConfidenceMedium, "Potential DOM source-to-sink flow", true, "Static source and sink are associated, but JavaScript was not executed and the runtime value is unknown."},
	{XSSDOMSourceSinkSameFile, StatusSuspected, SeverityLow, ConfidenceLow, "DOM source and sink in the same file without a traceable flow", true, "Both ends exist in one file, but no traceable data flow was established; minified or known-library code cannot be traced conservatively."},
	{XSSDOMSourceEval, StatusSuspected, SeverityMedium, ConfidenceMedium, "Browser-controlled input reaches a code-execution sink", true, "Static analysis cannot prove the input reaches the sink at runtime or bypasses sanitization."},
	{XSSStoredLead, StatusSuspected, SeverityMedium, ConfidenceLow, "Potential stored-input output location", true, "No form was submitted and no stored value was observed; the relationship is a lead only."},
	{XSSEditEndpointOnly, StatusDiscovered, SeverityInformational, ConfidenceLow, "Edit or profile endpoint observed", false, "An edit or profile endpoint alone is not evidence of stored XSS."},

	// CSRF.
	{CSRFStateChangingNoTokenAuth, StatusSuspected, SeverityMedium, ConfidenceLow, "State-changing form without an observed anti-CSRF token", true, "Passive token absence does not prove the server accepts forged requests."},
	{CSRFStateChangingNoTokenNoAuth, StatusSuspected, SeverityLow, ConfidenceLow, "State-changing form without an observed anti-CSRF token in an unauthenticated context", true, "No authenticated session was observed, so the practical impact is reduced and unproven."},
	{CSRFLoginFormNoToken, StatusSuspected, SeverityLow, ConfidenceLow, "Login, search, or logout form without an observed anti-CSRF token", true, "These forms have reduced or different CSRF impact; passive observation does not prove exploitability."},
	{CSRFTokenPresent, StatusDiscovered, SeverityInformational, ConfidenceMedium, "Anti-CSRF token indicator observed", false, "A token field or header does not prove it is unpredictable, bound to the session, or validated server-side."},
	{CSRFSessionCookieNoSameSite, StatusDiscovered, SeverityInformational, ConfidenceMedium, "Session cookie without an explicit SameSite attribute", true, "Modern browsers default to Lax-like behavior when SameSite is absent; this is not a vulnerability claim."},
	{CSRFCookieSameSiteNoneSecure, StatusDiscovered, SeverityLow, ConfidenceMedium, "Session cookie with SameSite=None and Secure", true, "This is a cross-site cookie configuration indicator, not proof of a CSRF weakness."},
	{CSRFCookieSameSiteNoneInsecure, StatusDiscovered, SeverityLow, ConfidenceMedium, "Session cookie with SameSite=None without Secure", true, "This is a cookie configuration indicator; browser rejection and actual cross-site behavior are not proven."},
	{CSRFGetForm, StatusDiscovered, SeverityInformational, ConfidenceLow, "GET form observed", false, "A GET form without state-changing indicators is not a CSRF finding."},
	{CSRFGetStateChanging, StatusSuspected, SeverityMedium, ConfidenceLow, "State-changing GET form without an observed anti-CSRF token", true, "Passive observation does not prove the server accepts forged GET requests or performs the action."},
	{CSRFNonStateChanging, StatusDiscovered, SeverityInformational, ConfidenceLow, "Form without state-changing indicators", false, "No state-changing action or field indicator was observed; this is not a CSRF finding."},

	// Redirect.
	{RedirectParameterOnly, StatusDiscovered, SeverityInformational, ConfidenceLow, "Redirect parameter name observed without a destination", true, "A parameter name alone is not evidence of an open redirect."},
	{RedirectObservedSameOrigin, StatusDiscovered, SeverityInformational, ConfidenceMedium, "Redirect response observed", false, "A same-origin or relative redirect is recorded as an observation, not a finding."},
	{RedirectObservedExternal, StatusPotential, SeverityLow, ConfidenceMedium, "Potential redirect to an out-of-scope destination", true, "The redirect was not followed and no controlled validation was performed."},
	{RedirectObservedExternalAuth, StatusPotential, SeverityMedium, ConfidenceMedium, "Potential redirect in an authentication or OAuth flow", true, "The redirect was not followed; authentication-flow impact is a hypothesis requiring human review."},
	{RedirectNonHTTPScheme, StatusSuspected, SeverityLow, ConfidenceLow, "Redirect destination uses a non-HTTP scheme", true, "The destination was not followed or executed; browser behavior is unknown."},
	{RedirectClientSideTainted, StatusSuspected, SeverityMedium, ConfidenceLow, "Potential client-side redirect from URL input", true, "Static analysis cannot prove the runtime value reaches navigation or bypasses validation."},
	{RedirectUnrelatedURLParameter, StatusDiscovered, SeverityInformational, ConfidenceLow, "URL-like parameter without redirect behavior", false, "A URL-like value without observed redirect behavior is not a redirect finding."},
	{RedirectMissingLocation, StatusInconclusive, SeverityInformational, ConfidenceLow, "Redirect response without Location header", false, "No destination was available for passive review."},
	{RedirectUnusualDestination, StatusSuspected, SeverityLow, ConfidenceLow, "Unusual redirect destination observed", true, "The destination was not followed and its safety is unknown."},

	// GDPR.
	{GDPRPrivacyPolicy, StatusDiscovered, SeverityInformational, ConfidenceMedium, "Privacy policy indicator observed", true, "A link or text indicator does not prove legal compliance or effective consent."},
	{GDPRCookiePolicy, StatusDiscovered, SeverityInformational, ConfidenceMedium, "Cookie policy indicator observed", true, "A policy link does not prove that cookies are actually disclosed or consented to."},
	{GDPRConsentInterface, StatusDiscovered, SeverityInformational, ConfidenceMedium, "Consent interface indicator observed", true, "A banner or CMP script does not prove that consent is valid or that non-essential cookies wait for it."},
	{GDPRNoIndicators, StatusPotential, SeverityLow, ConfidenceLow, "No privacy indicators observed across a meaningful crawl", true, "The crawl is bounded and may not include the privacy page or consent flow."},
	{GDPRAdCookieNoConsent, StatusPotential, SeverityLow, ConfidenceLow, "Analytics or advertising cookie set before consent was observed", true, "Cookie attributes alone do not prove a consent violation; the cookie may be strictly necessary or consent may exist outside the crawl."},
	{GDPRAmbiguousText, StatusInconclusive, SeverityInformational, ConfidenceLow, "Ambiguous privacy text observed", true, "The text is ambiguous and was not interpreted legally."},

	// PII.
	{PIIPublicContactEmail, StatusDiscovered, SeverityInformational, ConfidenceLow, "Public contact email observed", false, "A public contact address is commonly intentional and is not evidence of a data exposure."},
	{PIIManyRecordsAPI, StatusPotential, SeverityMedium, ConfidenceMedium, "Multiple personal-data records in an API or JSON response", true, "The response may be authorized and the records may be synthetic; no access-control conclusion is drawn."},
	{PIIEmailObserved, StatusDiscovered, SeverityInformational, ConfidenceLow, "Email address pattern observed", true, "A syntactic email match does not prove sensitive or unauthorized disclosure."},
	{PIICardWithContext, StatusPotential, SeverityHigh, ConfidenceMedium, "Payment-card pattern with payment context", true, "Luhn validity and context are indicators, not proof of a live card or a breach."},
	{PIICardWithoutContext, StatusDiscovered, SeverityLow, ConfidenceLow, "Payment-card-like number without payment context", true, "A Luhn-valid number without payment context may be a test value or an identifier."},
	{PIIPhoneWithContext, StatusDiscovered, SeverityLow, ConfidenceMedium, "Phone number with context", true, "A phone-shaped value with context is an indicator, not proof of unauthorized disclosure."},
	{PIIGovernmentID, StatusPotential, SeverityHigh, ConfidenceMedium, "Government identifier pattern observed", true, "The identifier may be synthetic, authorized, or public; no breach conclusion is drawn."},
	{PIIFinancialID, StatusPotential, SeverityHigh, ConfidenceMedium, "Financial identifier pattern observed", true, "The identifier may be synthetic, authorized, or public; no breach conclusion is drawn."},
	{PIISuppressed, StatusDiscovered, SeverityInformational, ConfidenceLow, "PII-like value suppressed", false, "The value was suppressed because it lacks sufficient context or validation."},
}

var scoringByIndicator = func() map[Indicator]ScoreRule {
	out := make(map[Indicator]ScoreRule, len(scoringTable))
	for _, rule := range scoringTable {
		out[rule.Indicator] = rule
	}
	return out
}()

// RuleFor returns the scoring rule for an indicator. Unknown indicators are
// rejected so analyzers cannot silently invent a status.
func RuleFor(indicator Indicator) (ScoreRule, bool) {
	rule, ok := scoringByIndicator[indicator]
	return rule, ok
}

// ScoringRules returns a copy of the complete table. Tests and documentation
// generators use it to prove every row is covered.
func ScoringRules() []ScoreRule {
	return append([]ScoreRule(nil), scoringTable...)
}

// ApplyRule fills the status, severity, confidence, title, finding type, and
// default "cannot conclude" text from a scoring rule. The caller supplies the
// module, URL, method, parameter, evidence, remediation, and timestamp.
func ApplyRule(rule ScoreRule, p Params) Params {
	p.Status = rule.Status
	p.Severity = rule.Severity
	p.Confidence = rule.Confidence
	p.Title = rule.Title
	p.Evidence = cloneEvidence(p.Evidence)
	if p.Evidence.Details == nil {
		p.Evidence.Details = make(map[string]string, 1)
	}
	p.Evidence.Details["finding_type"] = string(rule.Indicator)
	if _, exists := p.Evidence.Details["cannot_conclude"]; !exists && rule.CannotConclude != "" {
		p.Evidence.Details["cannot_conclude"] = rule.CannotConclude
	}
	return p
}
