package findings

import (
	"strings"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

func TestScoringTableRowsAreValidAndPassive(t *testing.T) {
	seen := make(map[Indicator]struct{}, len(scoringTable))
	passive := map[Status]bool{
		StatusDiscovered:    true,
		StatusSuspected:     true,
		StatusPotential:     true,
		StatusInconclusive:  true,
		StatusNotApplicable: true,
	}
	for _, rule := range ScoringRules() {
		t.Run(string(rule.Indicator), func(t *testing.T) {
			if strings.TrimSpace(string(rule.Indicator)) == "" {
				t.Fatal("indicator is empty")
			}
			if _, exists := seen[rule.Indicator]; exists {
				t.Fatalf("indicator %q is duplicated", rule.Indicator)
			}
			seen[rule.Indicator] = struct{}{}
			if !rule.Status.Valid() {
				t.Fatalf("invalid status %q", rule.Status)
			}
			if rule.Status == StatusValidated || !passive[rule.Status] {
				t.Fatalf("passive table must not emit status %q", rule.Status)
			}
			if !rule.Severity.Valid() {
				t.Fatalf("invalid severity %q", rule.Severity)
			}
			if !rule.Confidence.Valid() {
				t.Fatalf("invalid confidence %q", rule.Confidence)
			}
			if strings.TrimSpace(rule.Title) == "" {
				t.Fatal("title is empty")
			}
			if strings.TrimSpace(rule.CannotConclude) == "" {
				t.Fatal("cannot-conclude text is empty")
			}
			got, ok := RuleFor(rule.Indicator)
			if !ok || got != rule {
				t.Fatalf("RuleFor(%q) = %+v, %v", rule.Indicator, got, ok)
			}
		})
	}
	if _, ok := RuleFor(Indicator("unknown.indicator")); ok {
		t.Fatal("unknown indicator was accepted")
	}
}

func TestScoringTableCoversM3Rows(t *testing.T) {
	required := []Indicator{
		XSSReflectionUnencoded,
		XSSReflectionRCDATA,
		XSSReflectionUnencodedUnattributed,
		XSSReflectionRCDATAUnattributed,
		XSSReflectionEncoded,
		XSSReflectionShortOrCommon,
		XSSDOMSinkOnly,
		XSSDOMSourceSinkFlow,
		XSSDOMSourceSinkSameFile,
		XSSDOMSourceEval,
		XSSStoredLead,
		XSSEditEndpointOnly,
		CSRFStateChangingNoTokenAuth,
		CSRFStateChangingNoTokenNoAuth,
		CSRFLoginFormNoToken,
		CSRFTokenPresent,
		CSRFSessionCookieNoSameSite,
		CSRFCookieSameSiteNoneSecure,
		CSRFCookieSameSiteNoneInsecure,
		CSRFGetForm,
		CSRFGetStateChanging,
		CSRFNonStateChanging,
		RedirectParameterOnly,
		RedirectObservedSameOrigin,
		RedirectObservedExternal,
		RedirectObservedExternalAuth,
		RedirectNonHTTPScheme,
		RedirectClientSideTainted,
		RedirectUnrelatedURLParameter,
		RedirectMissingLocation,
		RedirectUnusualDestination,
		GDPRPrivacyPolicy,
		GDPRCookiePolicy,
		GDPRConsentInterface,
		GDPRNoIndicators,
		GDPRAdCookieNoConsent,
		GDPRAmbiguousText,
		PIIPublicContactEmail,
		PIIManyRecordsAPI,
		PIIEmailObserved,
		PIICardWithContext,
		PIICardWithoutContext,
		PIIPhoneWithContext,
		PIIGovernmentID,
		PIIFinancialID,
		PIISuppressed,
	}
	for _, indicator := range required {
		if _, ok := RuleFor(indicator); !ok {
			t.Errorf("required M3 indicator %q is missing", indicator)
		}
	}
}

func TestScoringTableMatchesSpecifiedValues(t *testing.T) {
	tests := []struct {
		indicator  Indicator
		status     Status
		severity   Severity
		confidence Confidence
		finding    bool
	}{
		{XSSReflectionUnencoded, StatusPotential, SeverityMedium, ConfidenceMedium, true},
		{XSSReflectionRCDATA, StatusPotential, SeverityMedium, ConfidenceMedium, true},
		{XSSReflectionUnencodedUnattributed, StatusPotential, SeverityMedium, ConfidenceLow, true},
		{XSSReflectionRCDATAUnattributed, StatusPotential, SeverityMedium, ConfidenceLow, true},
		{XSSReflectionEncoded, StatusDiscovered, SeverityInformational, ConfidenceLow, false},
		{XSSReflectionShortOrCommon, StatusDiscovered, SeverityInformational, ConfidenceLow, false},
		{XSSDOMSinkOnly, StatusDiscovered, SeverityInformational, ConfidenceLow, true},
		{XSSDOMSourceSinkFlow, StatusSuspected, SeverityMedium, ConfidenceMedium, true},
		{XSSDOMSourceSinkSameFile, StatusSuspected, SeverityLow, ConfidenceLow, true},
		{XSSDOMSourceEval, StatusSuspected, SeverityMedium, ConfidenceMedium, true},
		{XSSStoredLead, StatusSuspected, SeverityMedium, ConfidenceLow, true},
		{XSSEditEndpointOnly, StatusDiscovered, SeverityInformational, ConfidenceLow, false},
		{CSRFStateChangingNoTokenAuth, StatusSuspected, SeverityMedium, ConfidenceLow, true},
		{CSRFStateChangingNoTokenNoAuth, StatusSuspected, SeverityLow, ConfidenceLow, true},
		{CSRFLoginFormNoToken, StatusSuspected, SeverityLow, ConfidenceLow, true},
		{CSRFTokenPresent, StatusDiscovered, SeverityInformational, ConfidenceMedium, false},
		{CSRFSessionCookieNoSameSite, StatusDiscovered, SeverityInformational, ConfidenceMedium, true},
		{CSRFCookieSameSiteNoneSecure, StatusDiscovered, SeverityLow, ConfidenceMedium, true},
		{CSRFCookieSameSiteNoneInsecure, StatusDiscovered, SeverityLow, ConfidenceMedium, true},
		{CSRFGetForm, StatusDiscovered, SeverityInformational, ConfidenceLow, false},
		{CSRFGetStateChanging, StatusSuspected, SeverityMedium, ConfidenceLow, true},
		{CSRFNonStateChanging, StatusDiscovered, SeverityInformational, ConfidenceLow, false},
		{RedirectParameterOnly, StatusDiscovered, SeverityInformational, ConfidenceLow, true},
		{RedirectObservedSameOrigin, StatusDiscovered, SeverityInformational, ConfidenceMedium, false},
		{RedirectObservedExternal, StatusPotential, SeverityLow, ConfidenceMedium, true},
		{RedirectObservedExternalAuth, StatusPotential, SeverityMedium, ConfidenceMedium, true},
		{RedirectNonHTTPScheme, StatusSuspected, SeverityLow, ConfidenceLow, true},
		{RedirectClientSideTainted, StatusSuspected, SeverityMedium, ConfidenceLow, true},
		{RedirectUnrelatedURLParameter, StatusDiscovered, SeverityInformational, ConfidenceLow, false},
		{RedirectMissingLocation, StatusInconclusive, SeverityInformational, ConfidenceLow, false},
		{RedirectUnusualDestination, StatusSuspected, SeverityLow, ConfidenceLow, true},
		{GDPRPrivacyPolicy, StatusDiscovered, SeverityInformational, ConfidenceMedium, true},
		{GDPRCookiePolicy, StatusDiscovered, SeverityInformational, ConfidenceMedium, true},
		{GDPRConsentInterface, StatusDiscovered, SeverityInformational, ConfidenceMedium, true},
		{GDPRNoIndicators, StatusPotential, SeverityLow, ConfidenceLow, true},
		{GDPRAdCookieNoConsent, StatusPotential, SeverityLow, ConfidenceLow, true},
		{GDPRAmbiguousText, StatusInconclusive, SeverityInformational, ConfidenceLow, true},
		{PIIPublicContactEmail, StatusDiscovered, SeverityInformational, ConfidenceLow, false},
		{PIIManyRecordsAPI, StatusPotential, SeverityMedium, ConfidenceMedium, true},
		{PIIEmailObserved, StatusDiscovered, SeverityInformational, ConfidenceLow, true},
		{PIICardWithContext, StatusPotential, SeverityHigh, ConfidenceMedium, true},
		{PIICardWithoutContext, StatusDiscovered, SeverityLow, ConfidenceLow, true},
		{PIIPhoneWithContext, StatusDiscovered, SeverityLow, ConfidenceMedium, true},
		{PIIGovernmentID, StatusPotential, SeverityHigh, ConfidenceMedium, true},
		{PIIFinancialID, StatusPotential, SeverityHigh, ConfidenceMedium, true},
		{PIISuppressed, StatusDiscovered, SeverityInformational, ConfidenceLow, false},
	}
	for _, tt := range tests {
		t.Run(string(tt.indicator), func(t *testing.T) {
			rule, ok := RuleFor(tt.indicator)
			if !ok {
				t.Fatalf("indicator %q is missing", tt.indicator)
			}
			if rule.Status != tt.status || rule.Severity != tt.severity || rule.Confidence != tt.confidence || rule.Finding != tt.finding {
				t.Fatalf("rule = %+v, want status=%s severity=%s confidence=%s finding=%v",
					rule, tt.status, tt.severity, tt.confidence, tt.finding)
			}
		})
	}
}

func TestReflectionAttributionConfidenceAdjustment(t *testing.T) {
	tests := []struct {
		name     string
		base     Indicator
		adjusted Indicator
	}{
		{"unencoded", XSSReflectionUnencoded, XSSReflectionUnencodedUnattributed},
		{"rcdata", XSSReflectionRCDATA, XSSReflectionRCDATAUnattributed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base, ok := RuleFor(tt.base)
			if !ok {
				t.Fatalf("base rule %q is missing", tt.base)
			}
			adjusted, ok := RuleFor(tt.adjusted)
			if !ok {
				t.Fatalf("adjusted rule %q is missing", tt.adjusted)
			}
			if base.Confidence != ConfidenceMedium || adjusted.Confidence != ConfidenceLow {
				t.Fatalf("confidence base=%s adjusted=%s, want medium lowered one level to low (the floor)", base.Confidence, adjusted.Confidence)
			}
			if adjusted.Status != base.Status || adjusted.Severity != base.Severity || adjusted.Title != base.Title || !adjusted.Finding {
				t.Fatalf("adjusted rule changed more than confidence: base=%+v adjusted=%+v", base, adjusted)
			}
			if !strings.Contains(adjusted.CannotConclude, "attribution not established") {
				t.Fatalf("cannot_conclude does not explain attribution: %q", adjusted.CannotConclude)
			}
			applied := ApplyRule(adjusted, Params{Evidence: Evidence{}})
			if applied.Confidence != ConfidenceLow {
				t.Fatalf("ApplyRule confidence = %s, want low", applied.Confidence)
			}
		})
	}
}

func TestScoringTableExplainsMinifiedAndVendorDOMCap(t *testing.T) {
	rule, ok := RuleFor(XSSDOMSourceSinkSameFile)
	if !ok {
		t.Fatal("same-file rule missing")
	}
	for _, want := range []string{"minified", "known-library"} {
		if !strings.Contains(rule.CannotConclude, want) {
			t.Fatalf("cannot-conclude text does not mention %q: %q", want, rule.CannotConclude)
		}
	}
}

func TestApplyRuleSetsStableFindingType(t *testing.T) {
	rule, ok := RuleFor(XSSDOMSourceSinkFlow)
	if !ok {
		t.Fatal("rule missing")
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	p := Params{
		Module:    "xss",
		URL:       "https://example.com/app",
		Method:    endpoint.MethodGET,
		Evidence:  Evidence{Summary: "source reaches sink"},
		Timestamp: now,
	}
	p = ApplyRule(rule, p)
	if p.Status != rule.Status || p.Severity != rule.Severity || p.Confidence != rule.Confidence {
		t.Fatalf("ApplyRule did not apply scoring: %+v", p)
	}
	if got := p.Evidence.Details["finding_type"]; got != string(XSSDOMSourceSinkFlow) {
		t.Fatalf("finding_type = %q", got)
	}
	if got := p.Evidence.Details["cannot_conclude"]; got != rule.CannotConclude {
		t.Fatalf("cannot_conclude = %q", got)
	}
	f, err := New(p)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if f.Title != rule.Title {
		t.Fatalf("title = %q, want %q", f.Title, rule.Title)
	}
}

func TestFindingIDUsesStableTypeNotTitle(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	base := Params{
		Module:     "xss",
		Title:      "Source reaches sink",
		URL:        "https://example.com/app",
		Method:     endpoint.MethodGET,
		Status:     StatusSuspected,
		Severity:   SeverityMedium,
		Confidence: ConfidenceMedium,
		Evidence:   Evidence{Summary: "source reaches sink", Details: map[string]string{"finding_type": "xss.dom.flow"}},
		Timestamp:  now,
	}
	first, err := New(base)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	renamed := base
	renamed.Title = "Completely different wording"
	second, err := New(renamed)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if first.ID != second.ID {
		t.Fatalf("title changed the ID: %q vs %q", first.ID, second.ID)
	}
	differentType := base
	differentType.Title = "Source reaches sink"
	differentType.Evidence = Evidence{Summary: "source reaches sink", Details: map[string]string{"finding_type": "xss.dom.sink_only"}}
	third, err := New(differentType)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if first.ID == third.ID {
		t.Fatal("different finding types shared an ID")
	}
}
