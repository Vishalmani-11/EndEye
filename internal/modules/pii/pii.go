// Package pii implements EndEye's conservative passive PII detector. Raw
// values are never retained in findings, reports, logs, or default terminal
// output. The explicit --show-pii terminal display re-detects a matched value
// on demand and prints it once; it is never persisted.
package pii

import (
	"bytes"
	"context"
	"fmt"
	"mime"
	"sort"
	"strconv"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

// Analyzer detects potential PII in already-fetched response bodies.
type Analyzer struct{}

// New creates a passive PII analyzer.
func New() *Analyzer { return &Analyzer{} }

// Name implements core.Module.
func (*Analyzer) Name() string { return "pii" }

// Description implements core.Module.
func (*Analyzer) Description() string {
	return "Conservative passive PII pattern detection with context suppression and masking"
}

// Analyze implements core.Module. It never fetches additional records and
// never stores raw matched values.
func (a *Analyzer) Analyze(ctx context.Context, in core.ScanInput) ([]findings.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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

	for _, obs := range in.Observations {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(obs.Body) == 0 {
			continue
		}
		matches := AnalyzeBody(obs.Body, obs.URL)
		var reportable, suppressed []Match
		for _, match := range matches {
			if match.Suppressed {
				suppressed = append(suppressed, match)
				continue
			}
			reportable = append(reportable, match)
		}
		if isAPIResponse(obs.ContentType, obs.Body) {
			if counts, many := manyRecords(reportable); many {
				finding, err := buildManyRecordsFinding(in, obs, counts)
				if err := add(finding, err); err != nil {
					return nil, fmt.Errorf("pii: %w", err)
				}
				recordSuppressed(in, obs, suppressed)
				continue
			}
		}
		for _, match := range reportable {
			finding, err := buildFinding(in, obs, match)
			if err := add(finding, err); err != nil {
				return nil, fmt.Errorf("pii: %w", err)
			}
		}
		recordSuppressed(in, obs, suppressed)
	}
	return out, nil
}

func buildFinding(in core.ScanInput, obs observation.Response, match Match) (findings.Finding, error) {
	indicator := indicatorFor(match)
	rule, ok := findings.RuleFor(indicator)
	if !ok {
		return findings.Finding{}, fmt.Errorf("unknown scoring indicator %q", indicator)
	}
	if !rule.Finding {
		return findings.Finding{}, nil
	}
	url := findings.SafeURL(obs.URL)
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive response-body pattern and context analysis",
		SourceURL:       url,
		Location:        "response body at " + url + ":" + strconv.Itoa(match.Line),
		Observed:        observedText(match),
		Extra: map[string]string{
			"category":       string(match.Category),
			"count":          strconv.Itoa(match.Count),
			"sample":         match.Sample,
			"content_type":   obs.ContentType,
			"context":        match.Context,
			"body_truncated": strconv.FormatBool(obs.Truncated),
		},
	})
	params := findings.ApplyRule(rule, findings.Params{
		Module:      "pii",
		URL:         url,
		Method:      methodOrGet(obs.Method),
		Evidence:    evidence,
		Remediation: remediationFor(match.Category),
		Timestamp:   in.Now(),
	})
	return findings.New(params)
}

func buildManyRecordsFinding(in core.ScanInput, obs observation.Response, counts map[Category]int) (findings.Finding, error) {
	rule, ok := findings.RuleFor(findings.PIIManyRecordsAPI)
	if !ok {
		return findings.Finding{}, fmt.Errorf("unknown scoring indicator %q", findings.PIIManyRecordsAPI)
	}
	url := findings.SafeURL(obs.URL)
	total := 0
	categories := make([]string, 0, len(counts))
	for category, count := range counts {
		if count == 0 {
			continue
		}
		total += count
		categories = append(categories, string(category)+"="+strconv.Itoa(count))
	}
	sort.Strings(categories)
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive JSON record and PII pattern count",
		SourceURL:       url,
		Location:        "response body at " + url,
		Observed:        "A JSON or API response contained multiple personal-data pattern matches. Raw values were masked and not retained.",
		Extra: map[string]string{
			"record_count":   strconv.Itoa(total),
			"categories":     strings.Join(categories, ", "),
			"content_type":   obs.ContentType,
			"body_truncated": strconv.FormatBool(obs.Truncated),
		},
	})
	params := findings.ApplyRule(rule, findings.Params{
		Module:      "pii",
		URL:         url,
		Method:      methodOrGet(obs.Method),
		Evidence:    evidence,
		Remediation: "Restrict API responses to authorized fields and records, paginate or aggregate where possible, and avoid returning bulk personal data.",
		Timestamp:   in.Now(),
	})
	return findings.New(params)
}

func recordSuppressed(in core.ScanInput, obs observation.Response, matches []Match) {
	for _, match := range matches {
		text := "PII-like value suppressed (" + string(match.Category) + ", reason " + match.Reason +
			", sample " + match.Sample + "); no finding emitted."
		if match.Reason == "public_contact" {
			text = "Public contact email observed and suppressed as a PII finding (sample " + match.Sample +
				"); public contact addresses are commonly intentional."
		}
		in.RecordObservation(endpoint.Observation{
			URL:    obs.URL,
			Method: methodOrGet(obs.Method),
			Text:   text,
		})
	}
}

func indicatorFor(match Match) findings.Indicator {
	switch match.Category {
	case CategoryEmail:
		return findings.PIIEmailObserved
	case CategoryCard:
		if match.Context == "payment" {
			return findings.PIICardWithContext
		}
		return findings.PIICardWithoutContext
	case CategoryPhone:
		return findings.PIIPhoneWithContext
	case CategoryGovernmentID:
		return findings.PIIGovernmentID
	case CategoryFinancial:
		return findings.PIIFinancialID
	default:
		return findings.PIISuppressed
	}
}

func observedText(match Match) string {
	switch match.Category {
	case CategoryEmail:
		return "A masked email pattern was observed in an already-fetched response. The raw value was not retained."
	case CategoryCard:
		if match.Context == "payment" {
			return "A Luhn-valid payment-card pattern was observed near payment context. The raw value was masked and not retained."
		}
		return "A Luhn-valid payment-card pattern was observed without payment context. The raw value was masked and not retained."
	case CategoryPhone:
		return "A phone-shaped value was observed near phone context. The raw value was masked and not retained."
	case CategoryGovernmentID:
		return "A government-identifier pattern was observed. The raw value was masked and not retained."
	case CategoryFinancial:
		return "A financial-identifier pattern was observed. The raw value was masked and not retained."
	default:
		return "A masked personal-data pattern was observed. The raw value was not retained."
	}
}

func remediationFor(category Category) string {
	switch category {
	case CategoryEmail:
		return "Minimize or remove personal email addresses from responses that do not require them, enforce authorization, and avoid logging raw values."
	case CategoryCard:
		return "Never return full payment-card numbers; use tokenization, mask PANs, and review PCI scope."
	case CategoryPhone:
		return "Minimize phone numbers in responses, enforce appropriate access controls, and avoid logging raw values."
	case CategoryGovernmentID:
		return "Remove or mask government identifiers unless strictly required; enforce authorization and retention limits."
	case CategoryFinancial:
		return "Remove or mask financial identifiers unless strictly required; enforce authorization and retention limits."
	default:
		return "Minimize personal data in responses and enforce appropriate access controls."
	}
}

func isAPIResponse(contentType string, body []byte) bool {
	if contentType != "" {
		if mediaType, _, err := mime.ParseMediaType(contentType); err == nil {
			if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") ||
				mediaType == "application/xml" || mediaType == "text/xml" {
				return true
			}
		}
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	return trimmed[0] == '{' || trimmed[0] == '['
}

func manyRecords(matches []Match) (map[Category]int, bool) {
	counts := make(map[Category]int)
	for _, match := range matches {
		counts[match.Category] += match.Count
	}
	many := counts[CategoryEmail] >= 5 ||
		counts[CategoryCard] >= 2 ||
		counts[CategoryGovernmentID] >= 2 ||
		counts[CategoryFinancial] >= 2 ||
		counts[CategoryPhone] >= 5
	return counts, many
}

func methodOrGet(method endpoint.Method) endpoint.Method {
	if method.Valid() {
		return method
	}
	return endpoint.MethodGET
}
