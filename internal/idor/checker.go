package idor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/auth"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/crawler"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
)

const defaultMaxBodyBytes = 256 << 10

// Options configures the controlled IDOR comparison. Sessions and clients are
// intentionally separate per identity; only the rate limiter is shared so the
// configured request rate remains global.
type Options struct {
	Scope         core.Scope
	Profiles      map[auth.Role]auth.Profile
	Sessions      map[auth.Role]*auth.Session
	Timeout       time.Duration
	RatePerSecond float64
	MaxRedirects  int
	UserAgent     string
	Proxy         *url.URL
	Limiter       crawler.Limiter
	MaxBodyBytes  int64
	Clock         core.Clock
}

// Checker performs one explicit owner-versus-other comparison per resource.
type Checker struct {
	scope        core.Scope
	profiles     map[auth.Role]auth.Profile
	sessions     map[auth.Role]*auth.Session
	clients      map[auth.Role]*crawler.Client
	maxBodyBytes int64
	clock        core.Clock
}

// Summary reports comparison accounting and the observed state of each
// identity. It contains no credentials or response bodies.
type Summary struct {
	// Comparisons is the number of resources for which both the owner and
	// comparison requests were attempted.
	Comparisons int
	// Evaluated is the number of manifest resources classified. It includes
	// resources skipped because one or both identities were not authenticated.
	Evaluated int
	States    map[auth.Role]auth.State
}

// NewChecker builds two independent scope-enforcing clients, one per identity.
// It performs no network I/O.
func NewChecker(opts Options) (*Checker, error) {
	if opts.Scope == nil {
		return nil, errors.New("IDOR checker requires a scope")
	}
	maxBodyBytes := opts.MaxBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultMaxBodyBytes
	}
	userAgent := opts.UserAgent
	if userAgent == "" {
		userAgent = "EndEye"
	}
	clock := opts.Clock
	if clock == nil {
		clock = core.SystemClock{}
	}
	profiles := make(map[auth.Role]auth.Profile, 2)
	sessions := make(map[auth.Role]*auth.Session, 2)
	clients := make(map[auth.Role]*crawler.Client, 2)
	roles := []auth.Role{auth.RoleA, auth.RoleB}
	for _, role := range roles {
		profile, ok := opts.Profiles[role]
		if !ok {
			return nil, fmt.Errorf("IDOR checker requires an auth profile for %s", role)
		}
		normalized, err := profile.Normalize()
		if err != nil {
			return nil, fmt.Errorf("auth profile %s: %w", role, err)
		}
		session := opts.Sessions[role]
		if session == nil {
			return nil, fmt.Errorf("IDOR checker requires an auth session for %s", role)
		}
		profiles[role] = normalized
		sessions[role] = session
	}
	for _, role := range roles {
		client, err := crawler.NewClient(crawler.ClientOptions{
			Scope:         opts.Scope,
			Timeout:       opts.Timeout,
			RatePerSecond: opts.RatePerSecond,
			MaxRedirects:  opts.MaxRedirects,
			UserAgent:     userAgent,
			Proxy:         opts.Proxy,
			Limiter:       opts.Limiter,
			Jar:           sessions[role].Jar(),
		})
		if err != nil {
			for _, created := range clients {
				created.CloseIdleConnections()
			}
			return nil, fmt.Errorf("create %s HTTP client: %w", role, err)
		}
		clients[role] = client
	}
	return &Checker{
		scope:        opts.Scope,
		profiles:     profiles,
		sessions:     sessions,
		clients:      clients,
		maxBodyBytes: maxBodyBytes,
		clock:        clock,
	}, nil
}

// Close releases both identities' idle connections.
func (c *Checker) Close() {
	if c == nil {
		return
	}
	for _, client := range c.clients {
		client.CloseIdleConnections()
	}
}

// Compare evaluates every listed resource exactly once. If either identity is
// not authenticated, no resource requests are sent and each resource receives
// an authentication_indeterminate finding; Summary.Comparisons stays zero.
func (c *Checker) Compare(ctx context.Context, manifest Manifest) ([]findings.Finding, Summary, error) {
	if c == nil {
		return nil, Summary{}, errors.New("IDOR checker is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	normalized, err := manifest.Normalize()
	if err != nil {
		return nil, Summary{}, err
	}
	if err := normalized.ValidateScope(c.scope); err != nil {
		return nil, Summary{}, err
	}
	summary := Summary{States: make(map[auth.Role]auth.State, 2)}
	for _, role := range []auth.Role{auth.RoleA, auth.RoleB} {
		state, err := auth.Evaluate(ctx, c.clients[role], c.sessions[role], c.profiles[role], c.maxBodyBytes)
		if err != nil {
			if ctx.Err() != nil {
				return nil, Summary{}, ctx.Err()
			}
			state = auth.StateIndeterminate
		}
		summary.States[role] = state
	}
	results := make([]findings.Finding, 0, len(normalized.Resources))
	for _, resource := range normalized.Resources {
		if err := ctx.Err(); err != nil {
			return nil, Summary{}, err
		}
		summary.Evaluated++
		owner := resource.Owner.Role()
		other := owner.Other()
		observation := Observation{
			Method:                  resource.Method,
			OwnerPrivilege:          resource.OwnerPrivilege,
			OwnerAuthenticated:      summary.States[owner] == auth.StateAuthenticated,
			ComparisonAuthenticated: summary.States[other] == auth.StateAuthenticated,
		}
		if observation.OwnerAuthenticated && observation.ComparisonAuthenticated {
			ownerResponse := c.fetch(ctx, owner, resource)
			if err := ctx.Err(); err != nil {
				return nil, Summary{}, err
			}
			comparisonResponse := c.fetch(ctx, other, resource)
			if err := ctx.Err(); err != nil {
				return nil, Summary{}, err
			}
			summary.Comparisons++
			observation.OwnerStatus = ownerResponse.status
			observation.OwnerBody = ownerResponse.body
			observation.OwnerTruncated = ownerResponse.truncated
			observation.OwnerError = ownerResponse.failed
			observation.ComparisonStatus = comparisonResponse.status
			observation.ComparisonBody = comparisonResponse.body
			observation.ComparisonTruncated = comparisonResponse.truncated
			observation.ComparisonError = comparisonResponse.failed
		}
		classification := Classify(observation)
		finding, err := c.finding(resource, owner, other, classification, observation, summary.States)
		if err != nil {
			return nil, Summary{}, err
		}
		results = append(results, finding)
	}
	return results, summary, nil
}

type fetchResult struct {
	status    int
	body      []byte
	truncated bool
	failed    bool
}

func (c *Checker) fetch(ctx context.Context, role auth.Role, resource Resource) fetchResult {
	session := c.sessions[role]
	client := c.clients[role]
	if session == nil || client == nil {
		return fetchResult{failed: true}
	}
	req, err := http.NewRequestWithContext(ctx, string(resource.Method), resource.URL, nil)
	if err != nil {
		return fetchResult{failed: true}
	}
	req.Header.Set("Accept", "*/*")
	if err := session.Apply(req); err != nil {
		return fetchResult{failed: true}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fetchResult{failed: true}
	}
	defer resp.Body.Close()
	body, truncated, err := readLimited(resp.Body, c.maxBodyBytes)
	if err != nil {
		return fetchResult{failed: true}
	}
	return fetchResult{status: resp.StatusCode, body: body, truncated: truncated}
}

func readLimited(reader io.Reader, max int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(reader, max+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > max {
		return data[:max], true, nil
	}
	return data, false, nil
}

type classificationMeta struct {
	title       string
	status      findings.Status
	severity    findings.Severity
	confidence  findings.Confidence
	summary     string
	remediation string
}

func metaFor(classification Classification) classificationMeta {
	switch classification {
	case ClassificationCrossIdentityAccessSuspected:
		return classificationMeta{
			title:       "IDOR: cross-identity access suspected",
			status:      findings.StatusSuspected,
			severity:    findings.SeverityHigh,
			confidence:  findings.ConfidenceMedium,
			summary:     "Both identities received successful responses with different content for a resource owned by one identity. HTTP 200 alone does not prove an authorization bypass.",
			remediation: "Verify object-level authorization on the server and confirm the resource is restricted to its owner. Review the comparison manually before treating it as a confirmed issue.",
		}
	case ClassificationVerticalPrivilegeEscalationSuspected:
		return classificationMeta{
			title:       "IDOR: vertical privilege escalation suspected",
			status:      findings.StatusSuspected,
			severity:    findings.SeverityHigh,
			confidence:  findings.ConfidenceMedium,
			summary:     "The higher-privileged owner identity and the lower-privileged comparison identity received distinct successful responses for the same resource. HTTP 200 and a body difference do not prove privilege escalation.",
			remediation: "Verify object-level and role-level authorization on the server and confirm the lower-privileged identity should not receive the owner's view. Review the comparison manually before treating it as a confirmed issue.",
		}
	case ClassificationAccessDenied:
		return classificationMeta{
			title:       "IDOR: resource access denied during comparison",
			status:      findings.StatusNotApplicable,
			severity:    findings.SeverityInformational,
			confidence:  findings.ConfidenceHigh,
			summary:     "At least one identity received HTTP 401 or 403. The comparison did not observe cross-identity access.",
			remediation: "No action required for this observation; retain server-side authorization checks.",
		}
	case ClassificationOwnerAccessObserved:
		return classificationMeta{
			title:       "IDOR: owner access observed; comparison inconclusive",
			status:      findings.StatusInconclusive,
			severity:    findings.SeverityInformational,
			confidence:  findings.ConfidenceLow,
			summary:     "The owner identity accessed the resource, but the comparison identity did not return a comparable successful response.",
			remediation: "Review the comparison response and confirm the resource is owner-restricted.",
		}
	case ClassificationPublicResourceOrSharedAccess:
		return classificationMeta{
			title:       "IDOR: identical responses suggest public or shared access",
			status:      findings.StatusNotApplicable,
			severity:    findings.SeverityInformational,
			confidence:  findings.ConfidenceMedium,
			summary:     "Both identities received identical response bodies. Identical generic content is not sufficient evidence of an authorization bypass.",
			remediation: "Confirm whether the resource is intentionally public or shared.",
		}
	case ClassificationAuthenticationIndeterminate:
		return classificationMeta{
			title:       "IDOR: authentication could not be established",
			status:      findings.StatusInconclusive,
			severity:    findings.SeverityInformational,
			confidence:  findings.ConfidenceLow,
			summary:     "One or both identities were not authenticated, so no resource comparison was performed.",
			remediation: "Verify the auth profile indicators and secret_env credentials, then rerun in active mode.",
		}
	case ClassificationInsufficientEvidence:
		return classificationMeta{
			title:       "IDOR: insufficient evidence",
			status:      findings.StatusInconclusive,
			severity:    findings.SeverityInformational,
			confidence:  findings.ConfidenceLow,
			summary:     "A resource request failed or returned no usable evidence. No authorization conclusion was drawn.",
			remediation: "Review the resource URL, method, and server availability.",
		}
	default:
		return classificationMeta{
			title:       "IDOR: comparison inconclusive",
			status:      findings.StatusInconclusive,
			severity:    findings.SeverityInformational,
			confidence:  findings.ConfidenceLow,
			summary:     "The comparison did not produce enough distinguishable evidence to classify access.",
			remediation: "Review the resource and comparison responses manually.",
		}
	}
}

func (c *Checker) finding(resource Resource, owner, other auth.Role, classification Classification, observation Observation, states map[auth.Role]auth.State) (findings.Finding, error) {
	safeURL := findings.SafeURL(resource.URL)
	if safeURL == "[invalid-url]" {
		return findings.Finding{}, errors.New("IDOR resource URL could not be safely rendered")
	}
	fingerprint := resourceFingerprint(resource.ID)
	meta := metaFor(classification)
	title := fmt.Sprintf("%s [resource %s]", meta.title, fingerprint)
	details := map[string]string{
		"classification":            string(classification),
		"resource_fingerprint":      fingerprint,
		"owner_identity":            string(owner),
		"comparison_identity":       string(other),
		"method":                    string(resource.Method),
		"owner_status":              statusText(observation.OwnerStatus, observation.OwnerAuthenticated),
		"comparison_status":         statusText(observation.ComparisonStatus, observation.ComparisonAuthenticated),
		"owner_authentication":      string(states[owner]),
		"comparison_authentication": string(states[other]),
		"body_relation":             bodyRelation(observation),
	}
	switch classification {
	case ClassificationCrossIdentityAccessSuspected:
		details["access_direction"] = "horizontal"
	case ClassificationVerticalPrivilegeEscalationSuspected:
		details["access_direction"] = "vertical"
		details["owner_privilege"] = string(resource.OwnerPrivilege.Effective())
		details["comparison_privilege"] = "standard"
	}
	return findings.New(findings.Params{
		Module:     "iac",
		Title:      title,
		URL:        safeURL,
		Method:     resource.Method,
		Status:     meta.status,
		Severity:   meta.severity,
		Confidence: meta.confidence,
		Evidence: findings.Evidence{
			Summary:  meta.summary,
			Location: safeURL,
			Details:  details,
		},
		Remediation: meta.remediation,
		Timestamp:   c.clock.Now(),
	})
}

func statusText(status int, authenticated bool) string {
	if !authenticated {
		return "not_requested"
	}
	if status == 0 {
		return "unavailable"
	}
	return strconv.Itoa(status)
}

func bodyRelation(observation Observation) string {
	if observation.OwnerError || observation.ComparisonError ||
		!success(observation.OwnerStatus) || !success(observation.ComparisonStatus) {
		return "unavailable"
	}
	if observation.Method != endpoint.MethodGET {
		return "not_compared"
	}
	if len(observation.OwnerBody) == 0 || len(observation.ComparisonBody) == 0 {
		return "empty"
	}
	if observation.OwnerTruncated || observation.ComparisonTruncated {
		if bytes.Equal(observation.OwnerBody, observation.ComparisonBody) {
			return "identical_truncated"
		}
		return "different_truncated"
	}
	if bytes.Equal(observation.OwnerBody, observation.ComparisonBody) {
		return "identical"
	}
	return "different"
}

func resourceFingerprint(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])[:16]
}
