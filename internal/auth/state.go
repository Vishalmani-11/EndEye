package auth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

// ErrProbeFailed is the sanitized authentication-probe failure. It never
// carries a URL, header, cookie, or response body.
var ErrProbeFailed = errors.New("authentication probe failed")

// State is the observed authentication state of one identity.
type State string

const (
	StateAuthenticated   State = "authenticated"
	StateUnauthenticated State = "unauthenticated"
	StateExpired         State = "expired"
	StateIndeterminate   State = "indeterminate"
)

// Valid reports whether s is a known state.
func (s State) Valid() bool {
	switch s {
	case StateAuthenticated, StateUnauthenticated, StateExpired, StateIndeterminate:
		return true
	default:
		return false
	}
}

// String implements fmt.Stringer.
func (s State) String() string { return string(s) }

// Signals are the already-reduced observations used to classify an identity.
// Keeping classification pure makes it deterministic and fuzzable without
// network access.
type Signals struct {
	AuthenticatedMatch          bool
	UnauthenticatedMatch        bool
	AuthenticatedStatus         int
	RedirectedToUnauthenticated bool
}

// Classify maps probe signals to an authentication state. Conflicting or
// absent indicators always produce indeterminate; a rejected authenticated
// probe paired with a matching login page is treated as expired.
func Classify(signals Signals) State {
	unauthenticatedSignal := signals.UnauthenticatedMatch || signals.RedirectedToUnauthenticated
	switch {
	case signals.AuthenticatedMatch && unauthenticatedSignal:
		return StateIndeterminate
	case signals.AuthenticatedMatch:
		return StateAuthenticated
	case signals.RedirectedToUnauthenticated:
		return StateExpired
	case signals.UnauthenticatedMatch:
		if signals.AuthenticatedStatus == http.StatusUnauthorized ||
			signals.AuthenticatedStatus == http.StatusForbidden {
			return StateExpired
		}
		return StateUnauthenticated
	default:
		return StateIndeterminate
	}
}

// ProbeResult is the bounded, non-secret result of one indicator request.
type ProbeResult struct {
	Status    int
	Body      []byte
	Truncated bool
	FinalURL  string
}

// Match reports whether a probe satisfies an indicator. A body marker is
// matched case-sensitively against the bounded body.
func Match(indicator Indicator, probe ProbeResult) bool {
	if probe.Status != indicator.Status {
		return false
	}
	if indicator.BodyContains == "" {
		return true
	}
	return bytes.Contains(probe.Body, []byte(indicator.BodyContains))
}

// Probe fetches one indicator with the identity's session applied. The client
// must be configured with session.Jar() so the identity's cookies are sent and
// response cookies remain isolated. Transport failures are sanitized and never
// include the URL or response detail.
func Probe(ctx context.Context, client core.HTTPClient, session *Session, indicator Indicator, maxBodyBytes int64) (ProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if client == nil || session == nil {
		return ProbeResult{}, ErrProbeFailed
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = 256 << 10
	}
	normalized, err := normalizeIndicator(indicator, "indicator")
	if err != nil {
		return ProbeResult{}, ErrProbeFailed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, normalized.URL, nil)
	if err != nil {
		return ProbeResult{}, ErrProbeFailed
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")
	if err := session.Apply(req); err != nil {
		return ProbeResult{}, ErrProbeFailed
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ProbeResult{}, ctx.Err()
		}
		return ProbeResult{}, ErrProbeFailed
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return ProbeResult{}, ctx.Err()
		}
		return ProbeResult{}, ErrProbeFailed
	}
	truncated := false
	if int64(len(body)) > maxBodyBytes {
		body = body[:maxBodyBytes]
		truncated = true
	}
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		if normalizedFinal, err := endpoint.NormalizeURL(resp.Request.URL.String()); err == nil {
			finalURL = normalizedFinal
		}
	}
	return ProbeResult{Status: resp.StatusCode, Body: body, Truncated: truncated, FinalURL: finalURL}, nil
}

// Evaluate probes both indicators with one identity and classifies the
// resulting state. The client must be configured with session.Jar(). Any probe
// failure fails closed to indeterminate.
func Evaluate(ctx context.Context, client core.HTTPClient, session *Session, profile Profile, maxBodyBytes int64) (State, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normalized, err := profile.Normalize()
	if err != nil {
		return StateIndeterminate, err
	}
	authProbe, authErr := Probe(ctx, client, session, normalized.AuthenticatedIndicator, maxBodyBytes)
	if ctx.Err() != nil {
		return StateIndeterminate, ctx.Err()
	}
	unauthProbe, unauthErr := Probe(ctx, client, session, normalized.UnauthenticatedIndicator, maxBodyBytes)
	if ctx.Err() != nil {
		return StateIndeterminate, ctx.Err()
	}
	if authErr != nil || unauthErr != nil {
		return StateIndeterminate, ErrProbeFailed
	}
	redirected := authProbe.FinalURL != "" &&
		authProbe.FinalURL == normalized.UnauthenticatedIndicator.URL
	return Classify(Signals{
		AuthenticatedMatch:          Match(normalized.AuthenticatedIndicator, authProbe),
		UnauthenticatedMatch:        Match(normalized.UnauthenticatedIndicator, unauthProbe),
		AuthenticatedStatus:         authProbe.Status,
		RedirectedToUnauthenticated: redirected,
	}), nil
}
