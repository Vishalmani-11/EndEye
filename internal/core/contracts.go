// Package core defines the contracts shared by EndEye's scanner pipeline.
package core

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

// Mode selects passive analysis or controlled active validation.
type Mode string

const (
	ModePassive Mode = "passive"
	ModeActive  Mode = "active"
)

// Valid reports whether m is a known mode.
func (m Mode) Valid() bool {
	return m == ModePassive || m == ModeActive
}

// ParseMode parses a mode string.
func ParseMode(raw string) (Mode, error) {
	m := Mode(raw)
	if !m.Valid() {
		return "", fmt.Errorf("mode must be passive or active")
	}
	return m, nil
}

// Clock is injectable so scans and tests are deterministic.
type Clock interface {
	Now() time.Time
}

// SystemClock is the production clock.
type SystemClock struct{}

// Now implements Clock.
func (SystemClock) Now() time.Time { return time.Now().UTC() }

// Logger is the structured logging contract. Implementations must redact
// secrets before writing. No application package should write directly to
// stdout/stderr for diagnostic output.
type Logger interface {
	Debug(msg string, args ...any)
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
}

// Scope is the central authorization and SSRF boundary. Every outbound URL
// and every resolved dial address must be checked through it.
type Scope interface {
	CheckURL(rawURL string) error
	ValidateAddr(addr netip.Addr) error
	ActiveAllowed() bool
}

// HTTPClient is the single HTTP abstraction injected into analyzers. The
// concrete implementation is responsible for enforcing scope, safe methods,
// rate limits, and redirect policy.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// Session is an isolated authenticated identity. Apply must never print or
// otherwise expose its credentials.
type Session interface {
	Name() string
	Apply(req *http.Request) error
}

// ScanInput is the read-only input handed to every analyzer. Endpoints are a
// defensive copy; callers must not mutate Scope, Sessions, or other shared
// dependencies. Observations and Scripts are bounded copies of responses
// already retrieved by the crawler; passive analyzers must not fetch more.
type ScanInput struct {
	Target       string
	Endpoints    endpoint.Snapshot
	Observations []observation.Response
	Scripts      []observation.Script
	Scope        Scope
	HTTP         HTTPClient
	Sessions     map[string]Session
	Mode         Mode
	Logger       Logger
	Clock        Clock
	// Observe records a non-finding fact on the matching endpoint. It is
	// optional and nil-safe through RecordObservation.
	Observe func(endpoint.Observation)
}

// RecordObservation records a non-finding fact when the caller supplied an
// observation sink. Analyzers use it for encoded reflections, same-origin
// redirects, token presence, and other facts that are not security issues.
func (in ScanInput) RecordObservation(obs endpoint.Observation) {
	if in.Observe != nil {
		in.Observe(obs)
	}
}

// Now returns the injected clock time, falling back to UTC system time. It
// keeps finding construction deterministic in tests without hiding clock use
// inside individual analyzers.
func (in ScanInput) Now() time.Time {
	if in.Clock != nil {
		return in.Clock.Now().UTC()
	}
	return time.Now().UTC()
}

// Module is a passive analyzer.
type Module interface {
	Name() string
	Description() string
	Analyze(ctx context.Context, in ScanInput) ([]findings.Finding, error)
}

// ActiveModule can perform controlled validation after passive analysis.
// It must only be invoked in active mode with an allowing scope.
type ActiveModule interface {
	Module
	Validate(ctx context.Context, in ScanInput, candidates []findings.Finding) ([]findings.Finding, error)
}
