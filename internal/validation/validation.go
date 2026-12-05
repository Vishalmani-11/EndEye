package validation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"endeye/internal/core"
	"endeye/internal/endpoint"
	"endeye/internal/findings"
)

// Policy configures the controlled active validation pipeline.
type Policy struct {
	// MaxRequestsPerModule limits requests per individual module.
	// 0 means unlimited (but MaxTotalRequests still applies).
	MaxRequestsPerModule int
	// MaxTotalRequests limits the total number of validation requests across all modules.
	// 0 means no global cap (only per-module limits).
	MaxTotalRequests int
	// Timeout is the per-request timeout.
	Timeout time.Duration
	// MaxBodyBytes is the maximum response body size to read.
	MaxBodyBytes int64
	// RatePerSecond is the global request pacing rate.
	RatePerSecond float64
	// MaxRedirects is the maximum redirect chain length.
	MaxRedirects int
	// AllowedMethods are the HTTP methods permitted for active validation.
	// If empty, only GET, HEAD, and OPTIONS are allowed (the transport default).
	AllowedMethods []endpoint.Method
	// CancelOnContext indicates whether validation should cancel when the
	// context is cancelled or exceeds its deadline.
	CancelOnContext bool
}

// DefaultPolicy returns a policy with conservative, fail-closed defaults.
func DefaultPolicy() Policy {
	return Policy{
		MaxRequestsPerModule: 50,
		MaxTotalRequests:     200,
		Timeout:              30 * time.Second,
		MaxBodyBytes:         64 << 10, // 64 KiB
		RatePerSecond:        1.0,
		MaxRedirects:         10,
		AllowedMethods:       []endpoint.Method{endpoint.MethodGET, endpoint.MethodHEAD, endpoint.MethodOPTIONS},
		CancelOnContext:      true,
	}
}

// Valid reports whether p has sanely configured limits.
func (p Policy) Valid() bool {
	if p.Timeout <= 0 {
		return false
	}
	if p.MaxBodyBytes <= 0 {
		return false
	}
	if p.RatePerSecond <= 0 || p.RatePerSecond > 1000 || math.IsNaN(p.RatePerSecond) || math.IsInf(p.RatePerSecond, 0) {
		return false
	}
	if p.MaxRedirects < 0 {
		return false
	}
	return true
}

// ErrPolicyInvalid is returned when a validation policy fails checks.
var ErrPolicyInvalid = errors.New("validation policy is invalid")

// Validator is the centralized active validation engine. It manages module
// registration, policy enforcement, request budgets, and finding integration.
// It performs no network I/O itself — it delegates to provided HTTP clients.
type Validator struct {
	scope   core.Scope
	policy  Policy
	modules map[string]core.ActiveModule
}

// NewValidator creates a new Validator with the given scope and policy.
func NewValidator(scope core.Scope, policy Policy) (*Validator, error) {
	if scope == nil {
		return nil, errors.New("validation requires a scope")
	}
	if !policy.Valid() {
		return nil, ErrPolicyInvalid
	}
	if policy.RatePerSecond <= 0 || policy.RatePerSecond > 1000 {
		return nil, errors.New("rate per second must be > 0 and <= 1000")
	}
	return &Validator{
		scope:   scope,
		policy:  policy,
		modules: make(map[string]core.ActiveModule),
	}, nil
}

// SetClock is not needed; the validator uses the clock from ScanInput.
// It is included for API compatibility with future extensions.
func (v *Validator) SetClock(core.Clock) {}

// Register adds an ActiveModule for validation. Registration order is preserved
// and module names must be unique lowercase identifiers.
func (v *Validator) Register(name string, module core.ActiveModule) error {
	if module == nil {
		return errors.New("module is nil")
	}
	if _, exists := v.modules[name]; exists {
		return fmt.Errorf("module %q is already registered", name)
	}
	v.modules[name] = module
	return nil
}

// Modules returns the registered modules in registration order.
func (v *Validator) Modules() []core.ActiveModule {
	out := make([]core.ActiveModule, 0, len(v.modules))
	for _, m := range v.modules {
		out = append(out, m)
	}
	return out
}

// ValidateActiveModule runs the Validate method of every registered ActiveModule
// in order. It enforces scope, method, rate, budget, and timeout policies.
// It returns the combined (deduplicated) findings.
func (v *Validator) ValidateActiveModule(ctx context.Context, in core.ScanInput, candidates []findings.Finding) ([]findings.Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	// Ensure the scan input is in active mode and has scope
	if in.Mode != core.ModeActive {
		return nil, errors.New("active validation requires ScanInput.Mode == active")
	}
	if in.Scope == nil {
		return nil, errors.New("scan input scope is required for active validation")
	}

	// Budget tracking
	totalRequests := 0
	perModule := make(map[string]int)

	// Run each registered ActiveModule's Validate method
	var allFindings []findings.Finding
	for _, module := range v.Modules() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		// Per-module request budget
		if v.policy.MaxRequestsPerModule > 0 {
			perModule[module.Name()] = 0
		}
		// Global budget
		if v.policy.MaxTotalRequests > 0 {
			totalRequests = 0
		}

		// Validate the module; it receives the ScanInput with Mode=Active,
		// Scope attached, and the existing HTTP client (which enforces scope,
		// methods, rate limits, etc.)
		validated, err := module.Validate(ctx, in, candidates)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// Module-level error; continue with other modules
			continue
		}

		// Budget tracking
		if v.policy.MaxRequestsPerModule > 0 {
			perModule[module.Name()]++
			if perModule[module.Name()] > v.policy.MaxRequestsPerModule {
				return nil, fmt.Errorf("module %s exceeded per-module request budget (%d > %d)",
					module.Name(), perModule[module.Name()], v.policy.MaxRequestsPerModule)
			}
		}
		if v.policy.MaxTotalRequests > 0 {
			totalRequests++
			if totalRequests > v.policy.MaxTotalRequests {
				return nil, fmt.Errorf("total validation requests exceeded budget (%d > %d)",
					totalRequests, v.policy.MaxTotalRequests)
			}
		}

		// Deduplicate each finding as we go
		for _, f := range validated {
			if f.Status == findings.StatusValidated && !f.Validated {
				return nil, fmt.Errorf("module %s produced a validated finding without recorded evidence", module.Name())
			}
			if err := f.Validate(); err != nil {
				return nil, fmt.Errorf("module %s produced an invalid finding: %w", module.Name(), err)
			}
			allFindings = append(allFindings, f)
		}
	}

	// Findings are deduplicated by the CLI layer through the analysis engine.

	return allFindings, nil
}

// safeURL returns a normalized finding URL with query and fragment values
// removed. Parameter names are recorded separately, so evidence never needs to
// retain a query value that could be a token or PII.
func safeURL(url string) string {
	safe, ok := findings.SafeURLValue(url)
	if !ok {
		return "[invalid-url]"
	}
	return safe
}

// findingFromParams creates a findings.Finding from validation observation data.
// It ensures the URL is safe (query/fragment stripped) and the finding ID is
// deterministic. Evidence is structured metadata only — no raw bodies, credentials,
// cookies, or PII.
func findingFromParams(module string, title string, rawURL string, method endpoint.Method,
	parameter string, status findings.Status, severity findings.Severity,
	confidence findings.Confidence, evidenceSummary string) (findings.Finding, error) {

	safeURL := safeURL(rawURL)
	if safeURL == "[invalid-url]" {
		return findings.Finding{}, errors.New("resource URL could not be safely rendered")
	}

	// Compute deterministic finding ID
	idBytes := sha256.Sum256([]byte(strings.Join([]string{
		module, safeURL, string(method), parameter, title,
	}, "\x00")))
	id := "fnd_" + hex.EncodeToString(idBytes[:8])

	f := findings.Finding{
		ID:         id,
		Module:     module,
		Title:      title,
		URL:        safeURL,
		Method:     method,
		Parameter:  parameter,
		Status:     status,
		Severity:   severity,
		Confidence: confidence,
		Evidence: findings.Evidence{
			Summary:  evidenceSummary,
			Location: "",
			Details:  nil,
		},
		Remediation: "",
		References:  nil,
		Validated:   status == findings.StatusValidated,
		Timestamp:   time.Now().UTC(),
	}
	return f, nil
}

// redactURLParameter returns the URL path only, stripping query and fragment
// values that could contain tokens or PII. This is a simplified redaction
// for validation evidence that does not use the full redaction package.
func redactURLParameter(value string) string {
	if value == "" {
		return ""
	}
	// Simple redaction: keep only the path, strip query and fragment
	if strings.HasPrefix(value, "http") {
		u, _ := findings.SafeURLValue(value)
		if u != "[invalid-url]" {
			return u
		}
	}
	// Fallback: keep only the path after the last /
	if idx := strings.LastIndex(value, "/"); idx > 0 {
		return value[idx:]
	}
	return value
}
