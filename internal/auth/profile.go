package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

const (
	maxProfileBytes    = 1 << 20
	maxProfileName     = 128
	maxBodyMarkerBytes = 4096
)

var (
	// ErrInvalidProfile means the auth profile is malformed or unsafe.
	ErrInvalidProfile = errors.New("invalid auth profile")
	// ErrSecretUnavailable means a secret_env reference could not be resolved.
	ErrSecretUnavailable = errors.New("auth secret is unavailable")
)

// Role identifies the fixed identity slot used by the IDOR gate. The role is
// independent of the user-supplied profile name so output never needs to echo
// profile metadata.
type Role string

const (
	RoleA Role = "identity-a"
	RoleB Role = "identity-b"
)

// Valid reports whether r is a supported identity role.
func (r Role) Valid() bool {
	return r == RoleA || r == RoleB
}

// Other returns the opposite identity role. An invalid role returns RoleA.
func (r Role) Other() Role {
	if r == RoleB {
		return RoleA
	}
	return RoleB
}

// AuthContext maps an identity role to the endpoint model's auth context.
func (r Role) AuthContext() endpoint.AuthContext {
	switch r {
	case RoleA:
		return endpoint.AuthA
	case RoleB:
		return endpoint.AuthB
	default:
		return endpoint.AuthAnonymous
	}
}

// Indicator describes one authentication probe. Status is required;
// BodyContains is an optional case-sensitive marker.
type Indicator struct {
	URL          string `json:"url"`
	Status       int    `json:"status"`
	BodyContains string `json:"body_contains,omitempty"`
}

// SecretRef names a cookie or header whose value is read from an environment
// variable. Plaintext values are deliberately not representable in JSON.
type SecretRef struct {
	Name      string `json:"name"`
	SecretEnv string `json:"secret_env"`
}

// Profile is the strict on-disk identity document. It contains secret
// references only; resolved values live in Credentials and Session.
type Profile struct {
	Name                     string      `json:"name"`
	BaseURL                  string      `json:"base_url"`
	AuthenticatedIndicator   Indicator   `json:"authenticated_indicator"`
	UnauthenticatedIndicator Indicator   `json:"unauthenticated_indicator"`
	Cookies                  []SecretRef `json:"cookies,omitempty"`
	Headers                  []SecretRef `json:"headers,omitempty"`
}

// LoadFile reads, permission-checks, and parses an auth profile. On platforms
// with Unix permission bits, group/other-readable profiles are rejected.
func LoadFile(filePath string) (Profile, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return Profile{}, fmt.Errorf("open auth profile: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Profile{}, fmt.Errorf("stat auth profile: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Profile{}, fmt.Errorf("%w: auth profile must be a regular file", ErrInvalidProfile)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return Profile{}, fmt.Errorf("%w: auth profile must not be readable by group or others", ErrInvalidProfile)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxProfileBytes+1))
	if err != nil {
		return Profile{}, fmt.Errorf("read auth profile: %w", err)
	}
	if len(data) > maxProfileBytes {
		return Profile{}, fmt.Errorf("%w: auth profile exceeds 1 MiB", ErrInvalidProfile)
	}
	return Parse(data)
}

// Parse parses a strict JSON auth profile. Unknown fields and trailing JSON
// values are rejected. The returned profile has normalized URLs.
func Parse(data []byte) (Profile, error) {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var profile Profile
	if err := decoder.Decode(&profile); err != nil {
		return Profile{}, fmt.Errorf("%w: cannot parse JSON", ErrInvalidProfile)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Profile{}, fmt.Errorf("%w: must contain exactly one JSON object", ErrInvalidProfile)
	}
	return profile.Normalize()
}

// Normalize validates a profile and returns a copy with canonical URLs.
func (p Profile) Normalize() (Profile, error) {
	name := strings.TrimSpace(p.Name)
	if name == "" {
		return Profile{}, fmt.Errorf("%w: name is required", ErrInvalidProfile)
	}
	if len(name) > maxProfileName {
		return Profile{}, fmt.Errorf("%w: name is too long", ErrInvalidProfile)
	}
	if !validDisplayName(name) {
		return Profile{}, fmt.Errorf("%w: name contains control characters", ErrInvalidProfile)
	}
	p.Name = name

	base, err := normalizeProfileURL(p.BaseURL, false)
	if err != nil {
		return Profile{}, fmt.Errorf("%w: base_url is invalid", ErrInvalidProfile)
	}
	p.BaseURL = base

	authIndicator, err := normalizeIndicator(p.AuthenticatedIndicator, "authenticated_indicator")
	if err != nil {
		return Profile{}, err
	}
	unauthIndicator, err := normalizeIndicator(p.UnauthenticatedIndicator, "unauthenticated_indicator")
	if err != nil {
		return Profile{}, err
	}
	p.AuthenticatedIndicator = authIndicator
	p.UnauthenticatedIndicator = unauthIndicator

	if err := validateSecretRefs(p.Cookies, false); err != nil {
		return Profile{}, err
	}
	if err := validateSecretRefs(p.Headers, true); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// Validate reports whether the profile is well formed.
func (p Profile) Validate() error {
	_, err := p.Normalize()
	return err
}

func normalizeProfileURL(raw string, allowQuery bool) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", ErrInvalidProfile
	}
	if strings.Contains(raw, "#") {
		return "", ErrInvalidProfile
	}
	normalized, err := endpoint.NormalizeURL(raw)
	if err != nil {
		return "", ErrInvalidProfile
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return "", ErrInvalidProfile
	}
	if !allowQuery && (u.RawQuery != "" || u.ForceQuery) {
		return "", ErrInvalidProfile
	}
	return normalized, nil
}

func normalizeIndicator(indicator Indicator, label string) (Indicator, error) {
	if indicator.Status < 100 || indicator.Status > 599 {
		return Indicator{}, fmt.Errorf("%w: %s status must be between 100 and 599", ErrInvalidProfile, label)
	}
	normalized, err := normalizeProfileURL(indicator.URL, true)
	if err != nil {
		return Indicator{}, fmt.Errorf("%w: %s url is invalid", ErrInvalidProfile, label)
	}
	if len(indicator.BodyContains) > maxBodyMarkerBytes {
		return Indicator{}, fmt.Errorf("%w: %s body_contains is too long", ErrInvalidProfile, label)
	}
	if !utf8.ValidString(indicator.BodyContains) {
		return Indicator{}, fmt.Errorf("%w: %s body_contains is not valid UTF-8", ErrInvalidProfile, label)
	}
	indicator.URL = normalized
	return indicator, nil
}

func validateSecretRefs(refs []SecretRef, headers bool) error {
	kind := "cookie"
	if headers {
		kind = "header"
	}
	seen := make(map[string]struct{}, len(refs))
	for index, ref := range refs {
		if !validToken(ref.Name) {
			return fmt.Errorf("%w: %s %d has an invalid name", ErrInvalidProfile, kind, index+1)
		}
		key := ref.Name
		if headers {
			key = strings.ToLower(key)
		}
		if _, exists := seen[key]; exists {
			return fmt.Errorf("%w: %s %d duplicates a name", ErrInvalidProfile, kind, index+1)
		}
		seen[key] = struct{}{}
		if !validEnvName(ref.SecretEnv) {
			return fmt.Errorf("%w: %s %d has an invalid secret_env", ErrInvalidProfile, kind, index+1)
		}
		if headers && forbiddenHeader(ref.Name) {
			return fmt.Errorf("%w: header %d uses a forbidden name", ErrInvalidProfile, index+1)
		}
	}
	return nil
}

func validDisplayName(value string) bool {
	for _, r := range value {
		if r <= 0x1f || r == 0x7f {
			return false
		}
	}
	return true
}

func validToken(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func validEnvName(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			continue
		}
		if i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

func forbiddenHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "content-length", "transfer-encoding", "connection",
		"proxy-connection", "proxy-authorization", "te", "trailer",
		"upgrade", "expect", "cookie", "set-cookie":
		return true
	default:
		return false
	}
}

func validCookieValue(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == 0x21:
		case c >= 0x23 && c <= 0x2b:
		case c >= 0x2d && c <= 0x3a:
		case c >= 0x3c && c <= 0x5b:
		case c >= 0x5d && c <= 0x7e:
		default:
			return false
		}
	}
	return true
}

func validHeaderValue(value string) bool {
	if value == "" {
		return false
	}
	if strings.TrimSpace(value) != value {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}
