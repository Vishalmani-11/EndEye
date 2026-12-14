// Package scope owns EndEye's authorization boundary and SSRF policy.
package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

const maxScopeBytes = 1 << 20

var (
	// ErrOutOfScope means the URL is not covered by an authorized target.
	ErrOutOfScope = errors.New("target is outside the authorized scope")
	// ErrBlockedAddress means SSRF policy rejected a host or address.
	ErrBlockedAddress = errors.New("address is blocked by SSRF protection")
	// ErrActiveNotAllowed means the profile does not permit active checks.
	ErrActiveNotAllowed = errors.New("scope does not permit active validation")
	// ErrInvalidScope means the scope profile itself is invalid.
	ErrInvalidScope = errors.New("invalid scope profile")
)

// Profile is the on-disk authorization and scope document. Targets may be
// hostnames, wildcard hostnames (*.example.com), URLs, IP literals, or CIDRs.
type Profile struct {
	Name                   string   `json:"name"`
	Authorized             bool     `json:"authorized"`
	AuthorizationReference string   `json:"authorization_reference"`
	AllowActive            bool     `json:"allow_active"`
	LabMode                bool     `json:"lab_mode"`
	AllowMetadata          bool     `json:"allow_metadata"`
	Targets                []string `json:"targets"`
	ApprovedRedirectTarget string   `json:"approved_redirect_target,omitempty"`
}

// LoadFile reads and validates a strict JSON scope profile.
func LoadFile(filePath string) (Profile, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return Profile{}, fmt.Errorf("open scope file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxScopeBytes+1))
	if err != nil {
		return Profile{}, fmt.Errorf("read scope file: %w", err)
	}
	if len(data) > maxScopeBytes {
		return Profile{}, errors.New("scope file exceeds 1 MiB")
	}
	return Parse(data)
}

// Parse parses a strict JSON scope profile. It is exported for fuzzing and
// embedding; it never performs network I/O.
func Parse(data []byte) (Profile, error) {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var profile Profile
	if err := decoder.Decode(&profile); err != nil {
		return Profile{}, fmt.Errorf("%w: cannot parse JSON", ErrInvalidScope)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Profile{}, fmt.Errorf("%w: must contain exactly one JSON object", ErrInvalidScope)
	}
	if err := profile.Validate(); err != nil {
		return Profile{}, err
	}
	return profile, nil
}

// Validate enforces authorization requirements and target syntax.
func (p Profile) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidScope)
	}
	if !p.Authorized {
		return fmt.Errorf("%w: authorized must be true", ErrInvalidScope)
	}
	if strings.TrimSpace(p.AuthorizationReference) == "" {
		return fmt.Errorf("%w: authorization_reference is required", ErrInvalidScope)
	}
	if len(p.Targets) == 0 {
		return fmt.Errorf("%w: at least one target is required", ErrInvalidScope)
	}
	if p.AllowMetadata && !p.LabMode {
		return fmt.Errorf("%w: allow_metadata requires lab_mode", ErrInvalidScope)
	}
	for _, raw := range p.Targets {
		if _, err := parseTarget(raw); err != nil {
			return err
		}
	}
	if p.ApprovedRedirectTarget != "" {
		if _, err := endpoint.NormalizeURL(p.ApprovedRedirectTarget); err != nil {
			return fmt.Errorf("%w: approved_redirect_target is invalid", ErrInvalidScope)
		}
	}
	return nil
}

// Manager is an immutable compiled scope used for every URL and dial check.
type Manager struct {
	targets           []target
	includeSubdomains bool
	labMode           bool
	allowMetadata     bool
	allowActive       bool
}

// NewManager compiles an explicit profile and verifies the initial target is
// authorized. DNS is deliberately not resolved here; dial-time validation is
// required to defeat rebinding.
func NewManager(profile Profile, initialURL string, includeSubdomains bool) (*Manager, error) {
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	targets := make([]target, 0, len(profile.Targets))
	for _, raw := range profile.Targets {
		t, err := parseTarget(raw)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	m := &Manager{
		targets:           targets,
		includeSubdomains: includeSubdomains,
		labMode:           profile.LabMode,
		allowMetadata:     profile.AllowMetadata,
		allowActive:       profile.AllowActive,
	}
	if err := m.CheckURL(initialURL); err != nil {
		return nil, err
	}
	return m, nil
}

// NewImplicitManager builds a passive-only scope around the target host. This
// is used when no --scope file is supplied. Private/lab addresses remain
// blocked because implicit scopes never enable lab mode.
func NewImplicitManager(initialURL string, includeSubdomains bool) (*Manager, error) {
	normalized, err := endpoint.NormalizeURL(initialURL)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	t := target{
		scheme:     strings.ToLower(u.Scheme),
		port:       mustPort(port),
		host:       host,
		pathPrefix: "",
	}
	m := &Manager{
		targets:           []target{t},
		includeSubdomains: includeSubdomains,
	}
	if err := m.CheckURL(initialURL); err != nil {
		return nil, err
	}
	return m, nil
}

// CheckURL enforces scheme, host/port/path scope, and literal-IP SSRF policy.
// For hostnames, DNS and dial-time checks remain mandatory.
func (m *Manager) CheckURL(rawURL string) error {
	if m == nil {
		return fmt.Errorf("%w: scope manager is nil", ErrOutOfScope)
	}
	normalized, err := endpoint.NormalizeURL(rawURL)
	if err != nil {
		return err
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return endpoint.ErrInvalidURL
	}
	host := u.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := m.ValidateAddr(addr); err != nil {
			return err
		}
	} else if err := m.checkHostname(host); err != nil {
		return err
	}

	uPath, err := scopedPath(u)
	if err != nil {
		return fmt.Errorf("%w: ambiguous URL path", ErrOutOfScope)
	}
	ambiguous := hasAmbiguousPathEncoding(u.Path)
	port := effectivePort(u)
	scheme := strings.ToLower(u.Scheme)
	isIP := false
	var addr netip.Addr
	if parsed, err := netip.ParseAddr(host); err == nil {
		isIP = true
		addr = parsed.Unmap()
	}

	for _, t := range m.targets {
		// A double-encoded separator or dot segment could be decoded again by
		// a proxy or application, escaping a narrower path prefix. Host-wide
		// targets are unaffected because they already cover every path.
		if ambiguous && t.pathPrefix != "" {
			continue
		}
		if !t.matches(scheme, host, port, uPath, isIP, addr, m.includeSubdomains) {
			continue
		}
		return nil
	}
	return ErrOutOfScope
}

// ValidateAddr enforces SSRF policy for a resolved IP. It must be called after
// DNS resolution and again on the actual dialed connection address.
func (m *Manager) ValidateAddr(addr netip.Addr) error {
	if m == nil {
		return fmt.Errorf("%w: scope manager is nil", ErrBlockedAddress)
	}
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrBlockedAddress)
	}
	addr = addr.Unmap()
	if isMetadataAddr(addr) {
		if !m.allowMetadata {
			return fmt.Errorf("%w: cloud metadata address", ErrBlockedAddress)
		}
		return nil
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: non-unicast or unspecified address", ErrBlockedAddress)
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || isCGNAT(addr) || isDeprecatedSiteLocal(addr) {
		if !m.labMode {
			return fmt.Errorf("%w: loopback, private, or link-local address", ErrBlockedAddress)
		}
		return nil
	}
	if isAlwaysBlockedAddr(addr) {
		return fmt.Errorf("%w: reserved or documentation address", ErrBlockedAddress)
	}
	if !addr.IsGlobalUnicast() {
		return fmt.Errorf("%w: non-global address", ErrBlockedAddress)
	}
	return nil
}

// ActiveAllowed reports whether the explicit scope profile permits active
// validation. The CLI must also require the --active flag.
func (m *Manager) ActiveAllowed() bool {
	return m != nil && m.allowActive
}

func (m *Manager) checkHostname(host string) error {
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if isMetadataHost(lower) {
		if !m.allowMetadata {
			return fmt.Errorf("%w: cloud metadata hostname", ErrBlockedAddress)
		}
		return nil
	}
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		lower == "localhost.localdomain" || strings.HasSuffix(lower, ".localhost.localdomain") {
		if !m.labMode {
			return fmt.Errorf("%w: loopback hostname", ErrBlockedAddress)
		}
		return nil
	}
	for _, suffix := range []string{".local", ".localdomain", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(lower, suffix) {
			if !m.labMode {
				return fmt.Errorf("%w: private-use hostname", ErrBlockedAddress)
			}
			return nil
		}
	}
	if !strings.Contains(lower, ".") {
		if !m.labMode {
			return fmt.Errorf("%w: single-label hostname requires lab_mode", ErrBlockedAddress)
		}
	}
	return nil
}

func effectivePort(u *url.URL) int {
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err == nil {
			return n
		}
		return 0
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

func scopedPath(u *url.URL) (string, error) {
	p := u.Path
	if p == "" {
		p = "/"
	}
	if strings.ContainsRune(p, 0) || strings.Contains(p, `\`) {
		return "", errors.New("ambiguous path")
	}
	cleaned := path.Clean("/" + p)
	if cleaned == "." {
		cleaned = "/"
	}
	return cleaned, nil
}

// hasAmbiguousPathEncoding reports whether a decoded URL path still contains a
// percent-encoded dot, slash, backslash, or NUL, or a matrix-parameter segment
// that path.Clean does not resolve. Such a path can be decoded or normalized a
// second time by an intermediary, changing which path the origin sees.
func hasAmbiguousPathEncoding(p string) bool {
	lower := strings.ToLower(p)
	for _, token := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	for _, segment := range strings.Split(lower, "/") {
		if strings.HasPrefix(segment, "..;") || strings.HasPrefix(segment, ".;") {
			return true
		}
	}
	return false
}

func mustPort(raw string) int {
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0
	}
	return n
}
