// Package config resolves and validates EndEye configuration from built-in
// defaults, a JSON file, ENDEYE_* environment variables, and explicit flags.
package config

import (
	"errors"
	"math"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

// LogLevel controls diagnostic verbosity.
type LogLevel string

const (
	LogDebug LogLevel = "debug"
	LogInfo  LogLevel = "info"
	LogWarn  LogLevel = "warn"
	LogError LogLevel = "error"
)

// Valid reports whether l is a supported log level.
func (l LogLevel) Valid() bool {
	switch l {
	case LogDebug, LogInfo, LogWarn, LogError:
		return true
	default:
		return false
	}
}

// ParseLogLevel parses a level without echoing the input in errors.
func ParseLogLevel(raw string) (LogLevel, error) {
	l := LogLevel(strings.ToLower(strings.TrimSpace(raw)))
	if !l.Valid() {
		return "", errors.New("log level must be debug, info, warn, or error")
	}
	return l, nil
}

// Config is the fully resolved runtime configuration.
type Config struct {
	Target            string          `json:"url"`
	Vulnerabilities   []Vulnerability `json:"vulnerability"`
	OutputPath        string          `json:"output,omitempty"`
	Depth             int             `json:"depth"`
	Threads           int             `json:"threads"`
	Timeout           time.Duration   `json:"timeout"`
	Rate              float64         `json:"rate"`
	ScopePath         string          `json:"scope,omitempty"`
	CookieFile        string          `json:"cookie_file,omitempty"`
	AuthA             string          `json:"auth_a,omitempty"`
	AuthB             string          `json:"auth_b,omitempty"`
	ResourcesPath     string          `json:"resources,omitempty"`
	Mode              core.Mode       `json:"mode"`
	IncludeSubdomains bool            `json:"include_subdomains"`
	Exclude           []string        `json:"exclude,omitempty"`
	Proxy             string          `json:"proxy,omitempty"`
	NoColor           bool            `json:"no_color"`
	MaxPages          int             `json:"max_pages"`
	LogLevel          LogLevel        `json:"log_level"`
}

// Default returns safe defaults. Passive is the default mode.
func Default() Config {
	return Config{
		Vulnerabilities: DefaultVulnerabilities(),
		Depth:           2,
		Threads:         10,
		Timeout:         10 * time.Second,
		Rate:            5,
		Mode:            core.ModePassive,
		MaxPages:        500,
		LogLevel:        LogInfo,
	}
}

// Normalize canonicalizes the target and vulnerability order in place.
func (c *Config) Normalize() error {
	if c == nil {
		return errors.New("config is nil")
	}
	target, err := endpoint.NormalizeURL(c.Target)
	if err != nil {
		return err
	}
	c.Target = target
	vulns, err := NormalizeVulnerabilities(StringList(c.Vulnerabilities))
	if err != nil {
		return err
	}
	c.Vulnerabilities = vulns
	return nil
}

// Validate enforces all semantic configuration invariants. It performs no
// network I/O. File existence and scope-file contents are validated by the
// CLI layer before scanning.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Target) == "" {
		return errors.New("target URL is required")
	}
	normalized, err := endpoint.NormalizeURL(c.Target)
	if err != nil {
		return err
	}
	if normalized != c.Target {
		return errors.New("target URL is not normalized")
	}
	if err := validateVulnerabilities(c.Vulnerabilities); err != nil {
		return err
	}
	if Contains(c.Vulnerabilities, VulIAC) && (c.AuthA == "" || c.AuthB == "") {
		return errors.New("iac requires both --auth-a and --auth-b")
	}
	if (c.AuthA == "") != (c.AuthB == "") {
		return errors.New("--auth-a and --auth-b must be provided together")
	}
	if !c.Mode.Valid() {
		return errors.New("mode is invalid")
	}
	if c.Mode == core.ModeActive && c.ScopePath == "" {
		return errors.New("--active requires --scope with allow_active: true")
	}
	if c.ResourcesPath != "" && !Contains(c.Vulnerabilities, VulIAC) {
		return errors.New("--resources requires the iac module")
	}
	if c.ResourcesPath != "" && c.Mode != core.ModeActive {
		return errors.New("--resources requires --active")
	}
	if Contains(c.Vulnerabilities, VulIAC) && c.Mode == core.ModeActive && c.ResourcesPath == "" {
		return errors.New("active iac requires an explicit --resources manifest")
	}
	if c.Depth < 0 || c.Depth > 10 {
		return errors.New("depth must be between 0 and 10")
	}
	if c.Threads < 1 || c.Threads > 50 {
		return errors.New("threads must be between 1 and 50")
	}
	if c.Timeout < 100*time.Millisecond || c.Timeout > 5*time.Minute {
		return errors.New("timeout must be between 100ms and 5m")
	}
	if c.Rate < 0.1 || c.Rate > 1000 || math.IsNaN(c.Rate) || math.IsInf(c.Rate, 0) {
		return errors.New("rate must be between 0.1 and 1000 requests per second")
	}
	if c.MaxPages < 1 || c.MaxPages > 100000 {
		return errors.New("max-pages must be between 1 and 100000")
	}
	if !c.LogLevel.Valid() {
		return errors.New("log level is invalid")
	}
	if c.OutputPath != "" {
		ext := strings.ToLower(filepath.Ext(c.OutputPath))
		switch ext {
		case ".json", ".html", ".txt":
		default:
			return errors.New("output file extension must be .json, .html, or .txt")
		}
	}
	if c.Proxy != "" {
		if err := validateProxy(c.Proxy); err != nil {
			return err
		}
	}
	if err := ValidateExcludePatterns(c.Exclude); err != nil {
		return err
	}
	return nil
}

// ValidateExcludePatterns checks repeatable glob/regex exclusions. A pattern
// prefixed with "re:" is a regular expression; everything else is a path
// glob. Errors never include the pattern itself.
func ValidateExcludePatterns(patterns []string) error {
	for _, pattern := range patterns {
		if pattern == "" {
			return errors.New("exclude pattern must not be empty")
		}
		if strings.HasPrefix(pattern, "re:") {
			expr := strings.TrimPrefix(pattern, "re:")
			if expr == "" {
				return errors.New("exclude regular expression must not be empty")
			}
			if _, err := regexp.Compile(expr); err != nil {
				return errors.New("invalid exclude regular expression")
			}
			continue
		}
		if _, err := path.Match(pattern, "probe"); err != nil {
			return errors.New("invalid exclude glob")
		}
	}
	return nil
}

func validateProxy(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("proxy URL is invalid")
	}
	if u.User != nil {
		return errors.New("proxy URL must not contain credentials; use an authenticated proxy outside CLI values")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("proxy URL scheme must be http or https")
	}
	if u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return errors.New("proxy URL must contain only scheme, host, and optional port")
	}
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("proxy URL has an invalid port")
	}
	if rawPort := u.Port(); rawPort != "" {
		port, err := strconv.Atoi(rawPort)
		if err != nil || port < 1 || port > 65535 {
			return errors.New("proxy URL has an invalid port")
		}
	}
	return nil
}
