package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
)

const maxConfigBytes = 1 << 20

// Flags is the raw command-line layer. Changed identifies flags explicitly
// provided by the user; only those values override lower-precedence sources.
type Flags struct {
	Config            string
	URL               string
	Vulnerability     string
	Output            string
	Depth             int
	Threads           int
	Timeout           time.Duration
	Rate              float64
	Scope             string
	CookieFile        string
	AuthA             string
	AuthB             string
	Resources         string
	Passive           bool
	Active            bool
	IncludeSubdomains bool
	Exclude           []string
	Proxy             string
	NoColor           bool
	MaxPages          int
	LogLevel          string
	Changed           map[string]bool
}

// Resolve applies defaults, then config file, then ENDEYE_* environment, then
// explicit flags. Active mode additionally requires the explicit --active
// flag: env/config alone may not enable active validation.
func Resolve(f Flags, lookupEnv func(string) (string, bool)) (Config, error) {
	if lookupEnv == nil {
		lookupEnv = func(string) (string, bool) { return "", false }
	}
	cfg := Default()

	configPath := ""
	if f.Changed["config"] {
		configPath = f.Config
	} else if value, ok := lookupEnv("ENDEYE_CONFIG"); ok {
		configPath = value
	}
	if configPath != "" {
		fileValues, err := loadFile(configPath)
		if err != nil {
			return Config{}, err
		}
		if err := applyFile(&cfg, fileValues); err != nil {
			return Config{}, err
		}
	}
	if err := applyEnv(&cfg, lookupEnv); err != nil {
		return Config{}, err
	}

	activeFlagSet := f.Changed["active"]
	passiveFlagSet := f.Changed["passive"]
	if activeFlagSet && passiveFlagSet {
		return Config{}, errors.New("--passive and --active are mutually exclusive")
	}
	if err := applyFlags(&cfg, f); err != nil {
		return Config{}, err
	}
	activeSelected := activeFlagSet && f.Active
	if activeSelected {
		cfg.Mode = core.ModeActive
	} else if passiveFlagSet && f.Passive {
		cfg.Mode = core.ModePassive
	}
	if cfg.Mode == core.ModeActive && !activeSelected {
		return Config{}, errors.New("active mode requires the explicit --active flag")
	}

	if err := cfg.Normalize(); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

type fileValues struct {
	URL               *string   `json:"url"`
	Vulnerability     *[]string `json:"vulnerability"`
	Output            *string   `json:"output"`
	Depth             *int      `json:"depth"`
	Threads           *int      `json:"threads"`
	Timeout           *string   `json:"timeout"`
	Rate              *float64  `json:"rate"`
	Scope             *string   `json:"scope"`
	CookieFile        *string   `json:"cookie_file"`
	AuthA             *string   `json:"auth_a"`
	AuthB             *string   `json:"auth_b"`
	Resources         *string   `json:"resources"`
	Mode              *string   `json:"mode"`
	IncludeSubdomains *bool     `json:"include_subdomains"`
	Exclude           *[]string `json:"exclude"`
	Proxy             *string   `json:"proxy"`
	NoColor           *bool     `json:"no_color"`
	MaxPages          *int      `json:"max_pages"`
	LogLevel          *string   `json:"log_level"`
}

func loadFile(path string) (fileValues, error) {
	f, err := os.Open(path)
	if err != nil {
		return fileValues{}, fmt.Errorf("open config file: %w", err)
	}
	defer f.Close()

	limited := io.LimitReader(f, maxConfigBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return fileValues{}, fmt.Errorf("read config file: %w", err)
	}
	if len(data) > maxConfigBytes {
		return fileValues{}, errors.New("config file exceeds 1 MiB")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var values fileValues
	if err := decoder.Decode(&values); err != nil {
		return fileValues{}, fmt.Errorf("parse config file: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fileValues{}, errors.New("config file must contain exactly one JSON object")
	}
	return values, nil
}

func applyFile(cfg *Config, values fileValues) error {
	if values.URL != nil {
		cfg.Target = *values.URL
	}
	if values.Vulnerability != nil {
		vulns, err := NormalizeVulnerabilities(*values.Vulnerability)
		if err != nil {
			return fmt.Errorf("config vulnerability: %w", err)
		}
		cfg.Vulnerabilities = vulns
	}
	if values.Output != nil {
		cfg.OutputPath = *values.Output
	}
	if values.Depth != nil {
		cfg.Depth = *values.Depth
	}
	if values.Threads != nil {
		cfg.Threads = *values.Threads
	}
	if values.Timeout != nil {
		timeout, err := parseDuration(*values.Timeout)
		if err != nil {
			return errors.New("config timeout must be a duration such as 10s")
		}
		cfg.Timeout = timeout
	}
	if values.Rate != nil {
		cfg.Rate = *values.Rate
	}
	if values.Scope != nil {
		cfg.ScopePath = *values.Scope
	}
	if values.CookieFile != nil {
		cfg.CookieFile = *values.CookieFile
	}
	if values.AuthA != nil {
		cfg.AuthA = *values.AuthA
	}
	if values.AuthB != nil {
		cfg.AuthB = *values.AuthB
	}
	if values.Resources != nil {
		cfg.ResourcesPath = *values.Resources
	}
	if values.Mode != nil {
		mode, err := core.ParseMode(strings.ToLower(strings.TrimSpace(*values.Mode)))
		if err != nil {
			return errors.New("config mode must be passive or active")
		}
		cfg.Mode = mode
	}
	if values.IncludeSubdomains != nil {
		cfg.IncludeSubdomains = *values.IncludeSubdomains
	}
	if values.Exclude != nil {
		cfg.Exclude = append([]string(nil), (*values.Exclude)...)
	}
	if values.Proxy != nil {
		cfg.Proxy = *values.Proxy
	}
	if values.NoColor != nil {
		cfg.NoColor = *values.NoColor
	}
	if values.MaxPages != nil {
		cfg.MaxPages = *values.MaxPages
	}
	if values.LogLevel != nil {
		level, err := ParseLogLevel(*values.LogLevel)
		if err != nil {
			return err
		}
		cfg.LogLevel = level
	}
	return nil
}

func applyEnv(cfg *Config, lookupEnv func(string) (string, bool)) error {
	if value, ok := lookupEnv("ENDEYE_URL"); ok {
		cfg.Target = value
	}
	if value, ok := lookupEnv("ENDEYE_VULNERABILITY"); ok {
		vulns, err := ParseVulnerabilities(value)
		if err != nil {
			return errors.New("ENDEYE_VULNERABILITY is invalid")
		}
		cfg.Vulnerabilities = vulns
	}
	if value, ok := lookupEnv("ENDEYE_OUTPUT"); ok {
		cfg.OutputPath = value
	}
	if value, ok := lookupEnv("ENDEYE_DEPTH"); ok {
		n, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("ENDEYE_DEPTH must be an integer")
		}
		cfg.Depth = n
	}
	if value, ok := lookupEnv("ENDEYE_THREADS"); ok {
		n, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("ENDEYE_THREADS must be an integer")
		}
		cfg.Threads = n
	}
	if value, ok := lookupEnv("ENDEYE_TIMEOUT"); ok {
		timeout, err := parseDuration(value)
		if err != nil {
			return errors.New("ENDEYE_TIMEOUT must be a duration such as 10s")
		}
		cfg.Timeout = timeout
	}
	if value, ok := lookupEnv("ENDEYE_RATE"); ok {
		rate, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return errors.New("ENDEYE_RATE must be a number")
		}
		cfg.Rate = rate
	}
	if value, ok := lookupEnv("ENDEYE_SCOPE"); ok {
		cfg.ScopePath = value
	}
	if value, ok := lookupEnv("ENDEYE_COOKIE_FILE"); ok {
		cfg.CookieFile = value
	}
	if value, ok := lookupEnv("ENDEYE_AUTH_A"); ok {
		cfg.AuthA = value
	}
	if value, ok := lookupEnv("ENDEYE_AUTH_B"); ok {
		cfg.AuthB = value
	}
	if value, ok := lookupEnv("ENDEYE_RESOURCES"); ok {
		cfg.ResourcesPath = value
	}
	if value, ok := lookupEnv("ENDEYE_MODE"); ok {
		mode, err := core.ParseMode(strings.ToLower(strings.TrimSpace(value)))
		if err != nil {
			return errors.New("ENDEYE_MODE must be passive or active")
		}
		cfg.Mode = mode
	}
	if value, ok := lookupEnv("ENDEYE_INCLUDE_SUBDOMAINS"); ok {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("ENDEYE_INCLUDE_SUBDOMAINS must be a boolean")
		}
		cfg.IncludeSubdomains = parsed
	}
	if value, ok := lookupEnv("ENDEYE_EXCLUDE"); ok {
		cfg.Exclude = splitCSV(value)
	}
	if value, ok := lookupEnv("ENDEYE_PROXY"); ok {
		cfg.Proxy = value
	}
	if value, ok := lookupEnv("ENDEYE_NO_COLOR"); ok {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("ENDEYE_NO_COLOR must be a boolean")
		}
		cfg.NoColor = parsed
	}
	if value, ok := lookupEnv("ENDEYE_MAX_PAGES"); ok {
		n, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("ENDEYE_MAX_PAGES must be an integer")
		}
		cfg.MaxPages = n
	}
	if value, ok := lookupEnv("ENDEYE_LOG_LEVEL"); ok {
		level, err := ParseLogLevel(value)
		if err != nil {
			return err
		}
		cfg.LogLevel = level
	}
	return nil
}

func applyFlags(cfg *Config, f Flags) error {
	changed := f.Changed
	if changed["url"] {
		cfg.Target = f.URL
	}
	if changed["vulnerability"] {
		vulns, err := ParseVulnerabilities(f.Vulnerability)
		if err != nil {
			return err
		}
		cfg.Vulnerabilities = vulns
	}
	if changed["output"] {
		cfg.OutputPath = f.Output
	}
	if changed["depth"] {
		cfg.Depth = f.Depth
	}
	if changed["threads"] {
		cfg.Threads = f.Threads
	}
	if changed["timeout"] {
		cfg.Timeout = f.Timeout
	}
	if changed["rate"] {
		cfg.Rate = f.Rate
	}
	if changed["scope"] {
		cfg.ScopePath = f.Scope
	}
	if changed["cookie-file"] {
		cfg.CookieFile = f.CookieFile
	}
	if changed["auth-a"] {
		cfg.AuthA = f.AuthA
	}
	if changed["auth-b"] {
		cfg.AuthB = f.AuthB
	}
	if changed["resources"] {
		cfg.ResourcesPath = f.Resources
	}
	if changed["include-subdomains"] {
		cfg.IncludeSubdomains = f.IncludeSubdomains
	}
	if changed["exclude"] {
		cfg.Exclude = append([]string(nil), f.Exclude...)
	}
	if changed["proxy"] {
		cfg.Proxy = f.Proxy
	}
	if changed["no-color"] {
		cfg.NoColor = f.NoColor
	}
	if changed["max-pages"] {
		cfg.MaxPages = f.MaxPages
	}
	if changed["log-level"] {
		level, err := ParseLogLevel(f.LogLevel)
		if err != nil {
			return err
		}
		cfg.LogLevel = level
	}
	return nil
}

func splitCSV(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseDuration(value string) (time.Duration, error) {
	return time.ParseDuration(strings.TrimSpace(value))
}
