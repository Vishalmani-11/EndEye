package cli

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Vishalmani-11/EndEye/internal/config"
)

var errUnexpectedArguments = errors.New("unexpected positional arguments")

// invocation is the structured, changed-flag-aware command-line layer.
type invocation struct {
	flags   config.Flags
	quiet   bool
	showPII bool
}

// parseInvocation builds the Cobra command, applies the legacy -vul shim, and
// executes it. Help and version are handled by Cobra and set executed=false.
func (r *Runner) parseInvocation(ctx context.Context, args []string) (inv invocation, executed bool, err error) {
	args = rewriteLegacyVul(args)

	var (
		urlValue, vulnerabilityValue, outputValue string
		scopeValue, cookieValue                   string
		authA, authB, resourcesValue              string
		proxyValue, configValue, logLevelValue    string
		exclude                                   []string
		depth, threads, maxPages                  int
		timeout                                   time.Duration
		rateValue                                 float64
		passive, active                           bool
		includeSubdomains, noColor, quiet         bool
		showPII                                   bool
	)

	cmd := &cobra.Command{
		Use:   "endeye [flags]",
		Short: "Authorized web security reconnaissance",
		Long: strings.Join([]string{
			"EndEye discovers web attack surface, extracts input vectors, and reports evidence-backed findings.",
			"Passive analysis is the default. Active validation requires both --active and a scope profile that sets allow_active: true.",
			"",
			"Configuration precedence: explicit flags > ENDEYE_* environment > --config",
			"JSON file > built-in defaults. The legacy -vul spelling is rewritten to --vulnerability; -V is the short alias.",
			"Secrets must be supplied via files or environment variables, never raw CLI values.",
		}, "\n"),
		SilenceErrors: true,
		SilenceUsage:  true,
		Args:          cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, positional []string) error {
			if len(positional) > 0 {
				return errUnexpectedArguments
			}
			changed := make(map[string]bool, 22)
			for _, name := range []string{
				"config", "url", "vulnerability", "output", "depth", "threads",
				"timeout", "rate", "scope", "cookie-file", "auth-a", "auth-b",
				"resources", "include-subdomains", "exclude", "proxy", "no-color",
				"max-pages", "log-level", "passive", "active",
			} {
				changed[name] = cmd.Flags().Changed(name)
			}
			inv = invocation{
				flags: config.Flags{
					Config:            configValue,
					URL:               urlValue,
					Vulnerability:     vulnerabilityValue,
					Output:            outputValue,
					Depth:             depth,
					Threads:           threads,
					Timeout:           timeout,
					Rate:              rateValue,
					Scope:             scopeValue,
					CookieFile:        cookieValue,
					AuthA:             authA,
					AuthB:             authB,
					Resources:         resourcesValue,
					Passive:           passive,
					Active:            active,
					IncludeSubdomains: includeSubdomains,
					Exclude:           append([]string(nil), exclude...),
					Proxy:             proxyValue,
					NoColor:           noColor,
					MaxPages:          maxPages,
					LogLevel:          logLevelValue,
					Changed:           changed,
				},
				quiet:   quiet,
				showPII: showPII,
			}
			executed = true
			return nil
		},
	}

	cmd.SetOut(r.Stdout)
	cmd.SetErr(r.Stderr)
	cmd.SetArgs(args)
	cmd.SetVersionTemplate("{{.Version}}\n")
	cmd.Version = r.Version

	flags := cmd.Flags()
	flags.StringVarP(&urlValue, "url", "u", "", "target HTTP(S) URL")
	flags.StringVarP(&vulnerabilityValue, "vulnerability", "V", "", "modules: xss,csrf,iac,gdpr,pii,redirect,misconfig,all (legacy alias: -vul)")
	flags.StringVarP(&outputValue, "output", "O", "", "report path; extension selects .json, .html, or .txt")
	flags.IntVarP(&depth, "depth", "d", 0, "maximum crawl depth (default 2)")
	flags.IntVarP(&threads, "threads", "t", 0, "crawler workers (default 10, max 50)")
	flags.DurationVar(&timeout, "timeout", 0, "per-request timeout (default 10s)")
	flags.Float64Var(&rateValue, "rate", 0, "requests per second (default 5)")
	flags.StringVar(&scopeValue, "scope", "", "path to a JSON scope/authorization profile")
	flags.StringVar(&cookieValue, "cookie-file", "", "cookie file (accepted for compatibility; not read)")
	flags.StringVar(&authA, "auth-a", "", "path to identity A JSON profile")
	flags.StringVar(&authB, "auth-b", "", "path to identity B JSON profile")
	flags.StringVar(&resourcesValue, "resources", "", "path to a JSON IDOR resource manifest")
	flags.BoolVar(&passive, "passive", false, "passive crawl and analysis (default)")
	flags.BoolVar(&active, "active", false, "controlled active mode; requires an allowing scope")
	flags.BoolVar(&includeSubdomains, "include-subdomains", false, "include subdomains of exact scoped hosts")
	flags.StringArrayVar(&exclude, "exclude", nil, "repeatable glob or re:<regex> exclusion")
	flags.StringVar(&proxyValue, "proxy", "", "HTTP(S) proxy URL without credentials")
	flags.BoolVar(&noColor, "no-color", false, "disable ANSI color output")
	flags.BoolVar(&quiet, "quiet", false, "suppress the startup banner")
	flags.BoolVar(&showPII, "show-pii", false, "print unmasked PII in terminal output only; reports remain masked")
	flags.IntVar(&maxPages, "max-pages", 0, "crawl page limit (default 500)")
	flags.StringVar(&logLevelValue, "log-level", "", "log level: debug, info, warn, or error")
	flags.StringVar(&configValue, "config", "", "JSON config file (also ENDEYE_CONFIG)")
	flags.Bool("version", false, "print version and exit")

	err = cmd.ExecuteContext(ctx)
	return inv, executed, err
}

// sanitizeInvocationError returns a useful parser error that never echoes a
// user-supplied value, positional argument, or unknown flag name. Those values
// may themselves be secrets.
func sanitizeInvocationError(err error) string {
	if errors.Is(err, errUnexpectedArguments) {
		return "unexpected positional arguments"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unknown flag"), strings.Contains(msg, "unknown shorthand flag"):
		return "unknown flag"
	case strings.Contains(msg, "invalid argument"):
		if start := strings.Index(msg, "for \""); start >= 0 {
			rest := msg[start+len("for \""):]
			if end := strings.Index(rest, "\" flag"); end > 0 {
				return "invalid value for " + rest[:end]
			}
		}
	case strings.Contains(msg, "flag needs an argument"):
		if idx := strings.LastIndex(msg, ": "); idx >= 0 {
			return "missing value for " + strings.TrimSpace(msg[idx+2:])
		}
	}
	return "invalid command-line arguments"
}
