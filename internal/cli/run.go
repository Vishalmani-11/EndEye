package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"golang.org/x/time/rate"

	"github.com/Vishalmani-11/EndEye/internal/analysis"
	"github.com/Vishalmani-11/EndEye/internal/config"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/crawler"
	"github.com/Vishalmani-11/EndEye/internal/discovery"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/modules"
	"github.com/Vishalmani-11/EndEye/internal/observation"
	"github.com/Vishalmani-11/EndEye/internal/scope"
	"github.com/Vishalmani-11/EndEye/internal/terminal"
)

// Exit codes are part of the public CLI contract.
const (
	ExitClean       = 0
	ExitFindings    = 1
	ExitUsage       = 2
	ExitRuntime     = 3
	ExitInterrupted = 130
)

// showPIIWarning is printed exactly once per scan, before any request, when
// the operator explicitly opts in to unmasked PII on the terminal.
const showPIIWarning = "WARNING: --show-pii is enabled. Unmasked personal data will be printed to your terminal. Ensure this is authorized and handle the output according to any applicable data-handling or bug bounty policy."

// CrawlResult is the bounded crawl handoff to passive analysis. It carries
// counters only; observations, scripts, and endpoints stay inside the real
// scan path so analyzers consume already-fetched data and never perform I/O.
type CrawlResult struct {
	Pages         int
	Endpoints     int
	Errors        int
	ScriptErrors  int
	Truncated     bool
	ScriptsCapped bool
}

// Runner executes the CLI. Dependencies are injectable for deterministic
// integration tests.
type Runner struct {
	Version     string
	LookupEnv   func(string) (string, bool)
	Stdout      io.Writer
	Stderr      io.Writer
	StdoutIsTTY bool
	StderrIsTTY bool
	// Crawl is a test seam. Production leaves it nil so Run uses the real
	// scope-enforcing crawler. Injected crawls still go through configuration,
	// scope, authorization, and IDOR validation first.
	Crawl func(context.Context, config.Config, *scope.Manager) (CrawlResult, error)
	// Modules is a test seam for the analyzer registry. Production leaves it
	// nil so realScan registers the built-in passive analyzers.
	Modules func(*core.Registry) error
	// RealScan is an optional test seam invoked after a real crawl and analysis
	// complete. It receives the final snapshot, including inferred endpoints,
	// and must not perform I/O, print, or mutate shared state. Production
	// leaves it nil so scan output is unchanged.
	RealScan func(CrawlResult, analysis.Result, endpoint.Snapshot)
}

// scanOutcome is the complete, already-redacted result of one scan.
type scanOutcome struct {
	cfg       config.Config
	crawl     CrawlResult
	result    analysis.Result
	snapshot  endpoint.Snapshot
	findings  []findings.Finding
	idor      idorSummary
	redirect  redirectSummary
	realCrawl bool
	modules   []string
	colors    terminal.ColorMap
	width     int
	// view is built once after analysis and shared by the terminal and every
	// report, so inventory counters can never disagree between sinks.
	view analysis.EndpointView
	// showPII is the explicit --show-pii terminal display opt-in. Reports never
	// consume it.
	showPII bool
	// observations are the already-fetched response bodies used to re-detect a
	// PII value on demand for the terminal --show-pii display. They are attached
	// only when the flag is enabled and are never written to a report.
	observations []observation.Response
}

// Run is the package-level entry point used by cmd/endeye.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, version string) int {
	runner := Runner{
		Version:     version,
		LookupEnv:   os.LookupEnv,
		Stdout:      stdout,
		Stderr:      stderr,
		StdoutIsTTY: isStdoutTTY(),
		StderrIsTTY: isStderrTTY(),
	}
	return runner.Run(ctx, args)
}

// Run executes the CLI. Dependencies are injectable for deterministic
// integration tests.
func (r *Runner) Run(ctx context.Context, args []string) int {
	if r == nil {
		return ExitRuntime
	}
	runner := *r
	if runner.LookupEnv == nil {
		runner.LookupEnv = os.LookupEnv
	}
	if runner.Stdout == nil {
		runner.Stdout = io.Discard
	}
	if runner.Stderr == nil {
		runner.Stderr = io.Discard
	}
	if ctx == nil {
		ctx = context.Background()
	}

	inv, executed, err := runner.parseInvocation(ctx, args)
	if err != nil {
		fmt.Fprintf(runner.Stderr, "Error: %s\n", sanitizeInvocationError(err))
		fmt.Fprintln(runner.Stderr, "Run 'endeye --help' for usage information.")
		return ExitUsage
	}
	if !executed {
		// --help and --version are complete when Cobra returns without running
		// the scan. They must never print a banner or a second line.
		return ExitClean
	}
	return runner.execute(ctx, inv)
}

func (r *Runner) execute(ctx context.Context, inv invocation) int {
	if err := ctx.Err(); err != nil {
		return r.contextFailure(err)
	}

	cfg, err := config.Resolve(inv.flags, r.LookupEnv)
	if err != nil {
		return r.usageFailure(err)
	}
	if err := validateLocalFiles(cfg); err != nil {
		return r.usageFailure(err)
	}
	if err := validateOutputTarget(cfg.OutputPath); err != nil {
		return r.usageFailure(err)
	}

	manager, err := buildScope(cfg)
	if err != nil {
		return r.usageFailure(err)
	}
	if cfg.Mode == core.ModeActive && !manager.ActiveAllowed() {
		return r.usageFailure(errors.New("active mode requires a scope profile with allow_active: true"))
	}

	idor, err := prepareIDOR(cfg, manager, r.LookupEnv, r.Version)
	if err != nil {
		return r.usageFailure(err)
	}
	if idor != nil {
		defer idor.Close()
	}
	redirectCheck, err := prepareRedirectCheck(cfg, manager, r.Version)
	if err != nil {
		return r.runtimeFailure(ctx, err)
	}
	if redirectCheck != nil {
		defer redirectCheck.Close()
	}

	if err := ctx.Err(); err != nil {
		return r.contextFailure(err)
	}
	if inv.showPII {
		fmt.Fprintln(r.Stderr, showPIIWarning)
	}
	r.printBanner(cfg, inv.quiet)

	outcome := scanOutcome{
		cfg:     cfg,
		modules: config.StringList(cfg.Vulnerabilities),
		colors:  terminal.NewColorMapForMode(r.findingColorMode(cfg)),
		width:   bannerWidth(bannerEnv(r.LookupEnv)("COLUMNS")),
		showPII: inv.showPII,
	}
	if r.Crawl != nil {
		crawlResult, crawlErr := r.Crawl(ctx, cfg, manager)
		if crawlErr != nil {
			return r.runtimeFailure(ctx, crawlErr)
		}
		outcome.crawl = crawlResult
		outcome.result = analysis.Result{Endpoints: crawlResult.Endpoints}
	} else {
		crawlResult, analysisResult, snapshot, observations, scanErr := r.realScan(ctx, cfg, manager)
		if scanErr != nil {
			return r.runtimeFailure(ctx, scanErr)
		}
		outcome.crawl = crawlResult
		outcome.result = analysisResult
		outcome.snapshot = snapshot
		outcome.realCrawl = true
		if inv.showPII {
			outcome.observations = observations
		}
		if r.RealScan != nil {
			r.RealScan(crawlResult, analysisResult, snapshot)
		}
	}

	if redirectCheck != nil {
		summary, found, checkErr := redirectCheck.Check(ctx, outcome.result.Findings, outcome.snapshot)
		if checkErr != nil {
			return r.runtimeFailure(ctx, checkErr)
		}
		outcome.redirect = summary
		outcome.findings = append(outcome.findings, found...)
	}

	if idor != nil {
		summary, found, compareErr := idor.Compare(ctx)
		if compareErr != nil {
			return r.runtimeFailure(ctx, compareErr)
		}
		outcome.idor = summary
		outcome.findings = append(outcome.findings, found...)
	}
	outcome.findings = analysis.Deduplicate(append(outcome.findings, outcome.result.Findings...))
	outcome.view = analysis.BuildEndpointView(outcome.snapshot, outcome.findings, outcome.result)

	if err := writeSummary(r.Stdout, outcome); err != nil {
		return r.runtimeFailure(ctx, errors.New("could not write scan output"))
	}
	if outcome.realCrawl && cfg.OutputPath != "" {
		if err := writeReport(outcome, r.Version); err != nil {
			return r.runtimeFailure(ctx, fmt.Errorf("write report: %w", err))
		}
	}

	if analysis.HasReportableFinding(outcome.findings) {
		return ExitFindings
	}
	return ExitClean
}

// realScan is the production path: resolve scope already happened, build the
// single scope-enforcing transport, crawl real responses, then run only the
// selected registered modules over the crawler's existing observations.
func (r *Runner) realScan(ctx context.Context, cfg config.Config, manager *scope.Manager) (CrawlResult, analysis.Result, endpoint.Snapshot, []observation.Response, error) {
	proxy, err := parseProxy(cfg.Proxy)
	if err != nil {
		return CrawlResult{}, analysis.Result{}, endpoint.Snapshot{}, nil, err
	}
	userAgent := "EndEye/" + r.Version
	if r.Version == "" {
		userAgent = "EndEye"
	}
	client, err := crawler.NewClient(crawler.ClientOptions{
		Scope:         manager,
		Timeout:       cfg.Timeout,
		RatePerSecond: cfg.Rate,
		MaxRedirects:  10,
		UserAgent:     userAgent,
		Proxy:         proxy,
		Limiter:       rate.NewLimiter(rate.Limit(cfg.Rate), 1),
	})
	if err != nil {
		return CrawlResult{}, analysis.Result{}, endpoint.Snapshot{}, nil, err
	}
	defer client.CloseIdleConnections()
	captured := newCapturingClient(client)

	registry := discovery.NewRegistry()
	crawlerClient, err := crawler.New(crawler.Options{
		MaxDepth:  cfg.Depth,
		MaxPages:  cfg.MaxPages,
		Threads:   cfg.Threads,
		Exclude:   cfg.Exclude,
		UserAgent: userAgent,
	}, captured, manager, registry)
	if err != nil {
		return CrawlResult{}, analysis.Result{}, endpoint.Snapshot{}, nil, err
	}
	crawlResult, err := crawlerClient.Run(ctx, cfg.Target)
	if err != nil {
		return CrawlResult{}, analysis.Result{}, endpoint.Snapshot{}, nil, err
	}
	snapshot := registry.Snapshot()

	registryModules := core.NewRegistry()
	registerModules := modules.Register
	if r.Modules != nil {
		registerModules = r.Modules
	}
	if err := registerModules(registryModules); err != nil {
		return CrawlResult{}, analysis.Result{}, endpoint.Snapshot{}, nil, err
	}
	selected, err := registryModules.Select(config.StringList(cfg.Vulnerabilities))
	if err != nil {
		return CrawlResult{}, analysis.Result{}, endpoint.Snapshot{}, nil, err
	}
	engine, err := analysis.New(selected, core.SystemClock{})
	if err != nil {
		return CrawlResult{}, analysis.Result{}, endpoint.Snapshot{}, nil, err
	}
	observations := captured.Enrich(crawlResult.Observations)
	analysisResult, err := engine.Analyze(ctx, core.ScanInput{
		Target:       cfg.Target,
		Endpoints:    snapshot,
		Observations: observations,
		Scripts:      crawlResult.Scripts,
		Scope:        manager,
		Mode:         cfg.Mode,
		Clock:        core.SystemClock{},
	})
	if err != nil {
		return CrawlResult{}, analysis.Result{}, endpoint.Snapshot{}, nil, err
	}
	// Registration happens after crawling and analysis: inferred endpoints can
	// never enter the frontier or an analyzer's input, and are never requested.
	for _, inferred := range analysisResult.InferredEndpoints {
		if err := registry.Add(inferred); err != nil {
			return CrawlResult{}, analysis.Result{}, endpoint.Snapshot{}, nil, err
		}
	}
	snapshot = registry.Snapshot()
	snapshot = snapshot.WithObservations(analysisResult.Observations)

	return CrawlResult{
		Pages:         crawlResult.Pages,
		Endpoints:     crawlResult.Endpoints,
		Errors:        crawlResult.Errors,
		ScriptErrors:  crawlResult.ScriptErrors,
		Truncated:     crawlResult.Truncated,
		ScriptsCapped: crawlResult.ScriptsCapped,
	}, analysisResult, snapshot, observations, nil
}

func buildScope(cfg config.Config) (*scope.Manager, error) {
	if cfg.ScopePath == "" {
		return scope.NewImplicitManager(cfg.Target, cfg.IncludeSubdomains)
	}
	profile, err := scope.LoadFile(cfg.ScopePath)
	if err != nil {
		return nil, err
	}
	return scope.NewManager(profile, cfg.Target, cfg.IncludeSubdomains)
}

func validateLocalFiles(cfg config.Config) error {
	checks := []struct {
		label string
		path  string
	}{
		{"auth-a", cfg.AuthA},
		{"auth-b", cfg.AuthB},
		{"cookie", cfg.CookieFile},
	}
	for _, check := range checks {
		if check.path == "" {
			continue
		}
		info, err := os.Stat(check.path)
		if err != nil || !info.Mode().IsRegular() {
			if check.label == "cookie" {
				return errors.New("cookie file is not accessible")
			}
			return fmt.Errorf("%s file is not accessible", check.label)
		}
	}
	return nil
}

func validateOutputTarget(path string) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return errors.New("output directory does not exist")
	}
	return nil
}

func parseProxy(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("proxy URL is invalid")
	}
	return parsed, nil
}

// findingColorMode reuses the established banner color decision so findings
// and the banner share --no-color, NO_COLOR, TERM, and TTY semantics. Findings
// are written to stdout, so this checks stdout rather than stderr.
func (r *Runner) findingColorMode(cfg config.Config) terminal.ColorMode {
	return terminal.DetectColorMode(bannerEnv(r.LookupEnv), r.StdoutIsTTY, cfg.NoColor)
}

func (r *Runner) printBanner(cfg config.Config, quiet bool) {
	if quiet {
		return
	}
	opts := DetectBannerOptions(bannerEnv(r.LookupEnv), r.StderrIsTTY, cfg.NoColor)
	opts.Version = r.Version
	fmt.Fprintln(r.Stderr, Render(opts))
}

func (r *Runner) usageFailure(err error) int {
	fmt.Fprintf(r.Stderr, "Error: %s\n", findings.SanitizeDisplay(err.Error()))
	return ExitUsage
}

func (r *Runner) contextFailure(err error) int {
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(r.Stderr, "Error: interrupted")
		return ExitInterrupted
	}
	fmt.Fprintln(r.Stderr, "Error: deadline exceeded")
	return ExitRuntime
}

func (r *Runner) runtimeFailure(ctx context.Context, err error) int {
	if ctx.Err() != nil {
		return r.contextFailure(ctx.Err())
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(r.Stderr, "Error: interrupted")
		return ExitInterrupted
	}
	if errors.Is(err, context.DeadlineExceeded) {
		fmt.Fprintln(r.Stderr, "Error: deadline exceeded")
		return ExitRuntime
	}
	fmt.Fprintf(r.Stderr, "Error: %s\n", findings.SanitizeDisplay(err.Error()))
	return ExitRuntime
}

// isStdoutTTY checks whether stdout is connected to a character device.
func isStdoutTTY() bool {
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// isStderrTTY checks whether stderr is connected to a character device.
func isStderrTTY() bool {
	info, err := os.Stderr.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
