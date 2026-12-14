package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/Vishalmani-11/EndEye/internal/config"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/crawler"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/redirectcheck"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

type redirectPrepared struct {
	checker *redirectcheck.Checker
}

// prepareRedirectCheck is the redirect feature's explicit active gate. It
// returns nil, nil for every passive or unselected run, so those paths are
// unchanged. A selected active run without an active-allowing scope is an
// error, matching IDOR's defense-in-depth check.
func prepareRedirectCheck(cfg config.Config, manager *scope.Manager, version string) (*redirectPrepared, error) {
	if cfg.Mode != core.ModeActive || !config.Contains(cfg.Vulnerabilities, config.VulRedirect) {
		return nil, nil
	}
	if manager == nil || !manager.ActiveAllowed() {
		return nil, errors.New("redirect validation requires a scope profile with allow_active: true")
	}
	proxy, err := parseProxy(cfg.Proxy)
	if err != nil {
		return nil, err
	}
	userAgent := "EndEye/" + version
	if version == "" {
		userAgent = "EndEye"
	}
	client, err := crawler.NewClient(crawler.ClientOptions{
		Scope:         manager,
		Timeout:       cfg.Timeout,
		RatePerSecond: cfg.Rate,
		MaxRedirects:  10,
		UserAgent:     userAgent,
		Proxy:         proxy,
	})
	if err != nil {
		return nil, fmt.Errorf("redirect validation client: %w", err)
	}
	checker, err := redirectcheck.New(redirectcheck.Options{
		Client: client,
		Scope:  manager,
		Clock:  core.SystemClock{},
	})
	if err != nil {
		client.CloseIdleConnections()
		return nil, err
	}
	return &redirectPrepared{checker: checker}, nil
}

func (p *redirectPrepared) Check(ctx context.Context, passive []findings.Finding, snapshot endpoint.Snapshot) (redirectSummary, []findings.Finding, error) {
	if p == nil || p.checker == nil {
		return redirectSummary{}, nil, errors.New("redirect checker is not prepared")
	}
	result, err := p.checker.Check(ctx, passive, snapshot)
	if err != nil {
		return redirectSummary{}, nil, err
	}
	return redirectSummary{
		Ran:             result.Probes > 0,
		Candidates:      result.Candidates,
		Probes:          result.Probes,
		Validated:       result.Validated,
		Inconclusive:    result.Inconclusive,
		Failed:          result.Failed,
		SkippedBudget:   result.SkippedBudget,
		BudgetExhausted: result.BudgetExhausted,
	}, result.Findings, nil
}

func (p *redirectPrepared) Close() {
	if p == nil || p.checker == nil {
		return
	}
	p.checker.Close()
}

type redirectSummary struct {
	Ran             bool
	Candidates      int
	Probes          int
	Validated       int
	Inconclusive    int
	Failed          int
	SkippedBudget   int
	BudgetExhausted bool
}
