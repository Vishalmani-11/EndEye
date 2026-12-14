package cli

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"golang.org/x/time/rate"

	"github.com/Vishalmani-11/EndEye/internal/auth"
	"github.com/Vishalmani-11/EndEye/internal/config"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/idor"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

const idorMaxBodyBytes = 256 << 10

type idorPrepared struct {
	checker  *idor.Checker
	manifest idor.Manifest
}

func prepareIDOR(cfg config.Config, manager *scope.Manager, lookupEnv func(string) (string, bool), version string) (*idorPrepared, error) {
	if cfg.Mode != core.ModeActive || !config.Contains(cfg.Vulnerabilities, config.VulIAC) {
		return nil, nil
	}
	if manager == nil || !manager.ActiveAllowed() {
		return nil, errors.New("IDOR requires a scope profile with allow_active: true")
	}
	if cfg.AuthA == "" || cfg.AuthB == "" || cfg.ResourcesPath == "" {
		return nil, errors.New("IDOR requires both auth profiles, an explicit resource manifest, --active, and an active-allowing scope")
	}

	profileA, err := auth.LoadFile(cfg.AuthA)
	if err != nil {
		return nil, fmt.Errorf("auth-a: %w", err)
	}
	profileB, err := auth.LoadFile(cfg.AuthB)
	if err != nil {
		return nil, fmt.Errorf("auth-b: %w", err)
	}
	if err := validateProfileScope(manager, profileA, "auth-a"); err != nil {
		return nil, err
	}
	if err := validateProfileScope(manager, profileB, "auth-b"); err != nil {
		return nil, err
	}
	credentialsA, err := profileA.Resolve(lookupEnv)
	if err != nil {
		return nil, fmt.Errorf("auth-a: %w", err)
	}
	credentialsB, err := profileB.Resolve(lookupEnv)
	if err != nil {
		return nil, fmt.Errorf("auth-b: %w", err)
	}
	sessionA, err := auth.NewSession(auth.RoleA, profileA, credentialsA)
	if err != nil {
		return nil, fmt.Errorf("auth-a: %w", err)
	}
	sessionB, err := auth.NewSession(auth.RoleB, profileB, credentialsB)
	if err != nil {
		return nil, fmt.Errorf("auth-b: %w", err)
	}

	manifest, err := idor.LoadFile(cfg.ResourcesPath)
	if err != nil {
		return nil, err
	}
	if err := manifest.ValidateScope(manager); err != nil {
		return nil, err
	}

	var proxy *url.URL
	if cfg.Proxy != "" {
		parsed, err := url.Parse(cfg.Proxy)
		if err != nil {
			return nil, errors.New("proxy URL is invalid")
		}
		proxy = parsed
	}
	checker, err := idor.NewChecker(idor.Options{
		Scope: manager,
		Profiles: map[auth.Role]auth.Profile{
			auth.RoleA: profileA,
			auth.RoleB: profileB,
		},
		Sessions: map[auth.Role]*auth.Session{
			auth.RoleA: sessionA,
			auth.RoleB: sessionB,
		},
		Timeout:       cfg.Timeout,
		RatePerSecond: cfg.Rate,
		MaxRedirects:  10,
		UserAgent:     "EndEye/" + version,
		Proxy:         proxy,
		Limiter:       rate.NewLimiter(rate.Limit(cfg.Rate), 1),
		MaxBodyBytes:  idorMaxBodyBytes,
		Clock:         core.SystemClock{},
	})
	if err != nil {
		return nil, err
	}
	return &idorPrepared{checker: checker, manifest: manifest}, nil
}

func validateProfileScope(manager *scope.Manager, profile auth.Profile, label string) error {
	checks := []struct {
		field string
		raw   string
	}{
		{"base_url", profile.BaseURL},
		{"authenticated_indicator.url", profile.AuthenticatedIndicator.URL},
		{"unauthenticated_indicator.url", profile.UnauthenticatedIndicator.URL},
	}
	for _, check := range checks {
		if err := manager.CheckURL(check.raw); err != nil {
			return fmt.Errorf("%s %s is outside the authorized scope", label, check.field)
		}
	}
	return nil
}

func (p *idorPrepared) Compare(ctx context.Context) (idorSummary, []findings.Finding, error) {
	if p == nil || p.checker == nil {
		return idorSummary{}, nil, errors.New("IDOR checker is not prepared")
	}
	found, result, err := p.checker.Compare(ctx, p.manifest)
	if err != nil {
		return idorSummary{}, nil, err
	}
	return idorSummary{
		Ran:         true,
		Comparisons: result.Comparisons,
		StateA:      result.States[auth.RoleA],
		StateB:      result.States[auth.RoleB],
	}, found, nil
}

func (p *idorPrepared) Close() {
	if p == nil || p.checker == nil {
		return
	}
	p.checker.Close()
}

type idorSummary struct {
	Ran         bool
	Comparisons int
	StateA      auth.State
	StateB      auth.State
}
