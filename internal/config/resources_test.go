package config

import (
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/core"
)

func activeIACConfig() Config {
	cfg := validConfig()
	cfg.Mode = core.ModeActive
	cfg.ScopePath = "/tmp/scope.json"
	cfg.Vulnerabilities = []Vulnerability{VulIAC}
	cfg.AuthA = "/tmp/a.json"
	cfg.AuthB = "/tmp/b.json"
	cfg.ResourcesPath = "/tmp/resources.json"
	return cfg
}

func TestActiveIACRequiresResources(t *testing.T) {
	cfg := activeIACConfig()
	cfg.ResourcesPath = ""
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "--resources") {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestResourcesRequiresIAC(t *testing.T) {
	cfg := activeIACConfig()
	cfg.Vulnerabilities = DefaultVulnerabilities()
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "iac") {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestResourcesRequiresActive(t *testing.T) {
	cfg := activeIACConfig()
	cfg.Mode = core.ModePassive
	cfg.ScopePath = ""
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "--active") {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestActiveIACWithResourcesIsValid(t *testing.T) {
	cfg := activeIACConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestResolveResources(t *testing.T) {
	cfg, err := Resolve(Flags{
		URL:           "https://example.com",
		Vulnerability: "iac",
		AuthA:         "/tmp/a.json",
		AuthB:         "/tmp/b.json",
		Resources:     "/tmp/resources.json",
		Active:        true,
		Scope:         "/tmp/scope.json",
		Changed: map[string]bool{
			"url": true, "vulnerability": true, "auth-a": true, "auth-b": true,
			"resources": true, "active": true, "scope": true,
		},
	}, nil)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if cfg.ResourcesPath != "/tmp/resources.json" {
		t.Fatalf("resources = %q", cfg.ResourcesPath)
	}
	if cfg.Mode != core.ModeActive {
		t.Fatalf("mode = %q", cfg.Mode)
	}
}

func TestResolveResourcesFromEnvironment(t *testing.T) {
	cfg, err := Resolve(Flags{
		URL:           "https://example.com",
		Vulnerability: "iac",
		AuthA:         "/tmp/a.json",
		AuthB:         "/tmp/b.json",
		Active:        true,
		Scope:         "/tmp/scope.json",
		Changed: map[string]bool{
			"url": true, "vulnerability": true, "auth-a": true, "auth-b": true,
			"active": true, "scope": true,
		},
	}, func(key string) (string, bool) {
		if key == "ENDEYE_RESOURCES" {
			return "/tmp/resources.json", true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if cfg.ResourcesPath != "/tmp/resources.json" {
		t.Fatalf("resources = %q", cfg.ResourcesPath)
	}
}
