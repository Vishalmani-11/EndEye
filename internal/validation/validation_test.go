package validation

import (
	"math"
	"testing"
	"time"

	"endeye/internal/scope"
)

func TestNewValidator(t *testing.T) {
	t.Run("valid scope and policy", func(t *testing.T) {
		manager, err := scope.NewImplicitManager("https://example.com", false)
		if err != nil {
			t.Fatalf("NewImplicitManager() error = %v", err)
		}
		policy := DefaultPolicy()
		_, err = NewValidator(manager, policy)
		if err != nil {
			t.Fatalf("NewValidator() error = %v", err)
		}
	})

	t.Run("nil scope", func(t *testing.T) {
		_, err := NewValidator(nil, DefaultPolicy())
		if err == nil {
			t.Fatal("expected error for nil scope")
		}
	})

	t.Run("invalid policy (bad timeout)", func(t *testing.T) {
		policy := DefaultPolicy()
		policy.Timeout = -1
		manager, _ := scope.NewImplicitManager("https://example.com", false)
		_, err := NewValidator(manager, policy)
		if err == nil {
			t.Fatal("expected error for invalid policy")
		}
	})

	t.Run("invalid policy (bad rate)", func(t *testing.T) {
		policy := DefaultPolicy()
		policy.RatePerSecond = -1
		manager, _ := scope.NewImplicitManager("https://example.com", false)
		_, err := NewValidator(manager, policy)
		if err == nil {
			t.Fatal("expected error for invalid policy")
		}
	})
}

func TestValidatorRegister(t *testing.T) {
	manager, _ := scope.NewImplicitManager("https://example.com", false)
	v, err := NewValidator(manager, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}

	// Register nil module should fail
	err = v.Register("test", nil)
	if err == nil {
		t.Fatal("expected error for nil module")
	}
}

func TestValidatorModules(t *testing.T) {
	manager, _ := scope.NewImplicitManager("https://example.com", false)
	v, _ := NewValidator(manager, DefaultPolicy())

	// Unregistered validator has no modules
	if len(v.Modules()) != 0 {
		t.Fatal("expected 0 modules for fresh validator")
	}
}

func TestPolicyValid(t *testing.T) {
	t.Run("valid policy", func(t *testing.T) {
		manager, _ := scope.NewImplicitManager("https://example.com", false)
		policy := DefaultPolicy()
		_, err := NewValidator(manager, policy)
		if err != nil {
			t.Fatal("expected valid policy, got error: ", err)
		}
	})

	t.Run("zero timeout", func(t *testing.T) {
		manager, _ := scope.NewImplicitManager("https://example.com", false)
		policy := DefaultPolicy()
		policy.Timeout = 0
		_, err := NewValidator(manager, policy)
		if err == nil {
			t.Fatal("expected invalid policy with zero timeout")
		}
	})

	t.Run("zero max body bytes", func(t *testing.T) {
		manager, _ := scope.NewImplicitManager("https://example.com", false)
		policy := DefaultPolicy()
		policy.MaxBodyBytes = 0
		_, err := NewValidator(manager, policy)
		if err == nil {
			t.Fatal("expected invalid policy with zero max body bytes")
		}
	})

	t.Run("negative max redirects", func(t *testing.T) {
		manager, _ := scope.NewImplicitManager("https://example.com", false)
		policy := DefaultPolicy()
		policy.MaxRedirects = -1
		_, err := NewValidator(manager, policy)
		if err == nil {
			t.Fatal("expected invalid policy with negative max redirects")
		}
	})

	t.Run("nan rate", func(t *testing.T) {
		manager, _ := scope.NewImplicitManager("https://example.com", false)
		policy := DefaultPolicy()
		policy.RatePerSecond = math.NaN()
		_, err := NewValidator(manager, policy)
		if err == nil {
			t.Fatal("expected invalid policy with NaN rate")
		}
	})

	t.Run("infinite rate", func(t *testing.T) {
		manager, _ := scope.NewImplicitManager("https://example.com", false)
		policy := DefaultPolicy()
		policy.RatePerSecond = math.Inf(1)
		_, err := NewValidator(manager, policy)
		if err == nil {
			t.Fatal("expected invalid policy with infinite rate")
		}
	})
}

func TestDefaultPolicy(t *testing.T) {
	policy := DefaultPolicy()
	if policy.MaxRequestsPerModule != 50 {
		t.Fatalf("expected MaxRequestsPerModule=50, got %d", policy.MaxRequestsPerModule)
	}
	if policy.MaxTotalRequests != 200 {
		t.Fatalf("expected MaxTotalRequests=200, got %d", policy.MaxTotalRequests)
	}
	if policy.Timeout != 30*time.Second {
		t.Fatalf("expected Timeout=30s, got %v", policy.Timeout)
	}
	if policy.MaxBodyBytes != 64<<10 {
		t.Fatalf("expected MaxBodyBytes=64KiB, got %d", policy.MaxBodyBytes)
	}
	if policy.RatePerSecond != 1.0 {
		t.Fatalf("expected RatePerSecond=1.0, got %v", policy.RatePerSecond)
	}
	if policy.MaxRedirects != 10 {
		t.Fatalf("expected MaxRedirects=10, got %d", policy.MaxRedirects)
	}
	if len(policy.AllowedMethods) != 3 {
		t.Fatalf("expected 3 allowed methods, got %d", len(policy.AllowedMethods))
	}
	if policy.CancelOnContext != true {
		t.Fatal("expected CancelOnContext=true")
	}
}
