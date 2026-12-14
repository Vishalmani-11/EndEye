package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/findings"
)

type fakeModule struct {
	name string
}

func (m fakeModule) Name() string        { return m.name }
func (m fakeModule) Description() string { return "fake module" }
func (m fakeModule) Analyze(context.Context, ScanInput) ([]findings.Finding, error) {
	return nil, nil
}

type fakeActiveModule struct{ fakeModule }

func (m fakeActiveModule) Validate(context.Context, ScanInput, []findings.Finding) ([]findings.Finding, error) {
	return nil, nil
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	a := fakeModule{name: "alpha"}
	b := fakeModule{name: "beta"}
	if err := r.Register(a); err != nil {
		t.Fatalf("Register(alpha) error = %v", err)
	}
	if err := r.Register(b); err != nil {
		t.Fatalf("Register(beta) error = %v", err)
	}
	if err := r.Register(a); err == nil {
		t.Fatal("duplicate registration accepted")
	}
	names := r.Names()
	if len(names) != 2 || names[0] != "alpha" || names[1] != "beta" {
		t.Fatalf("Names() = %v", names)
	}
	if got, ok := r.Get("alpha"); !ok || got.Name() != "alpha" {
		t.Fatalf("Get(alpha) = %v, %v", got, ok)
	}
	if _, ok := r.Get("missing"); ok {
		t.Fatal("Get(missing) returned a module")
	}
	selected, err := r.Select([]string{"beta", "alpha", "beta"})
	if err != nil {
		t.Fatalf("Select() error = %v", err)
	}
	if len(selected) != 2 || selected[0].Name() != "beta" || selected[1].Name() != "alpha" {
		t.Fatalf("Select() = %v", selected)
	}
	if _, err := r.Select([]string{"missing"}); !errors.Is(err, ErrModuleNotFound) {
		t.Fatalf("Select(missing) error = %v", err)
	}
}

func TestRegistryRejectsNilAndBadNames(t *testing.T) {
	r := NewRegistry()
	var typedNil *fakeModule
	if err := r.Register(typedNil); err == nil {
		t.Fatal("typed nil module accepted")
	}
	if err := r.Register(nil); err == nil {
		t.Fatal("nil module accepted")
	}
	for _, name := range []string{"", "Upper", "with space", "bad!", "trailing-", "trailing_"} {
		if err := r.Register(fakeModule{name: name}); err == nil {
			t.Fatalf("module name %q accepted", name)
		}
	}
}

func TestRegistriesHaveNoGlobalState(t *testing.T) {
	first := NewRegistry()
	second := NewRegistry()
	if err := first.Register(fakeModule{name: "alpha"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := second.Get("alpha"); ok {
		t.Fatal("registry state leaked globally")
	}
}

func TestActiveModuleContract(t *testing.T) {
	var module Module = fakeActiveModule{fakeModule{name: "active"}}
	if _, ok := module.(ActiveModule); !ok {
		t.Fatal("active module did not satisfy ActiveModule")
	}
}

func TestMode(t *testing.T) {
	for _, raw := range []string{"passive", "active"} {
		mode, err := ParseMode(raw)
		if err != nil || string(mode) != raw {
			t.Fatalf("ParseMode(%q) = %q, %v", raw, mode, err)
		}
	}
	if _, err := ParseMode("loud"); err == nil {
		t.Fatal("invalid mode accepted")
	}
	if !ModePassive.Valid() || !ModeActive.Valid() || Mode("").Valid() {
		t.Fatal("mode validation incorrect")
	}
}

func TestSystemClockUTC(t *testing.T) {
	now := (SystemClock{}).Now()
	if now.Location() != time.UTC {
		t.Fatalf("clock location = %v, want UTC", now.Location())
	}
}
