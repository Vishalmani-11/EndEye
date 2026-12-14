package modules

import (
	"errors"
	"reflect"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/core"
)

func TestRegisterAllPassiveModules(t *testing.T) {
	registry := core.NewRegistry()
	if err := Register(registry); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	want := []string{"xss", "csrf", "iac", "gdpr", "pii", "redirect", "misconfig"}
	if got := registry.Names(); !reflect.DeepEqual(got, want) {
		t.Fatalf("names = %v, want %v", got, want)
	}
	for _, name := range want {
		if _, ok := registry.Get(name); !ok {
			t.Fatalf("module %q missing", name)
		}
	}
}

func TestRegisterNilRegistry(t *testing.T) {
	if err := Register(nil); !errors.Is(err, core.ErrModuleNotFound) {
		t.Fatalf("Register(nil) error = %v", err)
	}
}

func TestRegisterRejectsDuplicateRegistration(t *testing.T) {
	registry := core.NewRegistry()
	if err := Register(registry); err != nil {
		t.Fatal(err)
	}
	if err := Register(registry); err == nil {
		t.Fatal("duplicate registration accepted")
	}
}
