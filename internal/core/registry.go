package core

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// ErrModuleNotFound is returned when a requested module is not registered.
var ErrModuleNotFound = errors.New("module not registered")

// Registry holds one scan's analyzers. It has no package-global state, so
// independent scans and tests cannot contaminate each other.
type Registry struct {
	modules []Module
	byName  map[string]Module
}

// NewRegistry creates an empty module registry.
func NewRegistry() *Registry {
	return &Registry{byName: make(map[string]Module)}
}

// Register adds a module. Registration order is preserved and names are
// case-sensitive lowercase identifiers.
func (r *Registry) Register(m Module) error {
	if r == nil {
		return errors.New("module registry is nil")
	}
	if isNilModule(m) {
		return errors.New("module is nil")
	}
	name := m.Name()
	if !validModuleName(name) {
		return fmt.Errorf("module name %q must match [a-z][a-z0-9_-]*", name)
	}
	if _, exists := r.byName[name]; exists {
		return fmt.Errorf("module %q is already registered", name)
	}
	r.modules = append(r.modules, m)
	r.byName[name] = m
	return nil
}

// Get returns a module by name.
func (r *Registry) Get(name string) (Module, bool) {
	if r == nil {
		return nil, false
	}
	m, ok := r.byName[name]
	return m, ok
}

// Names returns registered names in registration order.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	names := make([]string, len(r.modules))
	for i, m := range r.modules {
		names[i] = m.Name()
	}
	return names
}

// Modules returns registered modules in registration order.
func (r *Registry) Modules() []Module {
	if r == nil {
		return nil
	}
	return append([]Module(nil), r.modules...)
}

// Select resolves module names. The result preserves the caller's order,
// rejects unknown names, and removes duplicates.
func (r *Registry) Select(names []string) ([]Module, error) {
	if r == nil {
		return nil, errors.New("module registry is nil")
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]Module, 0, len(names))
	for _, name := range names {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		m, ok := r.byName[name]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrModuleNotFound, name)
		}
		out = append(out, m)
	}
	return out, nil
}

// SortedNames returns registered names lexicographically. Useful for stable
// reporting independent of registration order.
func (r *Registry) SortedNames() []string {
	names := r.Names()
	sort.Strings(names)
	return names
}

func validModuleName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if c < 'a' || c > 'z' {
				return false
			}
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return !strings.HasSuffix(name, "-") && !strings.HasSuffix(name, "_")
}

func isNilModule(m Module) bool {
	if m == nil {
		return true
	}
	v := reflect.ValueOf(m)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
