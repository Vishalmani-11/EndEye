// Package idor performs EndEye's explicit, authorization-gated comparison of
// resources listed in an operator-supplied manifest. It never enumerates,
// guesses, or discovers resource identifiers and never sends state-changing
// requests.
package idor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/auth"
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

const (
	maxManifestBytes  = 1 << 20
	maxResources      = 10000
	maxResourceIDSize = 128
)

// ErrInvalidManifest means the resource manifest is malformed or unsafe.
var ErrInvalidManifest = errors.New("invalid resource manifest")

// Owner is the identity that owns a listed resource.
type Owner string

const (
	OwnerA Owner = "identity-a"
	OwnerB Owner = "identity-b"
)

// Valid reports whether o is a supported owner.
func (o Owner) Valid() bool {
	return o == OwnerA || o == OwnerB
}

// Role maps the manifest owner to the auth identity slot.
func (o Owner) Role() auth.Role {
	if o == OwnerB {
		return auth.RoleB
	}
	return auth.RoleA
}

// OwnerPrivilege describes the declared owner's privilege relative to the
// comparison identity for one resource. Empty is treated as peer.
type OwnerPrivilege string

const (
	OwnerPrivilegePeer     OwnerPrivilege = "peer"
	OwnerPrivilegeElevated OwnerPrivilege = "elevated"
)

// Valid reports whether p is absent, peer, or elevated.
func (p OwnerPrivilege) Valid() bool {
	switch p {
	case "", OwnerPrivilegePeer, OwnerPrivilegeElevated:
		return true
	default:
		return false
	}
}

// Effective returns the privilege used for classification. An absent value
// means peer and is not mutated in the parsed manifest.
func (p OwnerPrivilege) Effective() OwnerPrivilege {
	if p == "" {
		return OwnerPrivilegePeer
	}
	return p
}

// UnmarshalJSON rejects null explicitly: an absent field is peer, but an
// explicit null is not a valid string enum value.
func (p *OwnerPrivilege) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return fmt.Errorf("owner_privilege must be a string")
	}
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*p = OwnerPrivilege(value)
	return nil
}

// Resource is one explicitly authorized comparison target.
type Resource struct {
	ID             string          `json:"id"`
	URL            string          `json:"url"`
	Owner          Owner           `json:"owner"`
	Method         endpoint.Method `json:"method"`
	OwnerPrivilege OwnerPrivilege  `json:"owner_privilege,omitempty"`
}

// Manifest is the strict on-disk resource list.
type Manifest struct {
	Resources []Resource `json:"resources"`
}

// LoadFile reads, permission-checks, and parses a strict JSON resource
// manifest. On platforms with Unix permission bits, group/other-readable
// manifests are rejected.
func LoadFile(filePath string) (Manifest, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return Manifest{}, fmt.Errorf("open resource manifest: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Manifest{}, fmt.Errorf("stat resource manifest: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Manifest{}, fmt.Errorf("%w: resource manifest must be a regular file", ErrInvalidManifest)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return Manifest{}, fmt.Errorf("%w: resource manifest must not be readable by group or others", ErrInvalidManifest)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return Manifest{}, fmt.Errorf("read resource manifest: %w", err)
	}
	if len(data) > maxManifestBytes {
		return Manifest{}, fmt.Errorf("%w: resource manifest exceeds 1 MiB", ErrInvalidManifest)
	}
	return Parse(data)
}

// Parse parses a strict JSON manifest. Unknown fields, trailing JSON values,
// duplicate IDs, duplicate normalized URLs, unsupported methods, and malformed
// URLs are rejected. The returned manifest contains normalized URLs.
func Parse(data []byte) (Manifest, error) {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("%w: cannot parse JSON", ErrInvalidManifest)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Manifest{}, fmt.Errorf("%w: must contain exactly one JSON object", ErrInvalidManifest)
	}
	return manifest.Normalize()
}

// Normalize validates the manifest and returns a copy with canonical URLs.
func (m Manifest) Normalize() (Manifest, error) {
	if len(m.Resources) == 0 {
		return Manifest{}, fmt.Errorf("%w: at least one resource is required", ErrInvalidManifest)
	}
	if len(m.Resources) > maxResources {
		return Manifest{}, fmt.Errorf("%w: too many resources", ErrInvalidManifest)
	}
	seen := make(map[string]struct{}, len(m.Resources))
	seenURLs := make(map[string]string, len(m.Resources))
	resources := make([]Resource, len(m.Resources))
	for index, resource := range m.Resources {
		if !validResourceID(resource.ID) {
			return Manifest{}, fmt.Errorf("%w: resource %d has an invalid id", ErrInvalidManifest, index+1)
		}
		if _, exists := seen[resource.ID]; exists {
			return Manifest{}, fmt.Errorf("%w: resource %d has a duplicate id", ErrInvalidManifest, index+1)
		}
		seen[resource.ID] = struct{}{}
		if !resource.Owner.Valid() {
			return Manifest{}, fmt.Errorf("%w: resource %d owner must be identity-a or identity-b", ErrInvalidManifest, index+1)
		}
		if !resource.Method.Requestable() {
			return Manifest{}, fmt.Errorf("%w: resource %d method must be GET, HEAD, or OPTIONS", ErrInvalidManifest, index+1)
		}
		if !resource.OwnerPrivilege.Valid() {
			return Manifest{}, fmt.Errorf("%w: resource %d owner_privilege must be peer or elevated", ErrInvalidManifest, index+1)
		}
		if strings.Contains(resource.URL, "#") {
			return Manifest{}, fmt.Errorf("%w: resource %d url must not contain a fragment", ErrInvalidManifest, index+1)
		}
		normalized, err := endpoint.NormalizeURL(resource.URL)
		if err != nil {
			return Manifest{}, fmt.Errorf("%w: resource %d url is invalid", ErrInvalidManifest, index+1)
		}
		resource.URL = normalized
		if previousID, exists := seenURLs[normalized]; exists {
			return Manifest{}, fmt.Errorf("%w: resources %q and %q use the same normalized url", ErrInvalidManifest, previousID, resource.ID)
		}
		seenURLs[normalized] = resource.ID
		resources[index] = resource
	}
	m.Resources = resources
	return m, nil
}

// Validate reports whether the manifest is well formed.
func (m Manifest) Validate() error {
	_, err := m.Normalize()
	return err
}

// ValidateScope rejects any resource outside the compiled authorization scope.
// Errors identify the resource position, never the URL or ID.
func (m Manifest) ValidateScope(manager core.Scope) error {
	if manager == nil {
		return fmt.Errorf("%w: scope is nil", ErrInvalidManifest)
	}
	normalized, err := m.Normalize()
	if err != nil {
		return err
	}
	for index, resource := range normalized.Resources {
		if err := manager.CheckURL(resource.URL); err != nil {
			return fmt.Errorf("%w: resource %d is outside the authorized scope", ErrInvalidManifest, index+1)
		}
	}
	return nil
}

func validResourceID(value string) bool {
	if value == "" || len(value) > maxResourceIDSize {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}
