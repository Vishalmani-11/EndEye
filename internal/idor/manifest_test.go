package idor

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"endeye/internal/scope"
)

func TestParseManifest(t *testing.T) {
	manifest, err := Parse([]byte(`{
		"resources": [
			{"id": "invoice-1001", "url": "https://app.example.test/invoices/1001", "owner": "identity-a", "method": "GET"},
			{"id": "invoice-1002", "url": "https://app.example.test/invoices/1002", "owner": "identity-b", "method": "HEAD"}
		]
	}`))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(manifest.Resources) != 2 {
		t.Fatalf("resources = %d", len(manifest.Resources))
	}
	if manifest.Resources[0].URL != "https://app.example.test/invoices/1001" {
		t.Fatalf("url = %q", manifest.Resources[0].URL)
	}
}

func TestParseManifestRejectsUnsafeInput(t *testing.T) {
	valid := `{"resources":[{"id":"one","url":"https://app.example.test/one","owner":"identity-a","method":"GET"}]}`
	tests := []struct {
		name string
		body string
	}{
		{name: "empty", body: `{}`},
		{name: "empty resources", body: `{"resources":[]}`},
		{name: "unknown field", body: `{"resources":[{"id":"one","url":"https://app.example.test/one","owner":"identity-a","method":"GET","extra":true}]}`},
		{name: "trailing", body: valid + ` {}`},
		{name: "duplicate id", body: `{"resources":[{"id":"one","url":"https://app.example.test/one","owner":"identity-a","method":"GET"},{"id":"one","url":"https://app.example.test/two","owner":"identity-b","method":"GET"}]}`},
		{name: "bad owner", body: `{"resources":[{"id":"one","url":"https://app.example.test/one","owner":"anonymous","method":"GET"}]}`},
		{name: "post", body: `{"resources":[{"id":"one","url":"https://app.example.test/one","owner":"identity-a","method":"POST"}]}`},
		{name: "bad url", body: `{"resources":[{"id":"one","url":"not-a-url","owner":"identity-a","method":"GET"}]}`},
		{name: "fragment", body: `{"resources":[{"id":"one","url":"https://app.example.test/one#x","owner":"identity-a","method":"GET"}]}`},
		{name: "empty id", body: `{"resources":[{"id":"","url":"https://app.example.test/one","owner":"identity-a","method":"GET"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse([]byte(tt.body)); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("Parse() error = %v, want ErrInvalidManifest", err)
			}
		})
	}
}

func TestParseManifestRejectsDuplicateNormalizedURLs(t *testing.T) {
	_, err := Parse([]byte(`{
		"resources": [
			{"id": "first", "url": "https://app.example.test/objects/42", "owner": "identity-a", "method": "GET"},
			{"id": "second", "url": "https://APP.EXAMPLE.TEST:443/objects/42", "owner": "identity-b", "method": "HEAD"}
		]
	}`))
	if !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("Parse() error = %v, want ErrInvalidManifest", err)
	}
	for _, id := range []string{"first", "second"} {
		if !strings.Contains(err.Error(), id) {
			t.Fatalf("error %q does not name both resource ids", err)
		}
	}
	if strings.Contains(err.Error(), "objects/42") {
		t.Fatalf("error leaked the resource URL: %q", err)
	}
}

func TestLoadFilePermissionCheck(t *testing.T) {
	manifest := `{"resources":[{"id":"one","url":"https://app.example.test/one","owner":"identity-a","method":"GET"}]}`
	path := filepath.Join(t.TempDir(), "resources.json")
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err != nil {
		t.Fatalf("0600 manifest rejected: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("0644 manifest error = %v, want ErrInvalidManifest", err)
	}
}

func TestManifestValidateScope(t *testing.T) {
	manager := testScopeManager(t, "https://app.example.test")
	manifest := Manifest{Resources: []Resource{
		{ID: "one", URL: "https://app.example.test/one", Owner: OwnerA, Method: "GET"},
	}}
	if err := manifest.ValidateScope(manager); err != nil {
		t.Fatalf("ValidateScope() error = %v", err)
	}
	manifest.Resources[0].URL = "https://evil.example.test/one"
	err := manifest.ValidateScope(manager)
	if !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("ValidateScope() error = %v, want ErrInvalidManifest", err)
	}
	if strings.Contains(err.Error(), "evil") {
		t.Fatal("out-of-scope URL leaked")
	}
}

func TestManifestValidateScopeRejectsNil(t *testing.T) {
	manifest := Manifest{Resources: []Resource{{ID: "one", URL: "https://app.example.test/one", Owner: OwnerA, Method: "GET"}}}
	if err := manifest.ValidateScope(nil); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("ValidateScope(nil) error = %v", err)
	}
}

func testScopeManager(t *testing.T, target string) *scope.Manager {
	t.Helper()
	profile := scope.Profile{
		Name:                   "idor-test",
		Authorized:             true,
		AuthorizationReference: "ENG-TEST",
		AllowActive:            true,
		Targets:                []string{target},
	}
	manager, err := scope.NewManager(profile, target, false)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	return manager
}
