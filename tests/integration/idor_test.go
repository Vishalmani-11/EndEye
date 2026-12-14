package integration

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/cli"
)

func idorProfileJSON(base, role, cookieEnv, headerEnv string) string {
	return fmt.Sprintf(`{
		"name": "%s",
		"base_url": %q,
		"authenticated_indicator": {
			"url": %q,
			"status": 200,
			"body_contains": "welcome"
		},
		"unauthenticated_indicator": {
			"url": %q,
			"status": 200,
			"body_contains": "sign in"
		},
		"cookies": [{"name": "id", "secret_env": %q}],
		"headers": [{"name": "X-Identity", "secret_env": %q}]
	}`, role, base, base+"whoami", base+"login", cookieEnv, headerEnv)
}

func idorEnv() map[string]string {
	return map[string]string{
		"A_ID":       "A_SECRET",
		"A_IDENTITY": "A",
		"B_ID":       "B_SECRET",
		"B_IDENTITY": "B",
	}
}

func TestIDORRequiresCompleteGate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	scopePath := writeScope(t, true, true, server.URL)
	a := writeTemp(t, "a.json", idorProfileJSON(server.URL+"/", "identity-a", "A_ID", "A_IDENTITY"))
	b := writeTemp(t, "b.json", idorProfileJSON(server.URL+"/", "identity-b", "B_ID", "B_IDENTITY"))
	manifest := writeTemp(t, "resources.json", `{"resources":[{"id":"one","url":"`+server.URL+`/resource","owner":"identity-a","method":"GET"}]}`)

	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "missing resources",
			args: []string{"-u", server.URL, "--active", "--scope", scopePath, "-V", "iac", "--auth-a", a, "--auth-b", b},
			want: "--resources",
		},
		{
			name: "resources without active",
			args: []string{"-u", server.URL, "-V", "iac", "--auth-a", a, "--auth-b", b, "--resources", manifest},
			want: "--active",
		},
		{
			name: "missing auth",
			args: []string{"-u", server.URL, "--active", "--scope", scopePath, "-V", "iac", "--resources", manifest},
			want: "--auth-a",
		},
		{
			name: "resources without iac",
			args: []string{"-u", server.URL, "--active", "--scope", scopePath, "--resources", manifest},
			want: "iac",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runCLI(t, tt.args, idorEnv())
			if got.code != cli.ExitUsage {
				t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
			}
			if !strings.Contains(got.stderr, tt.want) {
				t.Fatalf("stderr = %q, want %q", got.stderr, tt.want)
			}
		})
	}
}

func TestIDORCrossIdentityAccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, _ := r.Cookie("id")
		value := ""
		if cookie != nil {
			value = cookie.Value
		}
		switch r.URL.Path {
		case "/whoami":
			if value == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("welcome"))
		case "/login":
			if value != "" {
				_, _ = w.Write([]byte("already signed in"))
				return
			}
			_, _ = w.Write([]byte("sign in"))
		case "/resource/cross":
			if value == "A_SECRET" {
				_, _ = w.Write([]byte("owner response"))
				return
			}
			if value == "B_SECRET" {
				_, _ = w.Write([]byte("comparison response"))
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case "/resource/shared":
			_, _ = w.Write([]byte("same public response"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	scopePath := writeScope(t, true, true, server.URL)
	a := writeTemp(t, "a.json", idorProfileJSON(server.URL+"/", "identity-a", "A_ID", "A_IDENTITY"))
	b := writeTemp(t, "b.json", idorProfileJSON(server.URL+"/", "identity-b", "B_ID", "B_IDENTITY"))
	manifest := writeTemp(t, "resources.json", `{"resources":[
		{"id":"cross","url":"`+server.URL+`/resource/cross","owner":"identity-a","method":"GET"},
		{"id":"shared","url":"`+server.URL+`/resource/shared","owner":"identity-a","method":"GET"}
	]}`)

	got := runCLI(t, []string{
		"-u", server.URL, "--active", "--scope", scopePath,
		"-V", "iac", "--auth-a", a, "--auth-b", b, "--resources", manifest,
		"--rate", "1000", "--no-color",
	}, idorEnv())
	if got.code != cli.ExitFindings {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stdout, "IDOR comparisons: 2") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	if !strings.Contains(got.stdout, "Authentication: identity-a=authenticated | identity-b=authenticated") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	if !strings.Contains(got.stdout, "cross-identity access suspected") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	if !strings.Contains(got.stdout, "identical responses suggest public or shared access") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	if strings.Contains(got.stdout+got.stderr, "A_SECRET") || strings.Contains(got.stdout+got.stderr, "B_SECRET") {
		t.Fatal("cookie secret leaked")
	}
	if strings.Contains(got.stdout+got.stderr, "owner response") || strings.Contains(got.stdout+got.stderr, "comparison response") {
		t.Fatal("response body leaked")
	}
}

func TestIDORAccessDeniedAndSharedExitClean(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, _ := r.Cookie("id")
		value := ""
		if cookie != nil {
			value = cookie.Value
		}
		switch r.URL.Path {
		case "/whoami":
			if value == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("welcome"))
		case "/login":
			if value != "" {
				_, _ = w.Write([]byte("already signed in"))
				return
			}
			_, _ = w.Write([]byte("sign in"))
		case "/resource/denied":
			if value == "B_SECRET" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte("owner response"))
		case "/resource/shared":
			_, _ = w.Write([]byte("same public response"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	scopePath := writeScope(t, true, true, server.URL)
	a := writeTemp(t, "a.json", idorProfileJSON(server.URL+"/", "identity-a", "A_ID", "A_IDENTITY"))
	b := writeTemp(t, "b.json", idorProfileJSON(server.URL+"/", "identity-b", "B_ID", "B_IDENTITY"))
	manifest := writeTemp(t, "resources.json", `{"resources":[
		{"id":"denied","url":"`+server.URL+`/resource/denied","owner":"identity-a","method":"GET"},
		{"id":"shared","url":"`+server.URL+`/resource/shared","owner":"identity-a","method":"GET"}
	]}`)

	got := runCLI(t, []string{
		"-u", server.URL, "--active", "--scope", scopePath,
		"-V", "iac", "--auth-a", a, "--auth-b", b, "--resources", manifest,
		"--rate", "1000", "--no-color",
	}, idorEnv())
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stdout, "access denied") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	if !strings.Contains(got.stdout, "public or shared") {
		t.Fatalf("stdout = %q", got.stdout)
	}
}

func TestIDORAuthenticationIndeterminateSkipsResources(t *testing.T) {
	var mu sync.Mutex
	resourceRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/whoami", "/login":
			_, _ = w.Write([]byte("same"))
		case "/resource/one":
			mu.Lock()
			resourceRequests++
			mu.Unlock()
			_, _ = w.Write([]byte("unexpected"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	scopePath := writeScope(t, true, true, server.URL)
	profile := func(role, cookieEnv, headerEnv string) string {
		return fmt.Sprintf(`{
			"name": %q,
			"base_url": %q,
			"authenticated_indicator": {"url": %q, "status": 200, "body_contains": "same"},
			"unauthenticated_indicator": {"url": %q, "status": 200, "body_contains": "same"},
			"cookies": [{"name": "id", "secret_env": %q}],
			"headers": [{"name": "X-Identity", "secret_env": %q}]
		}`, role, server.URL+"/", server.URL+"/whoami", server.URL+"/login", cookieEnv, headerEnv)
	}
	a := writeTemp(t, "a.json", profile("identity-a", "A_ID", "A_IDENTITY"))
	b := writeTemp(t, "b.json", profile("identity-b", "B_ID", "B_IDENTITY"))
	manifest := writeTemp(t, "resources.json", `{"resources":[{"id":"one","url":"`+server.URL+`/resource/one","owner":"identity-a","method":"GET"}]}`)

	got := runCLI(t, []string{
		"-u", server.URL, "--active", "--scope", scopePath,
		"-V", "iac", "--auth-a", a, "--auth-b", b, "--resources", manifest,
		"--rate", "1000", "--no-color",
	}, idorEnv())
	if got.code != cli.ExitClean {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stdout, "authentication could not be established") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	if !strings.Contains(got.stdout, "Authentication: identity-a=indeterminate | identity-b=indeterminate") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	mu.Lock()
	defer mu.Unlock()
	if resourceRequests != 0 {
		t.Fatalf("resource requests = %d, want 0", resourceRequests)
	}
}

func TestIDORRejectsOutOfScopeResource(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	scopePath := writeScope(t, true, true, server.URL)
	a := writeTemp(t, "a.json", idorProfileJSON(server.URL+"/", "identity-a", "A_ID", "A_IDENTITY"))
	b := writeTemp(t, "b.json", idorProfileJSON(server.URL+"/", "identity-b", "B_ID", "B_IDENTITY"))
	manifest := writeTemp(t, "resources.json", `{"resources":[{"id":"outside","url":"https://evil.example.test/secret","owner":"identity-a","method":"GET"}]}`)

	got := runCLI(t, []string{
		"-u", server.URL, "--active", "--scope", scopePath,
		"-V", "iac", "--auth-a", a, "--auth-b", b, "--resources", manifest,
	}, idorEnv())
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stdout = %q stderr = %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(got.stderr, "outside the authorized scope") {
		t.Fatalf("stderr = %q", got.stderr)
	}
	if strings.Contains(got.stderr, "evil.example.test") || strings.Contains(got.stderr, "secret") {
		t.Fatalf("resource URL leaked: %q", got.stderr)
	}
}

func TestIDORRejectsOutOfScopeProfile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	scopePath := writeScope(t, true, true, server.URL)
	a := writeTemp(t, "a.json", idorProfileJSON("https://evil.example.test/", "identity-a", "A_ID", "A_IDENTITY"))
	b := writeTemp(t, "b.json", idorProfileJSON(server.URL+"/", "identity-b", "B_ID", "B_IDENTITY"))
	manifest := writeTemp(t, "resources.json", `{"resources":[{"id":"one","url":"`+server.URL+`/resource","owner":"identity-a","method":"GET"}]}`)

	got := runCLI(t, []string{
		"-u", server.URL, "--active", "--scope", scopePath,
		"-V", "iac", "--auth-a", a, "--auth-b", b, "--resources", manifest,
	}, idorEnv())
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "outside the authorized scope") {
		t.Fatalf("stderr = %q", got.stderr)
	}
	if strings.Contains(got.stderr, "evil.example.test") {
		t.Fatalf("profile URL leaked: %q", got.stderr)
	}
}

func TestIDORRejectsUnsupportedMethod(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	scopePath := writeScope(t, true, true, server.URL)
	a := writeTemp(t, "a.json", idorProfileJSON(server.URL+"/", "identity-a", "A_ID", "A_IDENTITY"))
	b := writeTemp(t, "b.json", idorProfileJSON(server.URL+"/", "identity-b", "B_ID", "B_IDENTITY"))
	manifest := writeTemp(t, "resources.json", `{"resources":[{"id":"post","url":"`+server.URL+`/resource","owner":"identity-a","method":"POST"}]}`)

	got := runCLI(t, []string{
		"-u", server.URL, "--active", "--scope", scopePath,
		"-V", "iac", "--auth-a", a, "--auth-b", b, "--resources", manifest,
	}, idorEnv())
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "GET, HEAD, or OPTIONS") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestIDORRejectsMalformedProfileWithoutLeak(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	scopePath := writeScope(t, true, true, server.URL)
	const secret = "SUPER_SECRET_PROFILE_VALUE"
	a := writeTemp(t, "a.json", `{"name":"identity-a","base_url":"`+server.URL+`/","authenticated_indicator":{"url":"`+server.URL+`/whoami","status":200},"unauthenticated_indicator":{"url":"`+server.URL+`/login","status":200},"cookies":[{"name":"id","secret_env":"A_ID","value":"`+secret+`"}]}`)
	b := writeTemp(t, "b.json", idorProfileJSON(server.URL+"/", "identity-b", "B_ID", "B_IDENTITY"))
	manifest := writeTemp(t, "resources.json", `{"resources":[{"id":"one","url":"`+server.URL+`/resource","owner":"identity-a","method":"GET"}]}`)

	got := runCLI(t, []string{
		"-u", server.URL, "--active", "--scope", scopePath,
		"-V", "iac", "--auth-a", a, "--auth-b", b, "--resources", manifest,
	}, idorEnv())
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if strings.Contains(got.stdout+got.stderr, secret) {
		t.Fatal("profile secret leaked")
	}
}

func TestIDORProfilePermissionCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	scopePath := writeScope(t, true, true, server.URL)
	a := filepath.Join(t.TempDir(), "a.json")
	if err := os.WriteFile(a, []byte(idorProfileJSON(server.URL+"/", "identity-a", "A_ID", "A_IDENTITY")), 0o644); err != nil {
		t.Fatal(err)
	}
	b := writeTemp(t, "b.json", idorProfileJSON(server.URL+"/", "identity-b", "B_ID", "B_IDENTITY"))
	manifest := writeTemp(t, "resources.json", `{"resources":[{"id":"one","url":"`+server.URL+`/resource","owner":"identity-a","method":"GET"}]}`)

	got := runCLI(t, []string{
		"-u", server.URL, "--active", "--scope", scopePath,
		"-V", "iac", "--auth-a", a, "--auth-b", b, "--resources", manifest,
	}, idorEnv())
	if got.code != cli.ExitUsage {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "readable by group or others") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}
