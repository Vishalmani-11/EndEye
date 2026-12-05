package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func validProfile(base string) Profile {
	return Profile{
		Name:    "identity-a",
		BaseURL: base,
		AuthenticatedIndicator: Indicator{
			URL:          base + "account",
			Status:       http.StatusOK,
			BodyContains: "welcome",
		},
		UnauthenticatedIndicator: Indicator{
			URL:          base + "login",
			Status:       http.StatusOK,
			BodyContains: "sign in",
		},
	}
}

func testCredentials(cookies map[string]string, headers map[string]string) Credentials {
	var credentials Credentials
	for name, value := range cookies {
		credentials.cookies = append(credentials.cookies, secretPair{name: name, value: value})
	}
	for name, value := range headers {
		credentials.headers = append(credentials.headers, secretPair{name: name, value: value})
	}
	return credentials
}

func TestParseProfile(t *testing.T) {
	profile, err := Parse([]byte(`{
		"name": "identity-a",
		"base_url": "https://app.example.test",
		"authenticated_indicator": {
			"url": "https://app.example.test/account",
			"status": 200,
			"body_contains": "Sign out"
		},
		"unauthenticated_indicator": {
			"url": "https://app.example.test/login",
			"status": 200,
			"body_contains": "Sign in"
		},
		"cookies": [{"name": "session", "secret_env": "ENDEYE_A_SESSION"}],
		"headers": [{"name": "Authorization", "secret_env": "ENDEYE_A_AUTHORIZATION"}]
	}`))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if profile.BaseURL != "https://app.example.test/" {
		t.Fatalf("base_url = %q", profile.BaseURL)
	}
	if profile.AuthenticatedIndicator.URL != "https://app.example.test/account" {
		t.Fatalf("authenticated url = %q", profile.AuthenticatedIndicator.URL)
	}
	if len(profile.Cookies) != 1 || profile.Cookies[0].Name != "session" {
		t.Fatalf("cookies = %+v", profile.Cookies)
	}
}

func TestParseProfileRejectsUnsafeInput(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "empty", body: ``},
		{name: "unknown field", body: `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200},"value":"secret"}`},
		{name: "trailing value", body: `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200}} {}`},
		{name: "missing name", body: `{"base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200}}`},
		{name: "missing base", body: `{"name":"a","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200}}`},
		{name: "base query", body: `{"name":"a","base_url":"https://example.test/?token=x","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200}}`},
		{name: "fragment", body: `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a#x","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200}}`},
		{name: "missing auth indicator", body: `{"name":"a","base_url":"https://example.test","unauthenticated_indicator":{"url":"https://example.test/b","status":200}}`},
		{name: "bad status", body: `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":99},"unauthenticated_indicator":{"url":"https://example.test/b","status":200}}`},
		{name: "duplicate cookie", body: `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200},"cookies":[{"name":"sid","secret_env":"A"},{"name":"sid","secret_env":"B"}]}`},
		{name: "duplicate header", body: `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200},"headers":[{"name":"Authorization","secret_env":"A"},{"name":"authorization","secret_env":"B"}]}`},
		{name: "forbidden header", body: `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200},"headers":[{"name":"Host","secret_env":"A"}]}`},
		{name: "bad env", body: `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200},"cookies":[{"name":"sid","secret_env":"1BAD"}]}`},
		{name: "bad cookie name", body: `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200},"cookies":[{"name":"bad name","secret_env":"A"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse([]byte(tt.body)); err == nil {
				t.Fatal("unsafe profile accepted")
			}
		})
	}
}

func TestLoadFilePermissionCheck(t *testing.T) {
	profile := `{"name":"a","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200}}`
	path := filepath.Join(t.TempDir(), "auth.json")
	if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err != nil {
		t.Fatalf("0600 profile rejected: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("0644 profile error = %v, want ErrInvalidProfile", err)
	}
}

func TestResolveSecrets(t *testing.T) {
	profile := validProfile("https://example.test/")
	profile.Cookies = []SecretRef{{Name: "session", SecretEnv: "A_SESSION"}}
	profile.Headers = []SecretRef{{Name: "Authorization", SecretEnv: "A_AUTH"}}
	env := map[string]string{"A_SESSION": "cookie-value", "A_AUTH": "Bearer token-value"}
	credentials, err := profile.Resolve(func(key string) (string, bool) {
		value, ok := env[key]
		return value, ok
	})
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if len(credentials.cookies) != 1 || credentials.cookies[0].value != "cookie-value" {
		t.Fatalf("cookies = %+v", credentials.cookies)
	}
	if len(credentials.headers) != 1 || credentials.headers[0].value != "Bearer token-value" {
		t.Fatalf("headers = %+v", credentials.headers)
	}
}

func TestResolveMissingSecretDoesNotLeakValue(t *testing.T) {
	const secret = "SUPER_SECRET_VALUE"
	profile := validProfile("https://example.test/")
	profile.Cookies = []SecretRef{{Name: "session", SecretEnv: "A_SESSION"}}
	_, err := profile.Resolve(func(string) (string, bool) {
		return secret, false
	})
	if !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("Resolve() error = %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("secret leaked in error")
	}
}

func TestCredentialsAndSessionRedact(t *testing.T) {
	const secret = "SUPER_SECRET_VALUE"
	credentials := testCredentials(map[string]string{"session": secret}, map[string]string{"Authorization": secret})
	if strings.Contains(credentials.String(), secret) || strings.Contains(credentials.GoString(), secret) {
		t.Fatal("credentials leaked")
	}
	session, err := NewSession(RoleA, validProfile("https://example.test/"), credentials)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(session.String(), secret) || strings.Contains(session.GoString(), secret) {
		t.Fatal("session leaked")
	}
	if session.Name() != "identity-a" {
		t.Fatalf("Name() = %q", session.Name())
	}
}

func TestSessionIsolation(t *testing.T) {
	base := "https://example.test/"
	profile := validProfile(base)
	sessionA, err := NewSession(RoleA, profile, testCredentials(map[string]string{"sid": "A"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	sessionB, err := NewSession(RoleB, profile, testCredentials(map[string]string{"sid": "B"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	reqA, _ := http.NewRequest(http.MethodGet, base, nil)
	reqB, _ := http.NewRequest(http.MethodGet, base, nil)
	if err := sessionA.Apply(reqA); err != nil {
		t.Fatal(err)
	}
	if err := sessionB.Apply(reqB); err != nil {
		t.Fatal(err)
	}
	if got := reqA.Header.Get("Authorization"); got != "" {
		t.Fatalf("unexpected header %q", got)
	}
	baseURL, _ := http.NewRequest(http.MethodGet, base, nil)
	cookiesA := sessionA.Jar().Cookies(baseURL.URL)
	cookiesB := sessionB.Jar().Cookies(baseURL.URL)
	if len(cookiesA) != 1 || cookiesA[0].Value != "A" {
		t.Fatalf("cookies A = %+v", cookiesA)
	}
	if len(cookiesB) != 1 || cookiesB[0].Value != "B" {
		t.Fatalf("cookies B = %+v", cookiesB)
	}
}

func TestSessionApplyCopiesHeaders(t *testing.T) {
	profile := validProfile("https://example.test/")
	session, err := NewSession(RoleA, profile, testCredentials(nil, map[string]string{"Authorization": "Bearer secret"}))
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.test/", nil)
	if err := session.Apply(req); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer secret" {
		t.Fatalf("Authorization = %q", got)
	}
	req.Header.Set("Authorization", "changed")
	req2, _ := http.NewRequest(http.MethodGet, "https://example.test/", nil)
	if err := session.Apply(req2); err != nil {
		t.Fatal(err)
	}
	if got := req2.Header.Get("Authorization"); got != "Bearer secret" {
		t.Fatalf("session header was mutated: %q", got)
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name    string
		signals Signals
		want    State
	}{
		{name: "authenticated", signals: Signals{AuthenticatedMatch: true}, want: StateAuthenticated},
		{name: "unauthenticated", signals: Signals{UnauthenticatedMatch: true}, want: StateUnauthenticated},
		{name: "expired status", signals: Signals{UnauthenticatedMatch: true, AuthenticatedStatus: http.StatusUnauthorized}, want: StateExpired},
		{name: "expired forbidden", signals: Signals{UnauthenticatedMatch: true, AuthenticatedStatus: http.StatusForbidden}, want: StateExpired},
		{name: "expired redirect", signals: Signals{UnauthenticatedMatch: true, RedirectedToUnauthenticated: true}, want: StateExpired},
		{name: "redirect only", signals: Signals{RedirectedToUnauthenticated: true}, want: StateExpired},
		{name: "conflict", signals: Signals{AuthenticatedMatch: true, UnauthenticatedMatch: true}, want: StateIndeterminate},
		{name: "conflict redirect", signals: Signals{AuthenticatedMatch: true, RedirectedToUnauthenticated: true}, want: StateIndeterminate},
		{name: "neither", signals: Signals{}, want: StateIndeterminate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Classify(tt.signals); got != tt.want {
				t.Fatalf("Classify() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEvaluate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("sid")
		authenticated := err == nil && cookie.Value == "good"
		switch r.URL.Path {
		case "/account":
			if authenticated {
				_, _ = w.Write([]byte("welcome"))
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case "/login":
			if authenticated {
				_, _ = w.Write([]byte("already signed in"))
				return
			}
			_, _ = w.Write([]byte("sign in"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	base := server.URL + "/"
	profile := validProfile(base)

	tests := []struct {
		name    string
		cookies map[string]string
		want    State
	}{
		{name: "authenticated", cookies: map[string]string{"sid": "good"}, want: StateAuthenticated},
		{name: "expired", cookies: map[string]string{"sid": "bad"}, want: StateExpired},
		{name: "missing cookie", cookies: nil, want: StateExpired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session, err := NewSession(RoleA, profile, testCredentials(tt.cookies, nil))
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Jar: session.Jar()}
			state, err := Evaluate(context.Background(), client, session, profile, 1024)
			if err != nil {
				t.Fatalf("Evaluate() error = %v", err)
			}
			if state != tt.want {
				t.Fatalf("Evaluate() = %q, want %q", state, tt.want)
			}
		})
	}
}

func TestEvaluateUnauthenticatedAndConflicting(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/account":
			_, _ = w.Write([]byte("sign in"))
		case "/login":
			_, _ = w.Write([]byte("sign in"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	base := server.URL + "/"
	profile := validProfile(base)
	profile.AuthenticatedIndicator.BodyContains = "sign in"
	session, err := NewSession(RoleA, profile, testCredentials(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: session.Jar()}
	state, err := Evaluate(context.Background(), client, session, profile, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if state != StateIndeterminate {
		t.Fatalf("conflicting indicators = %q, want indeterminate", state)
	}

	profile.AuthenticatedIndicator.BodyContains = "welcome"
	state, err = Evaluate(context.Background(), client, session, profile, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if state != StateUnauthenticated {
		t.Fatalf("unauthenticated = %q, want unauthenticated", state)
	}
}

type failingClient struct{}

func (failingClient) Do(*http.Request) (*http.Response, error) {
	return nil, errors.New("failure for https://example.test/?token=SUPER_SECRET")
}

func TestProbeSanitizesFailure(t *testing.T) {
	profile := validProfile("https://example.test/")
	session, err := NewSession(RoleA, profile, testCredentials(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Probe(context.Background(), failingClient{}, session, profile.AuthenticatedIndicator, 1024)
	if !errors.Is(err, ErrProbeFailed) {
		t.Fatalf("Probe() error = %v", err)
	}
	if strings.Contains(err.Error(), "SUPER_SECRET") {
		t.Fatal("probe failure leaked detail")
	}
}
