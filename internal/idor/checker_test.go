package idor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"endeye/internal/auth"
	"endeye/internal/endpoint"
	"endeye/internal/scope"
)

type noopLimiter struct{}

func (noopLimiter) Wait(context.Context) error { return nil }

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

var idorTime = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

type requestRecord struct {
	path     string
	cookie   string
	identity string
}

type requestRecorder struct {
	mu      sync.Mutex
	records []requestRecord
}

func (r *requestRecorder) add(path, cookie, identity string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, requestRecord{path: path, cookie: cookie, identity: identity})
}

func (r *requestRecorder) all() []requestRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]requestRecord(nil), r.records...)
}

func TestCompareClassificationsAndIsolation(t *testing.T) {
	recorder := &requestRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, _ := r.Cookie("id")
		value := ""
		if cookie != nil {
			value = cookie.Value
		}
		recorder.add(r.URL.Path, value, r.Header.Get("X-Identity"))
		switch r.URL.Path {
		case "/whoami":
			switch value {
			case "A_SECRET":
				_, _ = w.Write([]byte("welcome A"))
			case "B_SECRET":
				_, _ = w.Write([]byte("welcome B"))
			default:
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}
		case "/login":
			if value != "" {
				_, _ = w.Write([]byte("already signed in"))
				return
			}
			_, _ = w.Write([]byte("sign in"))
		case "/resource/cross":
			switch value {
			case "A_SECRET":
				_, _ = w.Write([]byte("owner secret"))
			case "B_SECRET":
				_, _ = w.Write([]byte("comparison secret"))
			default:
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}
		case "/resource/denied":
			switch value {
			case "A_SECRET":
				_, _ = w.Write([]byte("owner secret"))
			case "B_SECRET":
				http.Error(w, "forbidden", http.StatusForbidden)
			default:
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}
		case "/resource/shared":
			if value == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("same"))
		case "/resource/notfound":
			switch value {
			case "A_SECRET":
				_, _ = w.Write([]byte("owner secret"))
			case "B_SECRET":
				http.NotFound(w, r)
			default:
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}
		case "/resource/head":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	base := server.URL + "/"
	sessionA, profileA := testSession(t, auth.RoleA, base, "A_SECRET", "A")
	sessionB, profileB := testSession(t, auth.RoleB, base, "B_SECRET", "B")
	manager := testLabScope(t, server.URL)
	checker := newTestChecker(t, manager, profileA, profileB, sessionA, sessionB)

	manifest := Manifest{Resources: []Resource{
		{ID: "cross", URL: base + "resource/cross", Owner: OwnerA, Method: endpoint.MethodGET},
		{ID: "denied", URL: base + "resource/denied", Owner: OwnerA, Method: endpoint.MethodGET},
		{ID: "shared", URL: base + "resource/shared", Owner: OwnerA, Method: endpoint.MethodGET},
		{ID: "notfound", URL: base + "resource/notfound", Owner: OwnerA, Method: endpoint.MethodGET},
		{ID: "head", URL: base + "resource/head", Owner: OwnerA, Method: endpoint.MethodHEAD},
	}}
	found, summary, err := checker.Compare(context.Background(), manifest)
	if err != nil {
		t.Fatalf("Compare() error = %v", err)
	}
	if summary.Comparisons != len(manifest.Resources) {
		t.Fatalf("comparisons = %d", summary.Comparisons)
	}
	if summary.States[auth.RoleA] != auth.StateAuthenticated || summary.States[auth.RoleB] != auth.StateAuthenticated {
		t.Fatalf("states = %+v", summary.States)
	}
	want := map[string]Classification{
		"/resource/cross":    ClassificationCrossIdentityAccessSuspected,
		"/resource/denied":   ClassificationAccessDenied,
		"/resource/shared":   ClassificationPublicResourceOrSharedAccess,
		"/resource/notfound": ClassificationOwnerAccessObserved,
		"/resource/head":     ClassificationInconclusive,
	}
	if len(found) != len(want) {
		t.Fatalf("findings = %d", len(found))
	}
	for _, finding := range found {
		parsed, err := url.Parse(finding.URL)
		if err != nil {
			t.Fatal(err)
		}
		classification := Classification(finding.Evidence.Details["classification"])
		if want[parsed.Path] != classification {
			t.Fatalf("%s classification = %q, want %q", parsed.Path, classification, want[parsed.Path])
		}
		if finding.Status == "validated" || finding.Validated {
			t.Fatalf("IDOR finding was marked validated: %+v", finding)
		}
	}
	encoded, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"A_SECRET", "B_SECRET", "owner secret", "comparison secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("finding output leaked %q", secret)
		}
	}

	resourceRequests := 0
	for _, record := range recorder.all() {
		if !strings.HasPrefix(record.path, "/resource/") {
			continue
		}
		resourceRequests++
		switch record.cookie {
		case "A_SECRET":
			if record.identity != "A" {
				t.Fatalf("%s identity = %q for A cookie", record.path, record.identity)
			}
		case "B_SECRET":
			if record.identity != "B" {
				t.Fatalf("%s identity = %q for B cookie", record.path, record.identity)
			}
		default:
			t.Fatalf("%s unexpected cookie %q", record.path, record.cookie)
		}
	}
	if resourceRequests != len(manifest.Resources)*2 {
		t.Fatalf("resource requests = %d, want %d", resourceRequests, len(manifest.Resources)*2)
	}
}

func TestCompareAuthenticationIndeterminateSkipsResources(t *testing.T) {
	var resourceRequests int
	var mu sync.Mutex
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

	base := server.URL + "/"
	profile := auth.Profile{
		Name:    "identity-a",
		BaseURL: base,
		AuthenticatedIndicator: auth.Indicator{
			URL:          base + "whoami",
			Status:       http.StatusOK,
			BodyContains: "same",
		},
		UnauthenticatedIndicator: auth.Indicator{
			URL:          base + "login",
			Status:       http.StatusOK,
			BodyContains: "same",
		},
		Cookies: []auth.SecretRef{{Name: "id", SecretEnv: "ID"}},
	}
	credentials, err := profile.Resolve(func(string) (string, bool) { return "A_SECRET", true })
	if err != nil {
		t.Fatal(err)
	}
	sessionA, err := auth.NewSession(auth.RoleA, profile, credentials)
	if err != nil {
		t.Fatal(err)
	}
	sessionB, err := auth.NewSession(auth.RoleB, profile, credentials)
	if err != nil {
		t.Fatal(err)
	}
	manager := testLabScope(t, server.URL)
	checker := newTestChecker(t, manager, profile, profile, sessionA, sessionB)
	manifest := Manifest{Resources: []Resource{{ID: "one", URL: base + "resource/one", Owner: OwnerA, Method: endpoint.MethodGET}}}
	found, summary, err := checker.Compare(context.Background(), manifest)
	if err != nil {
		t.Fatal(err)
	}
	if summary.States[auth.RoleA] != auth.StateIndeterminate || summary.States[auth.RoleB] != auth.StateIndeterminate {
		t.Fatalf("states = %+v", summary.States)
	}
	if len(found) != 1 || found[0].Evidence.Details["classification"] != string(ClassificationAuthenticationIndeterminate) {
		t.Fatalf("findings = %+v", found)
	}
	mu.Lock()
	defer mu.Unlock()
	if resourceRequests != 0 {
		t.Fatalf("resource requests = %d, want 0", resourceRequests)
	}
}

func TestCompareRejectsOutOfScopeManifest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	base := server.URL + "/"
	sessionA, profileA := testSession(t, auth.RoleA, base, "A_SECRET", "A")
	sessionB, profileB := testSession(t, auth.RoleB, base, "B_SECRET", "B")
	manager := testLabScope(t, server.URL)
	checker := newTestChecker(t, manager, profileA, profileB, sessionA, sessionB)
	manifest := Manifest{Resources: []Resource{{
		ID:     "outside",
		URL:    "https://evil.example.test/secret",
		Owner:  OwnerA,
		Method: endpoint.MethodGET,
	}}}
	_, _, err := checker.Compare(context.Background(), manifest)
	if !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("Compare() error = %v, want ErrInvalidManifest", err)
	}
}

func TestNewCheckerValidation(t *testing.T) {
	manager := testLabScope(t, "https://app.example.test")
	profile := auth.Profile{
		Name:                     "a",
		BaseURL:                  "https://app.example.test/",
		AuthenticatedIndicator:   auth.Indicator{URL: "https://app.example.test/a", Status: 200},
		UnauthenticatedIndicator: auth.Indicator{URL: "https://app.example.test/b", Status: 200},
	}
	credentials, err := profile.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	session, err := auth.NewSession(auth.RoleA, profile, credentials)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		opts Options
	}{
		{name: "nil scope", opts: Options{}},
		{name: "missing profile", opts: Options{Scope: manager, Sessions: map[auth.Role]*auth.Session{auth.RoleA: session}}},
		{name: "missing session", opts: Options{Scope: manager, Profiles: map[auth.Role]auth.Profile{auth.RoleA: profile}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewChecker(tt.opts); err == nil {
				t.Fatal("invalid checker accepted")
			}
		})
	}
}

func testSession(t *testing.T, role auth.Role, base, cookie, identity string) (*auth.Session, auth.Profile) {
	t.Helper()
	profile := auth.Profile{
		Name:    string(role),
		BaseURL: base,
		AuthenticatedIndicator: auth.Indicator{
			URL:          base + "whoami",
			Status:       http.StatusOK,
			BodyContains: "welcome",
		},
		UnauthenticatedIndicator: auth.Indicator{
			URL:          base + "login",
			Status:       http.StatusOK,
			BodyContains: "sign in",
		},
		Cookies: []auth.SecretRef{{Name: "id", SecretEnv: "ID"}},
		Headers: []auth.SecretRef{{Name: "X-Identity", SecretEnv: "IDENTITY"}},
	}
	credentials, err := profile.Resolve(func(key string) (string, bool) {
		switch key {
		case "ID":
			return cookie, true
		case "IDENTITY":
			return identity, true
		default:
			return "", false
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := auth.NewSession(role, profile, credentials)
	if err != nil {
		t.Fatal(err)
	}
	return session, profile
}

func testLabScope(t *testing.T, target string) *scope.Manager {
	t.Helper()
	profile := scope.Profile{
		Name:                   "idor-test",
		Authorized:             true,
		AuthorizationReference: "ENG-TEST",
		AllowActive:            true,
		LabMode:                true,
		Targets:                []string{target},
	}
	manager, err := scope.NewManager(profile, target, false)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	return manager
}

func newTestChecker(t *testing.T, manager *scope.Manager, profileA, profileB auth.Profile, sessionA, sessionB *auth.Session) *Checker {
	t.Helper()
	checker, err := NewChecker(Options{
		Scope: manager,
		Profiles: map[auth.Role]auth.Profile{
			auth.RoleA: profileA,
			auth.RoleB: profileB,
		},
		Sessions: map[auth.Role]*auth.Session{
			auth.RoleA: sessionA,
			auth.RoleB: sessionB,
		},
		Timeout:      2 * time.Second,
		MaxRedirects: 5,
		UserAgent:    "EndEye-test",
		Limiter:      noopLimiter{},
		MaxBodyBytes: 1024,
		Clock:        fixedClock{now: idorTime},
	})
	if err != nil {
		t.Fatalf("NewChecker() error = %v", err)
	}
	t.Cleanup(checker.Close)
	return checker
}
