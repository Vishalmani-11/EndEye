package auth

import "testing"

func FuzzParseProfile(f *testing.F) {
	f.Add([]byte(`{"name":"identity-a","base_url":"https://app.example.test","authenticated_indicator":{"url":"https://app.example.test/account","status":200,"body_contains":"Sign out"},"unauthenticated_indicator":{"url":"https://app.example.test/login","status":200,"body_contains":"Sign in"}}`))
	f.Add([]byte(`{"name":"x","base_url":"https://example.test","authenticated_indicator":{"url":"https://example.test/a","status":200},"unauthenticated_indicator":{"url":"https://example.test/b","status":200},"cookies":[{"name":"sid","secret_env":"SID"}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"name":"x"} trailing`))
	f.Fuzz(func(t *testing.T, data []byte) {
		profile, err := Parse(data)
		if err != nil {
			return
		}
		if err := profile.Validate(); err != nil {
			t.Fatalf("Parse returned an invalid profile: %v", err)
		}
		_, _ = profile.Resolve(func(string) (string, bool) { return "fuzz-value", true })
	})
}

func FuzzClassifyAuthentication(f *testing.F) {
	f.Add(false, false, 0, false)
	f.Add(true, false, 200, false)
	f.Add(false, true, 401, false)
	f.Add(false, true, 200, true)
	f.Add(true, true, 200, false)
	f.Fuzz(func(t *testing.T, authenticatedMatch, unauthenticatedMatch bool, authenticatedStatus int, redirected bool) {
		state := Classify(Signals{
			AuthenticatedMatch:          authenticatedMatch,
			UnauthenticatedMatch:        unauthenticatedMatch,
			AuthenticatedStatus:         authenticatedStatus,
			RedirectedToUnauthenticated: redirected,
		})
		if !state.Valid() {
			t.Fatalf("Classify returned invalid state %q", state)
		}
	})
}
