package auth

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"

	"github.com/Vishalmani-11/EndEye/internal/core"
)

type secretPair struct {
	name  string
	value string
}

// Credentials is an opaque set of resolved cookie and header values. It never
// renders its contents; use Session to apply them to a request.
type Credentials struct {
	cookies []secretPair
	headers []secretPair
}

// String implements fmt.Stringer without exposing secret values.
func (Credentials) String() string { return "[REDACTED]" }

// GoString implements fmt.GoStringer without exposing secret values.
func (Credentials) GoString() string { return "[REDACTED]" }

// Resolve reads every secret_env reference. Errors name the field index and
// environment variable, never the value. Missing or empty secrets fail closed.
func (p Profile) Resolve(lookupEnv func(string) (string, bool)) (Credentials, error) {
	normalized, err := p.Normalize()
	if err != nil {
		return Credentials{}, err
	}
	if lookupEnv == nil {
		lookupEnv = func(string) (string, bool) { return "", false }
	}
	var credentials Credentials
	for index, ref := range normalized.Cookies {
		value, ok := lookupEnv(ref.SecretEnv)
		if !ok || value == "" {
			return Credentials{}, fmt.Errorf("%w: cookie %d secret_env %q is not set", ErrSecretUnavailable, index+1, ref.SecretEnv)
		}
		if !validCookieValue(value) {
			return Credentials{}, fmt.Errorf("%w: cookie %d value is invalid", ErrInvalidProfile, index+1)
		}
		credentials.cookies = append(credentials.cookies, secretPair{name: ref.Name, value: value})
	}
	for index, ref := range normalized.Headers {
		value, ok := lookupEnv(ref.SecretEnv)
		if !ok || value == "" {
			return Credentials{}, fmt.Errorf("%w: header %d secret_env %q is not set", ErrSecretUnavailable, index+1, ref.SecretEnv)
		}
		if !validHeaderValue(value) {
			return Credentials{}, fmt.Errorf("%w: header %d value is invalid", ErrInvalidProfile, index+1)
		}
		credentials.headers = append(credentials.headers, secretPair{name: ref.Name, value: value})
	}
	return credentials, nil
}

// Session is one fully isolated identity. Each session owns its own header
// set and cookie jar; the matching HTTP client is constructed with that jar.
type Session struct {
	role    Role
	headers http.Header
	jar     http.CookieJar
}

var _ core.Session = (*Session)(nil)

// NewSession builds an isolated session from an already-resolved profile.
func NewSession(role Role, profile Profile, credentials Credentials) (*Session, error) {
	if !role.Valid() {
		return nil, fmt.Errorf("%w: identity role is invalid", ErrInvalidProfile)
	}
	normalized, err := profile.Normalize()
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, errors.New("create auth cookie jar")
	}
	base, err := url.Parse(normalized.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("%w: base_url is invalid", ErrInvalidProfile)
	}
	if len(credentials.cookies) > 0 {
		cookies := make([]*http.Cookie, 0, len(credentials.cookies))
		for _, cookie := range credentials.cookies {
			cookies = append(cookies, &http.Cookie{
				Name:  cookie.name,
				Value: cookie.value,
				Path:  "/",
			})
		}
		jar.SetCookies(base, cookies)
	}
	headers := make(http.Header, len(credentials.headers))
	for _, header := range credentials.headers {
		headers.Set(header.name, header.value)
	}
	return &Session{role: role, headers: headers, jar: jar}, nil
}

// Name implements core.Session. It returns the fixed role, not the profile
// name, so output remains stable and free of user metadata.
func (s *Session) Name() string {
	if s == nil {
		return ""
	}
	return string(s.role)
}

// Apply implements core.Session. It copies the session's configured headers
// onto a fresh request. Cookies are added by the client's private jar.
func (s *Session) Apply(req *http.Request) error {
	if s == nil {
		return errors.New("auth session is nil")
	}
	if req == nil {
		return errors.New("auth request is nil")
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	for name, values := range s.headers {
		req.Header[name] = append([]string(nil), values...)
	}
	return nil
}

// Jar returns this identity's private cookie jar. Callers must not share it
// with another identity.
func (s *Session) Jar() http.CookieJar {
	if s == nil {
		return nil
	}
	return s.jar
}

// String implements fmt.Stringer without exposing credentials.
func (s *Session) String() string {
	if s == nil {
		return "auth session [nil]"
	}
	return "auth session " + string(s.role)
}

// GoString implements fmt.GoStringer without exposing credentials.
func (s *Session) GoString() string { return s.String() }
