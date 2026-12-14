package cli

import (
	"net/http"
	"sync"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

// capturedResponse is the small, non-secret response metadata that passive
// modules may inspect. It is captured from the already-established response;
// no extra request or TLS handshake is made.
type capturedResponse struct {
	xContentTypeOptions           string
	strictTransportSecurity       string
	accessControlAllowCredentials string
	server                        string
	xPoweredBy                    string
	tls                           *observation.TLSState
}

// capturingClient wraps the single hardened crawler client so the composition
// root can attach response metadata to the crawler's already-fetched
// observations. Every request still goes through the wrapped client and its
// scope, SSRF, rate-limit, timeout, and budget checks.
type capturingClient struct {
	inner     core.HTTPClient
	mu        sync.Mutex
	responses map[string]capturedResponse
}

func newCapturingClient(inner core.HTTPClient) *capturingClient {
	return &capturingClient{
		inner:     inner,
		responses: make(map[string]capturedResponse),
	}
}

// Do delegates to the hardened client, then records only allowlisted response
// metadata for the final response URL. It never reads or stores the body.
func (c *capturingClient) Do(req *http.Request) (*http.Response, error) {
	resp, err := c.inner.Do(req)
	if resp == nil {
		return resp, err
	}
	rawURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		rawURL = resp.Request.URL.String()
	} else if req != nil && req.URL != nil {
		rawURL = req.URL.String()
	}
	key := normalizeCaptureURL(rawURL)
	if key == "" {
		return resp, err
	}
	meta := capturedResponse{
		xContentTypeOptions:           resp.Header.Get("X-Content-Type-Options"),
		strictTransportSecurity:       resp.Header.Get("Strict-Transport-Security"),
		accessControlAllowCredentials: resp.Header.Get("Access-Control-Allow-Credentials"),
		server:                        resp.Header.Get("Server"),
		xPoweredBy:                    resp.Header.Get("X-Powered-By"),
		tls:                           observation.TLSStateFromConnection(resp.TLS),
	}
	c.mu.Lock()
	c.responses[key] = meta
	c.mu.Unlock()
	return resp, err
}

// Enrich returns a copy of observations with captured metadata attached. It
// performs no I/O. Observations without a captured response are returned
// unchanged, so injected crawl results keep working.
func (c *capturingClient) Enrich(observations []observation.Response) []observation.Response {
	if c == nil || len(observations) == 0 {
		return observations
	}
	out := make([]observation.Response, len(observations))
	copy(out, observations)

	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range out {
		meta, ok := c.responses[normalizeCaptureURL(out[i].URL)]
		if !ok {
			continue
		}
		out[i].XContentTypeOptions = meta.xContentTypeOptions
		out[i].StrictTransportSecurity = meta.strictTransportSecurity
		out[i].AccessControlAllowCredentials = meta.accessControlAllowCredentials
		out[i].Server = meta.server
		out[i].XPoweredBy = meta.xPoweredBy
		if meta.tls != nil {
			tlsState := *meta.tls
			out[i].TLS = &tlsState
		} else {
			out[i].TLS = nil
		}
	}
	return out
}

// normalizeCaptureURL supplies one stable key for the crawler's normalized
// observation URL and the response's final request URL.
func normalizeCaptureURL(raw string) string {
	if raw == "" {
		return ""
	}
	normalized, err := endpoint.NormalizeURL(raw)
	if err != nil {
		return raw
	}
	return normalized
}
