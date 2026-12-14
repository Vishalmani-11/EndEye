// Package observation defines bounded, already-fetched response and script
// metadata handed from the crawler to passive analyzers. It is deliberately a
// data-only package: it performs no network I/O and never stores cookie values.
package observation

import (
	"crypto/tls"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

// Cookie is the non-secret portion of a Set-Cookie observation. Values are
// intentionally absent so analyzers cannot accidentally retain session
// material.
type Cookie struct {
	Name     string
	SameSite string
	Secure   bool
	HttpOnly bool
}

// Response is one response body already retrieved by the crawler. Body is
// bounded by the crawler; Truncated records whether the original body was
// larger than the retained analysis window.
type Response struct {
	URL                           string
	Method                        endpoint.Method
	StatusCode                    int
	ContentType                   string
	Body                          []byte
	Truncated                     bool
	Location                      string
	ContentSecurityPolicy         string
	XFrameOptions                 string
	AccessControlAllowOrigin      string
	XContentTypeOptions           string
	StrictTransportSecurity       string
	AccessControlAllowCredentials string
	Server                        string
	XPoweredBy                    string
	TLS                           *TLSState
	Cookies                       []Cookie
	AuthContext                   endpoint.AuthContext
	DiscoveredAt                  time.Time
}

// TLSState is the small, non-secret portion of the already-negotiated TLS
// connection that passive analyzers may inspect. Certificate material itself
// is not retained.
type TLSState struct {
	Version             uint16
	CertificateNotAfter time.Time
	CertificatePresent  bool
}

// TLSStateFromConnection copies only the negotiated version and leaf
// certificate expiry from an existing connection. It never opens a connection
// and never retains certificates, keys, or session material.
func TLSStateFromConnection(state *tls.ConnectionState) *TLSState {
	if state == nil {
		return nil
	}
	out := &TLSState{Version: state.Version}
	if len(state.PeerCertificates) > 0 && state.PeerCertificates[0] != nil {
		out.CertificateNotAfter = state.PeerCertificates[0].NotAfter.UTC()
		out.CertificatePresent = true
	}
	return out
}

// Script is a static JavaScript source. Inline scripts carry their source in
// Source; external scripts carry the fetched URL and their source in Source.
// SourceURL identifies the page on which an inline or external reference was
// discovered.
type Script struct {
	URL        string
	SourceURL  string
	Inline     bool
	Source     string
	Truncated  bool
	Discovered time.Time
}

// CloneResponse deep-copies a response so analyzers cannot mutate the crawl
// capture or retain a slice into it.
func CloneResponse(r Response) Response {
	clone := r
	clone.Body = append([]byte(nil), r.Body...)
	clone.Cookies = append([]Cookie(nil), r.Cookies...)
	if r.TLS != nil {
		tlsState := *r.TLS
		clone.TLS = &tlsState
	}
	return clone
}

// CloneResponses deep-copies a response slice.
func CloneResponses(in []Response) []Response {
	if in == nil {
		return nil
	}
	out := make([]Response, len(in))
	for i := range in {
		out[i] = CloneResponse(in[i])
	}
	return out
}

// CloneScripts copies script sources.
func CloneScripts(in []Script) []Script {
	if in == nil {
		return nil
	}
	out := make([]Script, len(in))
	copy(out, in)
	return out
}
