package crawler

import (
	"context"
	"fmt"
	"net/http"

	"github.com/Vishalmani-11/EndEye/internal/redact"
)

// RedirectProbe is the metadata-only result of an opted-in redirect check.
// It is returned only by Client.DoRedirectProbe. The default Do path never
// creates one.
type RedirectProbe struct {
	// Observed reports that the initial request returned a followable 301,
	// 302, 303, 307, or 308 with a Location, and that the redirect was not
	// followed. When false, the other fields are zero.
	Observed bool

	// StatusCode is the 3xx status returned by the in-scope server.
	StatusCode int

	// SourceURL is the in-scope URL that returned the 3xx, reduced with
	// redact.URLPath so query and fragment values are gone.
	SourceURL string

	// DestinationOrigin is redact.URLOrigin(destination): scheme://host[:port]
	// only. This is the only destination form allowed in evidence, logs, or
	// reports.
	DestinationOrigin string

	// InScope reports whether the destination passed scope.CheckURL. It is the
	// existing URL-scope policy only, not an SSRF address clearance; the probe
	// never resolves or dials the destination.
	InScope bool

	// destination is the canonical absolute redirect target. It may contain
	// query secrets; it is intentionally unexported so it cannot be copied
	// into a report by accident.
	destination string
}

// LocationForMatching returns the full canonical destination for in-memory
// parameter correlation only. It may contain query secrets. Never log, persist,
// or copy the returned value into evidence; use DestinationOrigin for evidence.
func (p RedirectProbe) LocationForMatching() string { return p.destination }

// String implements fmt.Stringer without the transient destination or the
// source path, so ordinary %v/%+v logging cannot leak either.
func (p RedirectProbe) String() string {
	return fmt.Sprintf("redirect probe observed=%t status=%d origin=%s in_scope=%t",
		p.Observed, p.StatusCode, p.DestinationOrigin, p.InScope)
}

// redirectProbeState is the per-request redirect observation state. It is
// attached to a request context only by DoRedirectProbe.
type redirectProbeState struct {
	observed    bool
	statusCode  int
	sourceURL   string
	destination string
	inScope     bool
}

type redirectProbeKey struct{}

func redirectProbeStateFrom(ctx context.Context) *redirectProbeState {
	if ctx == nil {
		return nil
	}
	state, _ := ctx.Value(redirectProbeKey{}).(*redirectProbeState)
	return state
}

// DoRedirectProbe performs req under the same method, body, scope, SSRF,
// rate-limit, and timeout policy as Do. If the initial in-scope request
// returns a followable redirect, it captures the 3xx status and destination in
// a RedirectProbe and does not follow it, whether the destination is in scope
// or out of scope. The destination is never contacted. If no followable
// redirect is returned, Observed is false.
func (c *Client) DoRedirectProbe(req *http.Request) (RedirectProbe, error) {
	state := &redirectProbeState{}
	if req == nil || req.URL == nil {
		return RedirectProbe{}, ErrInvalidRequest
	}
	req = req.WithContext(context.WithValue(req.Context(), redirectProbeKey{}, state))
	resp, err := c.do(req, state)
	if err != nil {
		return RedirectProbe{}, err
	}
	if resp == nil {
		return RedirectProbe{}, ErrRequestFailed
	}
	defer resp.Body.Close()

	if !state.observed {
		return RedirectProbe{Observed: false}, nil
	}
	if state.statusCode < 300 || state.statusCode > 399 {
		return RedirectProbe{}, ErrRequestFailed
	}
	origin := redact.URLOrigin(state.destination)
	if origin == "[invalid-url]" {
		return RedirectProbe{}, ErrRequestFailed
	}
	return RedirectProbe{
		Observed:          true,
		StatusCode:        state.statusCode,
		SourceURL:         redact.URLPath(state.sourceURL),
		DestinationOrigin: origin,
		InScope:           state.inScope,
		destination:       state.destination,
	}, nil
}
