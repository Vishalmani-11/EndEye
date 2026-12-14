package crawler

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

var (
	// ErrMethodNotAllowed means the request method is not GET, HEAD, or OPTIONS.
	ErrMethodNotAllowed = errors.New("HTTP method is not permitted")
	// ErrRequestBodyNotAllowed means a request attempted to send a body.
	ErrRequestBodyNotAllowed = errors.New("request body is not permitted")
	// ErrInvalidRequest means the request is nil or malformed.
	ErrInvalidRequest = errors.New("invalid HTTP request")
	// ErrTooManyRedirects means the redirect chain exceeded the configured cap.
	ErrTooManyRedirects = errors.New("too many redirects")
	// ErrBlockedRedirect means a redirect target failed the scope check.
	ErrBlockedRedirect = errors.New("redirect is outside the authorized scope")
	// ErrResolutionFailed means the target hostname could not be resolved.
	ErrResolutionFailed = errors.New("target DNS resolution failed")
	// ErrDialFailed means no validated target address accepted a connection.
	ErrDialFailed = errors.New("target connection failed")
	// ErrRequestFailed is the sanitized transport failure. It deliberately
	// carries no URL, headers, or response detail because Go's *url.Error
	// includes the full request URL, including query secrets.
	ErrRequestFailed = errors.New("HTTP request failed")
)

// Resolver is the DNS dependency used for dial-time address validation.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Limiter is the request-pacing dependency.
type Limiter interface {
	Wait(ctx context.Context) error
}

// ClientOptions configures the scope-enforcing HTTP client.
type ClientOptions struct {
	Scope         core.Scope
	Timeout       time.Duration
	RatePerSecond float64
	MaxRedirects  int
	UserAgent     string
	Proxy         *url.URL
	Resolver      Resolver
	Limiter       Limiter
	// Jar optionally stores cookies for one identity. Each authenticated
	// identity must use a distinct jar; nil means no cookie storage.
	Jar http.CookieJar
	// TLSConfig is intended for tests that use private test certificates.
	// InsecureSkipVerify is rejected.
	TLSConfig *tls.Config
}

// Client is the only HTTP client used by EndEye. It enforces the method
// allowlist, scope on every request and redirect, dial-time SSRF checks, and
// request pacing.
type Client struct {
	scope        core.Scope
	client       *http.Client
	transport    *http.Transport
	dialer       *net.Dialer
	resolver     Resolver
	limiter      Limiter
	maxRedirects int
	userAgent    string
	proxy        *url.URL
}

// NewClient builds a client. It performs no network I/O.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Scope == nil {
		return nil, errors.New("HTTP client requires a scope")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ratePerSecond := opts.RatePerSecond
	if ratePerSecond <= 0 {
		ratePerSecond = 5
	}
	maxRedirects := opts.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = 10
	}
	userAgent := opts.UserAgent
	if userAgent == "" {
		userAgent = "EndEye"
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	limiter := opts.Limiter
	if limiter == nil {
		limiter = rate.NewLimiter(rate.Limit(ratePerSecond), 1)
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.TLSConfig != nil {
		tlsConfig = opts.TLSConfig.Clone()
		if tlsConfig.InsecureSkipVerify {
			return nil, errors.New("TLS certificate verification must not be disabled")
		}
		if tlsConfig.MinVersion == 0 {
			tlsConfig.MinVersion = tls.VersionTLS12
		}
	}

	var proxy *url.URL
	if opts.Proxy != nil {
		if opts.Proxy.User != nil {
			return nil, errors.New("proxy credentials are not permitted")
		}
		scheme := strings.ToLower(opts.Proxy.Scheme)
		if (scheme != "http" && scheme != "https") || opts.Proxy.Hostname() == "" {
			return nil, errors.New("proxy URL is invalid")
		}
		if (opts.Proxy.Path != "" && opts.Proxy.Path != "/") || opts.Proxy.RawQuery != "" || opts.Proxy.Fragment != "" || opts.Proxy.Opaque != "" {
			return nil, errors.New("proxy URL is invalid")
		}
		if port := opts.Proxy.Port(); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return nil, errors.New("proxy URL is invalid")
			}
		}
		clone := *opts.Proxy
		proxy = &clone
	}

	c := &Client{
		scope:        opts.Scope,
		dialer:       &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second},
		resolver:     resolver,
		limiter:      limiter,
		maxRedirects: maxRedirects,
		userAgent:    userAgent,
		proxy:        proxy,
	}
	var proxyFunc func(*http.Request) (*url.URL, error)
	if proxy != nil {
		proxyFunc = http.ProxyURL(proxy)
	}
	c.transport = &http.Transport{
		Proxy:                 proxyFunc,
		DialContext:           c.dialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ExpectContinueTimeout: time.Second,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       tlsConfig,
	}
	c.client = &http.Client{
		Transport:     c.transport,
		Timeout:       timeout,
		Jar:           opts.Jar,
		CheckRedirect: c.checkRedirect,
	}
	return c, nil
}

// Do enforces method, body, and scope policy before sending a request. The
// scope is checked again on every redirect hop by checkRedirect.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	return c.do(req, nil)
}

func (c *Client) do(req *http.Request, _ *redirectProbeState) (*http.Response, error) {
	if c == nil || c.client == nil || c.scope == nil {
		return nil, ErrInvalidRequest
	}
	if req == nil || req.URL == nil {
		return nil, ErrInvalidRequest
	}
	if err := c.validateRequest(req); err != nil {
		return nil, err
	}
	if err := c.scope.CheckURL(req.URL.String()); err != nil {
		return nil, err
	}
	if c.proxy != nil {
		// A proxy resolves hostnames itself, so dial-time checks only see the
		// proxy address. Resolve and validate the target here as well. This is
		// best-effort against rebinding because the proxy resolves again.
		if err := c.validateTargetResolution(req.Context(), req.URL); err != nil {
			return nil, err
		}
	}
	if err := c.wait(req.Context()); err != nil {
		return nil, err
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, sanitizeRequestError(err)
	}
	return resp, nil
}

// CloseIdleConnections releases pooled connections.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > c.maxRedirects {
		return ErrTooManyRedirects
	}
	if req == nil || req.URL == nil {
		return ErrInvalidRequest
	}
	if err := c.validateRequest(req); err != nil {
		return err
	}
	if state := redirectProbeStateFrom(req.Context()); state != nil {
		if req.Response == nil || req.Response.Request == nil ||
			req.Response.Request.URL == nil {
			return ErrInvalidRequest
		}
		state.observed = true
		state.statusCode = req.Response.StatusCode
		state.sourceURL = req.Response.Request.URL.String()
		state.destination = req.URL.String()
		state.inScope = c.scope.CheckURL(req.URL.String()) == nil
		return http.ErrUseLastResponse
	}
	if err := c.scope.CheckURL(req.URL.String()); err != nil {
		return fmt.Errorf("%w: %w", ErrBlockedRedirect, err)
	}
	if c.proxy != nil {
		if err := c.validateTargetResolution(req.Context(), req.URL); err != nil {
			return fmt.Errorf("%w: %w", ErrBlockedRedirect, err)
		}
	}
	return c.wait(req.Context())
}

// validateRequest enforces the hard method/body rules and canonicalizes the
// URL so the exact URL that was scope-checked is the URL that is sent.
func (c *Client) validateRequest(req *http.Request) error {
	if !endpoint.Method(req.Method).Requestable() {
		return ErrMethodNotAllowed
	}
	if req.Body != nil && req.Body != http.NoBody {
		return ErrRequestBodyNotAllowed
	}
	if req.ContentLength > 0 {
		return ErrRequestBodyNotAllowed
	}
	if req.URL.User != nil {
		return endpoint.ErrInvalidURL
	}
	normalized, err := endpoint.NormalizeURL(req.URL.String())
	if err != nil {
		return err
	}
	parsed, err := url.Parse(normalized)
	if err != nil {
		return endpoint.ErrInvalidURL
	}
	req.URL = parsed
	// A Host override would change the virtual host while the connection
	// still targets the scoped URL. Reject it rather than guess.
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		return ErrInvalidRequest
	}
	return nil
}

func (c *Client) wait(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.limiter == nil {
		return nil
	}
	return c.limiter.Wait(ctx)
}

func (c *Client) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return nil, ErrDialFailed
	}
	// The proxy is explicit operator infrastructure, not a target-controlled
	// destination. It is commonly a local Burp/mitmproxy listener, so it is
	// exempt from target SSRF address policy. Target URLs and redirects are
	// still scope-checked and, in proxy mode, preflight-resolved and validated.
	if c.isProxyDial(host, port) {
		return c.dialer.DialContext(ctx, network, addr)
	}
	addrs, err := c.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	// Fail closed if any resolved address is blocked. This prevents a DNS
	// response mixing public and internal addresses from being used.
	for _, addr := range addrs {
		if err := c.scope.ValidateAddr(addr); err != nil {
			return nil, err
		}
	}
	for _, addr := range addrs {
		conn, err := c.dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
	}
	return nil, ErrDialFailed
}

func (c *Client) isProxyDial(host, port string) bool {
	if c.proxy == nil {
		return false
	}
	proxyHost := strings.TrimSuffix(c.proxy.Hostname(), ".")
	proxyPort := c.proxy.Port()
	if proxyPort == "" {
		if strings.EqualFold(c.proxy.Scheme, "https") {
			proxyPort = "443"
		} else {
			proxyPort = "80"
		}
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), proxyHost) && port == proxyPort
}

func (c *Client) validateTargetResolution(ctx context.Context, u *url.URL) error {
	host := strings.TrimSuffix(u.Hostname(), ".")
	if host == "" {
		return endpoint.ErrInvalidURL
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	addrs, err := c.resolve(ctx, host)
	if err != nil {
		return err
	}
	for _, addr := range addrs {
		if err := c.scope.ValidateAddr(addr); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(host, ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	addrs, err := c.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil, ErrResolutionFailed
	}
	out := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for _, addr := range addrs {
		if !addr.IsValid() || addr.Zone() != "" {
			return nil, ErrResolutionFailed
		}
		addr = addr.Unmap()
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	if len(out) == 0 {
		return nil, ErrResolutionFailed
	}
	return out, nil
}

// sanitizeRequestError removes Go's *url.Error wrapper, whose Error method
// includes the full request URL. Policy sentinels remain discoverable through
// errors.Is without exposing URL, query, or response content.
func sanitizeRequestError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: %w", ErrRequestFailed, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrRequestFailed, context.DeadlineExceeded)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%w: %w", ErrRequestFailed, context.DeadlineExceeded)
	}
	for _, sentinel := range []error{
		ErrTooManyRedirects,
		ErrBlockedRedirect,
		ErrMethodNotAllowed,
		ErrRequestBodyNotAllowed,
		ErrInvalidRequest,
		ErrResolutionFailed,
		ErrDialFailed,
		scope.ErrOutOfScope,
		scope.ErrBlockedAddress,
		endpoint.ErrInvalidURL,
	} {
		if errors.Is(err, sentinel) {
			return fmt.Errorf("%w: %w", ErrRequestFailed, sentinel)
		}
	}
	return ErrRequestFailed
}
