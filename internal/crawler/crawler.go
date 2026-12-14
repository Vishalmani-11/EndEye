package crawler

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/discovery"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/observation"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

// ErrInitialFetch means the starting target could not be fetched. Its message
// deliberately omits the URL and underlying network detail.
var ErrInitialFetch = errors.New("initial target could not be fetched")

const (
	defaultMaxBodyBytes       = 2 << 20
	defaultMaxAnalysisBytes   = 512 << 10
	defaultMaxScripts         = 100
	defaultMaxScriptSourceLen = 512 << 10
)

// Options configures a crawl.
type Options struct {
	MaxDepth            int
	MaxPages            int
	Threads             int
	MaxBodyBytes        int64
	MaxAnalysisBytes    int64
	MaxScripts          int
	MaxScriptSourceSize int64
	Exclude             []string
	UserAgent           string
	Clock               core.Clock
}

// Result summarizes a completed crawl and carries bounded, already-fetched
// observations for the passive analysis stage.
type Result struct {
	Pages         int
	Endpoints     int
	Errors        int
	Truncated     bool
	Observations  []observation.Response
	Scripts       []observation.Script
	ScriptErrors  int
	ScriptsCapped bool
}

// Crawler performs bounded, breadth-first, same-scope crawling. It records
// form endpoints but never submits them.
type Crawler struct {
	opts     Options
	client   core.HTTPClient
	scope    core.Scope
	registry *discovery.Registry
	exclude  excludeMatcher
	clock    core.Clock
}

type pageResult struct {
	page        *endpoint.Endpoint
	links       []string
	forms       []endpoint.Endpoint
	scripts     []observation.Script
	observation *observation.Response
	err         error
}

// New builds a crawler. It performs no network I/O.
func New(opts Options, client core.HTTPClient, scope core.Scope, registry *discovery.Registry) (*Crawler, error) {
	if client == nil {
		return nil, errors.New("crawler requires an HTTP client")
	}
	if scope == nil {
		return nil, errors.New("crawler requires a scope")
	}
	if registry == nil {
		return nil, errors.New("crawler requires an endpoint registry")
	}
	if opts.MaxDepth < 0 {
		return nil, errors.New("crawler max depth must not be negative")
	}
	if opts.MaxPages < 1 {
		return nil, errors.New("crawler max pages must be at least 1")
	}
	if opts.Threads < 1 {
		return nil, errors.New("crawler threads must be at least 1")
	}
	if opts.MaxBodyBytes < 0 {
		return nil, errors.New("crawler max body size must not be negative")
	}
	if opts.MaxBodyBytes == 0 {
		opts.MaxBodyBytes = defaultMaxBodyBytes
	}
	if opts.MaxAnalysisBytes < 0 {
		return nil, errors.New("crawler analysis body size must not be negative")
	}
	if opts.MaxAnalysisBytes == 0 {
		opts.MaxAnalysisBytes = defaultMaxAnalysisBytes
	}
	if opts.MaxScripts < 0 {
		return nil, errors.New("crawler max scripts must not be negative")
	}
	if opts.MaxScripts == 0 {
		opts.MaxScripts = defaultMaxScripts
	}
	if opts.MaxScriptSourceSize < 0 {
		return nil, errors.New("crawler max script size must not be negative")
	}
	if opts.MaxScriptSourceSize == 0 {
		opts.MaxScriptSourceSize = defaultMaxScriptSourceLen
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "EndEye"
	}
	clock := opts.Clock
	if clock == nil {
		clock = core.SystemClock{}
	}
	excludes, err := compileExcludes(opts.Exclude)
	if err != nil {
		return nil, err
	}
	return &Crawler{
		opts:     opts,
		client:   client,
		scope:    scope,
		registry: registry,
		exclude:  excludes,
		clock:    clock,
	}, nil
}

// Run crawls from startURL. The starting URL must already be in scope; every
// discovered link is checked again before it is scheduled.
func (c *Crawler) Run(ctx context.Context, startURL string) (result Result, err error) {
	defer func() {
		result.Endpoints = c.registry.Len()
	}()
	if ctx == nil {
		ctx = context.Background()
	}
	normalized, err := endpoint.NormalizeURL(startURL)
	if err != nil {
		return result, err
	}
	if err := c.scope.CheckURL(normalized); err != nil {
		return result, err
	}

	visited := map[string]struct{}{normalized: {}}
	current := []string{normalized}
	scheduled := 0
	var pendingScripts []observation.Script
	for depth := 0; depth <= c.opts.MaxDepth && len(current) > 0; depth++ {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		remaining := c.opts.MaxPages - scheduled
		if remaining <= 0 {
			result.Truncated = true
			break
		}
		if len(current) > remaining {
			current = current[:remaining]
			result.Truncated = true
		}
		scheduled += len(current)

		pages := c.fetchLevel(ctx, current)
		if err := ctx.Err(); err != nil {
			return result, err
		}
		next := make([]string, 0)
		for _, page := range pages {
			if page.err != nil {
				result.Errors++
				if depth == 0 {
					return result, c.initialError(page.err)
				}
				if errors.Is(page.err, context.Canceled) || errors.Is(page.err, context.DeadlineExceeded) {
					return result, page.err
				}
				continue
			}
			result.Pages++
			if page.page != nil {
				if err := c.registry.Add(*page.page); err != nil {
					result.Errors++
				}
			}
			if page.observation != nil {
				result.Observations = append(result.Observations, *page.observation)
			}
			pendingScripts = append(pendingScripts, page.scripts...)
			for _, form := range page.forms {
				if err := c.registry.Add(form); err != nil {
					result.Errors++
				}
			}
			if depth >= c.opts.MaxDepth {
				continue
			}
			for _, link := range page.links {
				if _, ok := visited[link]; ok {
					continue
				}
				if err := c.scope.CheckURL(link); err != nil {
					continue
				}
				if c.exclude.match(link) {
					continue
				}
				visited[link] = struct{}{}
				next = append(next, link)
			}
		}
		current = next
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	scripts, scriptErrors, capped := c.collectScripts(ctx, pendingScripts)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	result.Scripts = scripts
	result.ScriptErrors = scriptErrors
	result.ScriptsCapped = capped
	return result, nil
}

func (c *Crawler) fetchLevel(ctx context.Context, urls []string) []pageResult {
	results := make([]pageResult, len(urls))
	if len(urls) == 0 {
		return results
	}
	workers := c.opts.Threads
	if workers > len(urls) {
		workers = len(urls)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				results[index] = c.fetch(ctx, urls[index])
			}
		}()
	}
	for index := range urls {
		jobs <- index
	}
	close(jobs)
	wg.Wait()
	return results
}

func (c *Crawler) fetch(ctx context.Context, rawURL string) pageResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return pageResult{err: err}
	}
	req.Header.Set("User-Agent", c.opts.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")

	resp, err := c.client.Do(req)
	if err != nil {
		return pageResult{err: err}
	}
	defer resp.Body.Close()

	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	normalized, err := endpoint.NormalizeURL(finalURL)
	if err != nil {
		return pageResult{err: err}
	}
	body, bodyTruncated, err := readLimited(resp.Body, c.opts.MaxBodyBytes)
	if err != nil {
		return pageResult{err: err}
	}
	page := discovery.Page{
		URL:          normalized,
		StatusCode:   resp.StatusCode,
		ContentType:  resp.Header.Get("Content-Type"),
		Body:         body,
		AuthContext:  endpoint.AuthAnonymous,
		DiscoveredAt: c.clock.Now(),
	}
	extracted, extractErr := discovery.Extract(page, discovery.ExtractOptions{AllowURL: c.allowURL})
	obs := c.captureResponse(resp, normalized, body, bodyTruncated)
	result := pageResult{
		links:       extracted.Links,
		forms:       extracted.Forms,
		scripts:     extracted.Scripts,
		observation: &obs,
		err:         extractErr,
	}
	if extracted.Page.URL != "" {
		result.page = &extracted.Page
	}
	return result
}

func (c *Crawler) captureResponse(resp *http.Response, finalURL string, body []byte, truncated bool) observation.Response {
	analysisBody := body
	if int64(len(analysisBody)) > c.opts.MaxAnalysisBytes {
		analysisBody = analysisBody[:c.opts.MaxAnalysisBytes]
		truncated = true
	}
	cookies := make([]observation.Cookie, 0, len(resp.Cookies()))
	for _, cookie := range resp.Cookies() {
		sameSite := ""
		switch cookie.SameSite {
		case http.SameSiteStrictMode:
			sameSite = "Strict"
		case http.SameSiteLaxMode:
			sameSite = "Lax"
		case http.SameSiteNoneMode:
			sameSite = "None"
		}
		cookies = append(cookies, observation.Cookie{
			Name:     cookie.Name,
			SameSite: sameSite,
			Secure:   cookie.Secure,
			HttpOnly: cookie.HttpOnly,
		})
	}
	return observation.Response{
		URL:                      finalURL,
		Method:                   endpoint.MethodGET,
		StatusCode:               resp.StatusCode,
		ContentType:              resp.Header.Get("Content-Type"),
		Body:                     append([]byte(nil), analysisBody...),
		Truncated:                truncated,
		Location:                 resp.Header.Get("Location"),
		ContentSecurityPolicy:    resp.Header.Get("Content-Security-Policy"),
		XFrameOptions:            resp.Header.Get("X-Frame-Options"),
		AccessControlAllowOrigin: resp.Header.Get("Access-Control-Allow-Origin"),
		Cookies:                  cookies,
		AuthContext:              endpoint.AuthAnonymous,
		DiscoveredAt:             c.clock.Now(),
	}
}

func (c *Crawler) collectScripts(ctx context.Context, discovered []observation.Script) ([]observation.Script, int, bool) {
	if len(discovered) == 0 {
		return nil, 0, false
	}
	scripts := make([]observation.Script, 0, len(discovered))
	seenExternal := make(map[string]struct{})
	errorsCount := 0
	capped := false
	for _, script := range discovered {
		if err := ctx.Err(); err != nil {
			break
		}
		if len(scripts) >= c.opts.MaxScripts {
			capped = true
			break
		}
		if script.Inline {
			source := script.Source
			if int64(len(source)) > c.opts.MaxScriptSourceSize {
				source = source[:c.opts.MaxScriptSourceSize]
				script.Truncated = true
			}
			script.Source = source
			scripts = append(scripts, script)
			continue
		}
		if script.URL == "" {
			continue
		}
		if _, exists := seenExternal[script.URL]; exists {
			continue
		}
		seenExternal[script.URL] = struct{}{}
		if err := c.scope.CheckURL(script.URL); err != nil || c.exclude.match(script.URL) {
			continue
		}
		fetched, err := c.fetchScript(ctx, script)
		if err != nil {
			errorsCount++
			continue
		}
		scripts = append(scripts, fetched)
	}
	return scripts, errorsCount, capped
}

func (c *Crawler) fetchScript(ctx context.Context, script observation.Script) (observation.Script, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, script.URL, nil)
	if err != nil {
		return observation.Script{}, err
	}
	req.Header.Set("User-Agent", c.opts.UserAgent)
	req.Header.Set("Accept", "application/javascript,text/javascript,text/plain;q=0.8,*/*;q=0.1")
	resp, err := c.client.Do(req)
	if err != nil {
		return observation.Script{}, err
	}
	defer resp.Body.Close()
	finalURL := script.URL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return observation.Script{}, errors.New("script fetch returned a non-success status")
	}
	if !isJavaScriptContentType(resp.Header.Get("Content-Type")) {
		return observation.Script{}, errors.New("script response is not JavaScript")
	}
	body, truncated, err := readLimited(resp.Body, c.opts.MaxScriptSourceSize)
	if err != nil {
		return observation.Script{}, err
	}
	script.URL = finalURL
	script.Source = string(body)
	script.Truncated = truncated
	script.Discovered = c.clock.Now()
	return script, nil
}

func isJavaScriptContentType(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return true
	}
	switch strings.ToLower(mediaType) {
	case "text/javascript", "application/javascript", "application/x-javascript",
		"text/ecmascript", "application/ecmascript", "text/plain", "application/json":
		return true
	default:
		return false
	}
}

func (c *Crawler) allowURL(raw string) bool {
	if err := c.scope.CheckURL(raw); err != nil {
		return false
	}
	return !c.exclude.match(raw)
}

func (c *Crawler) initialError(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, scope.ErrOutOfScope),
		errors.Is(err, scope.ErrBlockedAddress),
		errors.Is(err, ErrMethodNotAllowed),
		errors.Is(err, ErrRequestBodyNotAllowed),
		errors.Is(err, ErrTooManyRedirects),
		errors.Is(err, ErrBlockedRedirect),
		errors.Is(err, endpoint.ErrInvalidURL):
		return err
	default:
		return ErrInitialFetch
	}
}

func readLimited(r io.Reader, max int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > max {
		return data[:max], true, nil
	}
	return data, false, nil
}

type excludeMatcher struct {
	globs   []string
	regexps []*regexp.Regexp
}

func compileExcludes(patterns []string) (excludeMatcher, error) {
	var matcher excludeMatcher
	for _, pattern := range patterns {
		if pattern == "" {
			return excludeMatcher{}, errors.New("exclude pattern must not be empty")
		}
		if strings.HasPrefix(pattern, "re:") {
			expr := strings.TrimPrefix(pattern, "re:")
			if expr == "" {
				return excludeMatcher{}, errors.New("exclude regular expression must not be empty")
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return excludeMatcher{}, errors.New("invalid exclude regular expression")
			}
			matcher.regexps = append(matcher.regexps, re)
			continue
		}
		if _, err := path.Match(pattern, "probe"); err != nil {
			return excludeMatcher{}, errors.New("invalid exclude glob")
		}
		matcher.globs = append(matcher.globs, pattern)
	}
	return matcher, nil
}

func (m excludeMatcher) match(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for _, glob := range m.globs {
		if ok, _ := path.Match(glob, u.Path); ok {
			return true
		}
		if ok, _ := path.Match(glob, path.Base(u.Path)); ok {
			return true
		}
	}
	for _, re := range m.regexps {
		if re.MatchString(u.Path) {
			return true
		}
	}
	return false
}
