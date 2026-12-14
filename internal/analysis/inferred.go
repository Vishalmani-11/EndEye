package analysis

import (
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/javascript"
)

type inferredDerivation struct {
	endpoints           []endpoint.Endpoint
	externalHosts       []string
	queryParameterNames []string
}

// deriveInferred turns static JavaScript calls into offline inferred endpoints.
// It never performs I/O: host classification uses only the injected Scope.
func deriveInferred(in core.ScanInput, js javascript.Report) inferredDerivation {
	observed := in.Endpoints.All()
	pages := make(map[string]endpoint.Endpoint, len(observed))
	for _, page := range observed {
		pages[page.URL] = page
	}
	sourcePages := make(map[string]string, len(in.Scripts))
	scriptTimes := make(map[string]time.Time, len(in.Scripts))
	for _, script := range in.Scripts {
		if script.URL != "" && script.SourceURL != "" {
			sourcePages[script.URL] = script.SourceURL
		}
		if script.URL != "" {
			scriptTimes[script.URL] = script.Discovered
		}
	}

	external := make(map[string]struct{})
	var built []endpoint.Endpoint
	for _, call := range js.Calls {
		kind, ok := inferredKind(call.Kind)
		if !ok {
			continue
		}
		base, err := url.Parse(call.URL)
		if err != nil {
			continue
		}
		scheme := httpScheme(base.Scheme)
		host := strings.ToLower(base.Host)
		if scheme == "" || host == "" {
			continue
		}
		if call.Host != "" {
			host = strings.ToLower(call.Host)
			if call.Scheme != "" {
				scheme = httpScheme(call.Scheme)
			}
			if scheme == "" || !scopeAllows(in.Scope, scheme, host, call.Pattern) {
				if externalHost := externalHostname(host); externalHost != "" {
					external[externalHost] = struct{}{}
				}
				continue
			}
		}
		if call.Pattern == "" {
			continue
		}

		rawURL := scheme + "://" + host
		if strings.HasPrefix(call.Pattern, "#") {
			rawURL += "/"
		} else if strings.HasPrefix(call.Pattern, "/") {
			if strings.Contains(call.Pattern, "{") {
				rawURL += "/"
			} else {
				rawURL += call.Pattern
			}
		} else {
			continue
		}
		normalized, err := endpoint.NormalizeURL(rawURL)
		if err != nil {
			continue
		}

		method := endpoint.Method("")
		provenance := endpoint.MethodProvenance(call.MethodProvenance)
		switch provenance {
		case endpoint.MethodProvenanceUnknown:
		case endpoint.MethodProvenanceObserved, endpoint.MethodProvenanceDefault:
			method = endpoint.Method(call.Method)
			if !method.Valid() {
				continue
			}
		default:
			continue
		}

		pageURL := call.URL
		if source, ok := sourcePages[call.URL]; ok {
			pageURL = source
		}
		authContext := endpoint.AuthAnonymous
		discovered := time.Time{}
		if page, ok := pages[pageURL]; ok {
			authContext = page.AuthContext
			discovered = page.DiscoveredAt
		}
		if discovered.IsZero() {
			discovered = scriptTimes[call.URL]
		}
		if discovered.IsZero() {
			discovered = in.Now()
		}

		candidate := endpoint.Endpoint{
			URL:              normalized,
			Method:           method,
			Source:           endpoint.SourceJS,
			AuthContext:      authContext,
			DiscoveredAt:     discovered,
			Kind:             kind,
			Sources:          []endpoint.EndpointSource{{Type: endpoint.Source("js:" + call.Kind), File: call.URL, Line: call.Line, Inline: call.Inline}},
			MethodProvenance: provenance,
			Pattern:          call.Pattern,
			Partial:          call.Partial,
			Inferred:         true,
			Parameters:       queryParameters(call.QueryParameterNames),
		}
		if err := candidate.Validate(); err != nil {
			continue
		}
		built = append(built, candidate)
	}

	hosts := make([]string, 0, len(external))
	for host := range external {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)

	merged := mergeInferredEndpoints(built)
	return inferredDerivation{
		endpoints:           merged,
		externalHosts:       hosts,
		queryParameterNames: collectQueryParameterNames(observed, merged),
	}
}

func inferredKind(kind string) (endpoint.EndpointKind, bool) {
	switch kind {
	case javascript.CallKindFetch, javascript.CallKindXHR, javascript.CallKindAxios,
		javascript.CallKindJQuery, javascript.CallKindAngular:
		return endpoint.EndpointKindAPICall, true
	case javascript.CallKindRouter, javascript.CallKindNavigation:
		return endpoint.EndpointKindAPIString, true
	case javascript.CallKindClientRoute:
		return endpoint.EndpointKindClientRoute, true
	case javascript.CallKindWebSocket, javascript.CallKindEventSource:
		return endpoint.EndpointKindWebSocket, true
	default:
		return "", false
	}
}

func httpScheme(raw string) string {
	switch strings.ToLower(raw) {
	case "http", "ws":
		return "http"
	case "https", "wss":
		return "https"
	default:
		return ""
	}
}

func scopeAllows(scope core.Scope, scheme, host, pattern string) bool {
	if scope == nil {
		return false
	}
	path := pattern
	if path == "" || !strings.HasPrefix(path, "/") {
		path = "/"
	}
	return scope.CheckURL(scheme+"://"+host+scopePath(path)) == nil
}

// scopePath replaces template segments with a literal placeholder so the
// offline scope check never sees braces. The host and path prefix still decide.
func scopePath(path string) string {
	var b strings.Builder
	for i := 0; i < len(path); {
		if path[i] == '{' {
			if end := strings.IndexByte(path[i:], '}'); end >= 0 {
				b.WriteByte('x')
				i += end + 1
				continue
			}
		}
		b.WriteByte(path[i])
		i++
	}
	return b.String()
}

func externalHostname(host string) string {
	parsed, err := url.Parse("//" + host)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

func queryParameters(names []string) []endpoint.Parameter {
	if len(names) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]endpoint.Parameter, 0, len(names))
	for _, name := range names {
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, endpoint.Parameter{Name: name, Location: endpoint.LocationQuery, Type: endpoint.TypeString})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func mergeInferredEndpoints(built []endpoint.Endpoint) []endpoint.Endpoint {
	if len(built) == 0 {
		return nil
	}
	byKey := make(map[string]int, len(built))
	merged := make([]endpoint.Endpoint, 0, len(built))
	for _, candidate := range built {
		key := inferredEndpointKey(candidate)
		if index, ok := byKey[key]; ok {
			merged[index].Sources = mergeInferredSources(merged[index].Sources, candidate.Sources)
			merged[index].Parameters = mergeInferredParameters(merged[index].Parameters, candidate.Parameters)
			continue
		}
		byKey[key] = len(merged)
		merged = append(merged, candidate)
	}
	return endpoint.NewSnapshot(merged).Inferred()
}

func inferredEndpointKey(e endpoint.Endpoint) string {
	return string(e.Kind) + "\x00" + string(e.Method) + "\x00" +
		string(e.MethodProvenance) + "\x00" + e.URL + "\x00" +
		e.Pattern + "\x00" + string(e.AuthContext) + "\x00" + boolKey(e.Partial)
}

func boolKey(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

func mergeInferredSources(existing, incoming []endpoint.EndpointSource) []endpoint.EndpointSource {
	seen := make(map[endpoint.EndpointSource]struct{}, len(existing)+len(incoming))
	out := make([]endpoint.EndpointSource, 0, len(existing)+len(incoming))
	for _, source := range existing {
		if _, ok := seen[source]; ok {
			continue
		}
		seen[source] = struct{}{}
		out = append(out, source)
	}
	for _, source := range incoming {
		if _, ok := seen[source]; ok {
			continue
		}
		seen[source] = struct{}{}
		out = append(out, source)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return !out[i].Inline && out[j].Inline
	})
	return out
}

func mergeInferredParameters(existing, incoming []endpoint.Parameter) []endpoint.Parameter {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]endpoint.Parameter, 0, len(existing)+len(incoming))
	for _, param := range existing {
		key := string(param.Location) + "\x00" + param.Name
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, param)
	}
	for _, param := range incoming {
		key := string(param.Location) + "\x00" + param.Name
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, param)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func collectQueryParameterNames(observed, inferred []endpoint.Endpoint) []string {
	seen := make(map[string]struct{})
	add := func(items []endpoint.Endpoint) {
		for _, item := range items {
			for _, param := range item.Parameters {
				if param.Location == endpoint.LocationQuery && param.Name != "" {
					seen[param.Name] = struct{}{}
				}
			}
		}
	}
	add(observed)
	add(inferred)
	if len(seen) == 0 {
		return nil
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func applyDerivedCounters(result *Result, js javascript.Report) {
	result.JSDerivedEndpoints = len(result.InferredEndpoints)
	result.ClientRoutes = countKinds(result.InferredEndpoints, endpoint.EndpointKindClientRoute)
	result.WebSockets = countKinds(result.InferredEndpoints, endpoint.EndpointKindWebSocket)
	result.PartialRoutes = countPartial(result.InferredEndpoints)
	result.ExternalReferences = len(result.ExternalHosts)
	result.VendorFilesSkipped = countVendorFiles(js.Files)
	result.ExternalScripts, result.InlineScripts = countScripts(js.Files)
}

func countKinds(items []endpoint.Endpoint, kinds ...endpoint.EndpointKind) int {
	count := 0
	for _, item := range items {
		for _, kind := range kinds {
			if item.Kind == kind {
				count++
				break
			}
		}
	}
	return count
}

func countPartial(items []endpoint.Endpoint) int {
	count := 0
	for _, item := range items {
		if item.Partial {
			count++
		}
	}
	return count
}

func countVendorFiles(files []javascript.File) int {
	count := 0
	for _, file := range files {
		if file.Vendor {
			count++
		}
	}
	return count
}

func countScripts(files []javascript.File) (external, inline int) {
	for _, file := range files {
		if file.Inline {
			inline++
		} else {
			external++
		}
	}
	return external, inline
}
