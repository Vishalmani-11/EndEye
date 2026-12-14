// Package xss implements passive XSS indicator analysis. It never sends
// executable payloads, executes JavaScript, or marks XSS as validated.
package xss

import (
	"context"
	"fmt"
	"mime"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/endpoint"
	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/javascript"
	"github.com/Vishalmani-11/EndEye/internal/observation"
)

// Analyzer detects reflected input, static DOM source/sink indicators, and
// passive stored-input leads.
type Analyzer struct{}

// New creates a passive XSS analyzer.
func New() *Analyzer { return &Analyzer{} }

// Name implements core.Module.
func (*Analyzer) Name() string { return "xss" }

// Description implements core.Module.
func (*Analyzer) Description() string {
	return "Passive reflection, static DOM source-to-sink, and stored-input lead indicators"
}

// Analyze implements core.Module.
func (a *Analyzer) Analyze(ctx context.Context, in core.ScanInput) ([]findings.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	observations := observationMap(in.Observations)
	var out []findings.Finding
	seen := make(map[string]struct{})
	add := func(finding findings.Finding, err error) error {
		if err != nil {
			return err
		}
		if finding.ID == "" {
			return nil
		}
		if _, exists := seen[finding.ID]; exists {
			return nil
		}
		seen[finding.ID] = struct{}{}
		out = append(out, finding)
		return nil
	}

	for _, page := range in.Endpoints.All() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if page.Method != endpoint.MethodGET || len(page.Parameters) == 0 {
			continue
		}
		if err := a.analyzePage(in, page, observations, add); err != nil {
			return nil, fmt.Errorf("xss: %w", err)
		}
	}

	if err := a.analyzeStored(in, add); err != nil {
		return nil, fmt.Errorf("xss: %w", err)
	}

	js := javascript.Analyze(in.Scripts)
	if err := a.analyzeDOM(in, js, add); err != nil {
		return nil, fmt.Errorf("xss: %w", err)
	}
	return out, nil
}

func (a *Analyzer) analyzePage(in core.ScanInput, page endpoint.Endpoint, observations map[string]observation.Response, add func(findings.Finding, error) error) error {
	obs, ok := observations[page.URL]
	if !ok || len(obs.Body) == 0 {
		in.RecordObservation(endpoint.Observation{
			URL:    page.URL,
			Method: page.Method,
			Text:   "Query parameters were discovered, but no retained response body was available for passive reflection analysis.",
		})
		return nil
	}
	if !isHTMLResponse(obs.ContentType, obs.Body) {
		in.RecordObservation(endpoint.Observation{
			URL:    page.URL,
			Method: page.Method,
			Text:   "The retained response was not HTML; reflection analysis was not applicable.",
		})
		return nil
	}
	params := queryValues(page.URL)
	for _, param := range page.Parameters {
		if param.Location != endpoint.LocationQuery {
			continue
		}
		value := params.Get(param.Name)
		if value == "" {
			continue
		}
		if shortOrCommon(value) {
			if strings.Contains(string(obs.Body), value) {
				in.RecordObservation(endpoint.Observation{
					URL:    page.URL,
					Method: page.Method,
					Text:   "Short or common query value reflected for parameter " + param.Name + "; it is not attributable as an XSS indicator.",
				})
			}
			continue
		}
		ref, found := findReflection(string(obs.Body), value)
		if !found {
			continue
		}
		if ref.encoding != "none observed" {
			in.RecordObservation(endpoint.Observation{
				URL:    page.URL,
				Method: page.Method,
				Text:   "Query parameter " + param.Name + " was reflected with " + ref.encoding + " in " + ref.context + " context; no XSS finding was emitted.",
			})
			continue
		}
		if !reflectionIsExecutable(ref.context, value) {
			in.RecordObservation(endpoint.Observation{
				URL:    page.URL,
				Method: page.Method,
				Text:   "Query parameter " + param.Name + " was reflected in " + ref.context + " without a dangerous URL scheme; not an XSS finding.",
			})
			continue
		}
		attribution := attributeReflection(in.Observations, page.URL, param.Name, value, ref.context)
		finding, err := reflectionFinding(in, page, obs, param.Name, ref, attribution)
		if err := add(finding, err); err != nil {
			return err
		}
	}
	return nil
}

func observationMap(observations []observation.Response) map[string]observation.Response {
	out := make(map[string]observation.Response, len(observations))
	for _, obs := range observations {
		out[obs.URL] = obs
	}
	return out
}

func queryValues(raw string) url.Values {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	return parsed.Query()
}

// reflectionAttribution records whether an already-retained response without
// the reflected value supports attributing it to the tested parameter.
type reflectionAttribution string

const (
	reflectionAttributionNotCompared    reflectionAttribution = "not_compared"
	reflectionAttributionSupported      reflectionAttribution = "supported"
	reflectionAttributionNotEstablished reflectionAttribution = "not_established"

	reflectionNotComparedNote = "attribution not compared: no response without this value was crawled"
	reflectionSupportedNote   = "attribution supported by a crawled response without this value"
)

// attributeReflection compares the reflected value with other retained
// responses for the same normalized path. It performs no requests.
func attributeReflection(observations []observation.Response, pageURL, parameter, value, context string) reflectionAttribution {
	pageOrigin, pagePath, ok := normalizedPathKey(pageURL)
	if !ok {
		return reflectionAttributionNotCompared
	}
	compared := false
	for _, candidate := range observations {
		if candidate.Method != endpoint.MethodGET || len(candidate.Body) == 0 || candidate.URL == pageURL {
			continue
		}
		origin, candidatePath, ok := normalizedPathKey(candidate.URL)
		if !ok || origin != pageOrigin || candidatePath != pagePath {
			continue
		}
		parsed, err := url.Parse(candidate.URL)
		if err != nil {
			continue
		}
		query, err := url.ParseQuery(parsed.RawQuery)
		if err != nil || containsQueryValue(query[parameter], value) {
			continue
		}
		compared = true
		if textReflectedInContext(string(candidate.Body), value, context) {
			return reflectionAttributionNotEstablished
		}
	}
	if compared {
		return reflectionAttributionSupported
	}
	return reflectionAttributionNotCompared
}

func normalizedPathKey(rawURL string) (origin, cleanPath string, ok bool) {
	normalized, err := endpoint.NormalizeURL(rawURL)
	if err != nil {
		return "", "", false
	}
	parsed, err := url.Parse(normalized)
	if err != nil {
		return "", "", false
	}
	cleanPath = path.Clean(parsed.EscapedPath())
	if cleanPath == "." {
		cleanPath = "/"
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host), cleanPath, true
}

func containsQueryValue(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func textReflectedInContext(body, value, context string) bool {
	if value == "" {
		return false
	}
	for offset := 0; offset < len(body); {
		relative := strings.Index(body[offset:], value)
		if relative < 0 {
			return false
		}
		index := offset + relative
		if htmlContext(body, index) == context {
			return true
		}
		offset = index + len(value)
	}
	return false
}

func reflectionFinding(in core.ScanInput, page endpoint.Endpoint, obs observation.Response, parameter string, ref reflection, attribution reflectionAttribution) (findings.Finding, error) {
	url := findings.SafeURL(page.URL)
	indicator := findings.XSSReflectionUnencoded
	observed := "The query value was observed unencoded in an HTML " + ref.context + " context. No executable payload was sent."
	if ref.context == "RCDATA text" {
		indicator = findings.XSSReflectionRCDATA
		observed = "The query value was observed unencoded in an HTML RCDATA (title/textarea) context. Breaking out requires injecting the matching closing tag. No executable payload was sent."
	}
	switch attribution {
	case reflectionAttributionNotEstablished:
		if ref.context == "RCDATA text" {
			indicator = findings.XSSReflectionRCDATAUnattributed
		} else {
			indicator = findings.XSSReflectionUnencodedUnattributed
		}
		observed += " " + findings.ReflectionAttributionNotEstablishedNote
	case reflectionAttributionSupported:
		observed += " " + reflectionSupportedNote
	default:
		observed += " " + reflectionNotComparedNote
	}
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "passive response-body reflection comparison",
		SourceURL:       url,
		Location:        "query parameter " + parameter + " at response body " + url + ":" + strconv.Itoa(ref.line),
		Observed:        observed,
		Extra: map[string]string{
			"parameter":      parameter,
			"context":        ref.context,
			"encoding":       ref.encoding,
			"attribution":    string(attribution),
			"content_type":   obs.ContentType,
			"body_truncated": strconv.FormatBool(obs.Truncated),
		},
	})
	finding, err := scoredFinding(in, indicator, url, page.Method, parameter, evidence,
		"Apply context-appropriate output encoding (HTML, attribute, JavaScript, and URL), validate input, and add a restrictive Content Security Policy.")
	if err != nil {
		return findings.Finding{}, err
	}
	if finding.ID != "" && attribution == reflectionAttributionNotEstablished {
		finding.Evidence.Details["cannot_conclude"] += " " + findings.ReflectionAttributionNotEstablishedNote
	}
	return finding, nil
}

func scoredFinding(in core.ScanInput, indicator findings.Indicator, url string, method endpoint.Method, parameter string, evidence findings.Evidence, remediation string) (findings.Finding, error) {
	rule, ok := findings.RuleFor(indicator)
	if !ok {
		return findings.Finding{}, fmt.Errorf("unknown scoring indicator %q", indicator)
	}
	if !rule.Finding {
		return findings.Finding{}, nil
	}
	params := findings.ApplyRule(rule, findings.Params{
		Module:      "xss",
		URL:         url,
		Method:      method,
		Parameter:   parameter,
		Evidence:    evidence,
		Remediation: remediation,
		Timestamp:   in.Now(),
	})
	return findings.New(params)
}

func isHTMLResponse(contentType string, body []byte) bool {
	if contentType != "" {
		if mediaType, _, err := mime.ParseMediaType(contentType); err == nil {
			return mediaType == "text/html" || mediaType == "application/xhtml+xml"
		}
	}
	prefix := strings.ToLower(string(body[:min(len(body), 512)]))
	return strings.Contains(prefix, "<html") || strings.Contains(prefix, "<!doctype")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// Stored-input leads
// ---------------------------------------------------------------------------

type outputLocation struct {
	URL   string
	Field string
}

func (a *Analyzer) analyzeStored(in core.ScanInput, add func(findings.Finding, error) error) error {
	outputs := outputLocations(in.Endpoints)
	for _, page := range in.Endpoints.All() {
		for _, form := range page.Forms {
			if !stateChangingMethod(form.Method) || !editLikeForm(form) {
				continue
			}
			fields := textFields(form.Parameters)
			action, ok := findings.SafeURLValue(form.Action)
			if !ok {
				continue
			}
			pageURL := findings.SafeURL(page.URL)
			matches, locations := matchedOutputs(fields, outputs, pageURL, action)
			if len(matches) == 0 {
				in.RecordObservation(endpoint.Observation{
					URL:    page.URL,
					Method: form.Method,
					Text:   "Edit or profile form observed on " + action + " without a matching output location; an edit endpoint alone is not stored-XSS evidence.",
				})
				continue
			}
			evidence := findings.BuildEvidence(findings.EvidenceInput{
				DetectionMethod: "passive form-field and output-location correlation",
				SourceURL:       pageURL,
				Location:        "form on " + pageURL + " (action " + action + ")",
				Observed:        "A state-changing edit form and a separate parameterized output location share field names. No form was submitted and no stored value was observed.",
				Extra: map[string]string{
					"form_action":      action,
					"matched_fields":   strings.Join(matches, ", "),
					"output_locations": strings.Join(locations, ", "),
				},
			})
			finding, err := scoredFinding(in, findings.XSSStoredLead, action, form.Method, "", evidence,
				"Encode stored values at every rendering location, validate and sanitize input on the server, and add a restrictive Content Security Policy.")
			if err := add(finding, err); err != nil {
				return err
			}
		}
	}
	return nil
}

func outputLocations(snapshot endpoint.Snapshot) map[string][]outputLocation {
	out := make(map[string][]outputLocation)
	for _, ep := range snapshot.All() {
		if ep.Method != endpoint.MethodGET && ep.Method != endpoint.MethodHEAD {
			continue
		}
		url := findings.SafeURL(ep.URL)
		for _, param := range ep.Parameters {
			if param.Location != endpoint.LocationQuery && param.Location != endpoint.LocationPath {
				continue
			}
			key := normalizeField(param.Name)
			if key == "" {
				continue
			}
			out[key] = appendOutput(out[key], outputLocation{URL: url, Field: param.Name})
		}
	}
	return out
}

func appendOutput(items []outputLocation, item outputLocation) []outputLocation {
	for _, existing := range items {
		if existing == item {
			return items
		}
	}
	return append(items, item)
}

func matchedOutputs(fields []string, outputs map[string][]outputLocation, exclude ...string) ([]string, []string) {
	var matches []string
	var locations []string
	for _, field := range fields {
		for _, output := range outputs[normalizeField(field)] {
			if containsString(exclude, output.URL) {
				continue
			}
			matches = appendUnique(matches, field)
			locations = appendUnique(locations, output.URL)
		}
	}
	sort.Strings(matches)
	sort.Strings(locations)
	return matches, locations
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func appendUnique(values []string, target string) []string {
	if containsString(values, target) {
		return values
	}
	return append(values, target)
}

func stateChangingMethod(method endpoint.Method) bool {
	switch method {
	case endpoint.MethodPOST, endpoint.MethodPUT, endpoint.MethodPATCH, endpoint.MethodDELETE:
		return true
	default:
		return false
	}
}

var editActionMarkers = []string{
	"edit", "profile", "settings", "account", "update", "create", "comment",
	"post", "message", "bio", "avatar", "address", "contact",
}

var editFieldMarkers = []string{
	"profile", "bio", "about", "comment", "post", "message", "note", "description",
	"content", "title", "name", "email", "avatar", "address", "phone", "website",
	"url", "username", "display",
}

func editLikeForm(form endpoint.Form) bool {
	action := strings.ToLower(form.Action)
	for _, marker := range editActionMarkers {
		if strings.Contains(action, marker) {
			return true
		}
	}
	for _, param := range form.Parameters {
		name := strings.ToLower(param.Name)
		for _, marker := range editFieldMarkers {
			if strings.Contains(name, marker) {
				return true
			}
		}
	}
	return false
}

func textFields(params []endpoint.Parameter) []string {
	var out []string
	for _, param := range params {
		if param.Hidden || param.Type == endpoint.TypeFile {
			continue
		}
		name := strings.TrimSpace(param.Name)
		if name == "" {
			continue
		}
		lower := strings.ToLower(name)
		if strings.Contains(lower, "password") || strings.Contains(lower, "token") ||
			strings.Contains(lower, "secret") || strings.Contains(lower, "csrf") {
			continue
		}
		out = appendUnique(out, name)
	}
	sort.Strings(out)
	return out
}

func normalizeField(name string) string {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	return normalized
}

// ---------------------------------------------------------------------------
// Static DOM analysis
// ---------------------------------------------------------------------------

type domFile struct {
	URL           string
	Inline        bool
	Vendor        bool
	Minified      bool
	Sources       []string
	Sinks         []javascript.SinkRef
	Relationships []javascript.Relationship
}

func (a *Analyzer) analyzeDOM(in core.ScanInput, report javascript.Report, add func(findings.Finding, error) error) error {
	files := make(map[string]*domFile)
	fileFor := func(rawURL string) (*domFile, bool) {
		url, ok := findings.SafeURLValue(rawURL)
		if !ok {
			return nil, false
		}
		file, exists := files[url]
		if !exists {
			file = &domFile{URL: url}
			files[url] = file
		}
		return file, true
	}

	for _, script := range report.Files {
		file, ok := fileFor(script.URL)
		if !ok {
			continue
		}
		file.Inline = file.Inline || script.Inline
		file.Vendor = file.Vendor || script.Vendor
		file.Minified = file.Minified || script.Minified
	}

	for _, source := range report.Sources {
		file, ok := fileFor(source.URL)
		if !ok {
			continue
		}
		file.Sources = appendUnique(file.Sources, source.Name)
	}
	for _, sink := range report.Sinks {
		file, ok := fileFor(sink.URL)
		if !ok {
			continue
		}
		file.Sinks = append(file.Sinks, sink)
	}
	for _, rel := range report.Relationships {
		file, ok := fileFor(rel.URL)
		if !ok {
			continue
		}
		file.Relationships = append(file.Relationships, rel)
		if file.Vendor || file.Minified {
			continue
		}
		indicator := findings.XSSDOMSourceSinkFlow
		if evalLikeSink(rel.Sink) {
			indicator = findings.XSSDOMSourceEval
		}
		finding, err := relationshipFinding(in, rel, indicator, file.Inline)
		if err := add(finding, err); err != nil {
			return err
		}
	}

	urls := make([]string, 0, len(files))
	for url := range files {
		urls = append(urls, url)
	}
	sort.Strings(urls)
	for _, url := range urls {
		file := files[url]
		if (file.Vendor || file.Minified) && len(file.Sources) > 0 && len(file.Sinks) > 0 {
			finding, err := sameFileFinding(in, file, file.Sources, uniqueSinkNames(file.Sinks), domSuppressionReason(file))
			if err := add(finding, err); err != nil {
				return err
			}
			continue
		}
		covered := make(map[string]struct{})
		for _, rel := range file.Relationships {
			covered[rel.Sink+"\x00"+strconv.Itoa(rel.Line)] = struct{}{}
		}
		if len(file.Sources) > 0 {
			var unconnected []string
			for _, sink := range file.Sinks {
				if _, ok := covered[sink.Name+"\x00"+strconv.Itoa(sink.Line)]; ok {
					continue
				}
				unconnected = appendUnique(unconnected, sink.Name)
			}
			if len(unconnected) == 0 {
				continue
			}
			finding, err := sameFileFinding(in, file, file.Sources, unconnected, "")
			if err := add(finding, err); err != nil {
				return err
			}
			continue
		}
		for _, sink := range file.Sinks {
			if _, ok := covered[sink.Name+"\x00"+strconv.Itoa(sink.Line)]; ok {
				continue
			}
			finding, err := sinkOnlyFinding(in, sink, file.Inline)
			if err := add(finding, err); err != nil {
				return err
			}
		}
	}
	return nil
}

func relationshipFinding(in core.ScanInput, rel javascript.Relationship, indicator findings.Indicator, inline bool) (findings.Finding, error) {
	url := findings.SafeURL(rel.URL)
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "static source-to-sink association",
		SourceURL:       url,
		Location:        scriptLocation(url, inline, rel.Line),
		Observed:        "Static JavaScript analysis associated a browser-controlled source (" + rel.Source + ") with a DOM sink (" + rel.Sink + "). JavaScript was not executed.",
		Extra: map[string]string{
			"source":          rel.Source,
			"sink":            rel.Sink,
			"flow_confidence": string(rel.Confidence),
		},
	})
	return scoredFinding(in, indicator, url, endpoint.MethodGET, "", evidence,
		"Avoid passing browser-controlled data to HTML or script sinks. Use textContent and safe DOM APIs, encode by context, and add a restrictive Content Security Policy.")
}

func sameFileFinding(in core.ScanInput, file *domFile, sources, sinks []string, reason string) (findings.Finding, error) {
	url := findings.SafeURL(file.URL)
	observed := "A script contains browser-controlled sources and DOM sinks, but no traceable data flow was established. JavaScript was not executed."
	if reason != "" {
		observed = "A script contains browser-controlled sources and DOM sinks, but no traceable data flow was established because " + reason + ". JavaScript was not executed."
	}
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "static per-file source and sink inventory",
		SourceURL:       url,
		Location:        scriptLocation(url, file.Inline, 0),
		Observed:        observed,
		Extra: map[string]string{
			"sources": strings.Join(sources, ", "),
			"sinks":   strings.Join(sinks, ", "),
		},
	})
	return scoredFinding(in, findings.XSSDOMSourceSinkSameFile, url, endpoint.MethodGET, "", evidence,
		"Trace the data flow manually; prefer safe DOM APIs and context-appropriate encoding for any value that reaches a sink.")
}

func sinkOnlyFinding(in core.ScanInput, sink javascript.SinkRef, inline bool) (findings.Finding, error) {
	url := findings.SafeURL(sink.URL)
	evidence := findings.BuildEvidence(findings.EvidenceInput{
		DetectionMethod: "static DOM sink inventory",
		SourceURL:       url,
		Location:        scriptLocation(url, inline, sink.Line),
		Observed:        "A potentially dangerous DOM sink (" + sink.Name + ") was observed without a browser-controlled source in the same script. JavaScript was not executed.",
		Extra: map[string]string{
			"sink": sink.Name,
		},
	})
	return scoredFinding(in, findings.XSSDOMSinkOnly, url, endpoint.MethodGET, "", evidence,
		"Review the data flow into this sink and replace it with a safe DOM API where possible.")
}

func scriptLocation(url string, inline bool, line int) string {
	location := "script " + url
	if inline {
		location = "inline script on " + url
	}
	if line > 0 {
		location += ":" + strconv.Itoa(line)
	}
	return location
}

func domSuppressionReason(file *domFile) string {
	switch {
	case file.Vendor && file.Minified:
		return "the code is minified and a known library"
	case file.Vendor:
		return "the code is a known library"
	default:
		return "the code is minified"
	}
}

func uniqueSinkNames(sinks []javascript.SinkRef) []string {
	var out []string
	for _, sink := range sinks {
		out = appendUnique(out, sink.Name)
	}
	return out
}

func evalLikeSink(name string) bool {
	switch name {
	case "eval", "Function", "setTimeout", "setInterval":
		return true
	default:
		return false
	}
}
