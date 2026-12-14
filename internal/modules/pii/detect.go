package pii

import (
	"bytes"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"

	"github.com/Vishalmani-11/EndEye/internal/findings"
	"github.com/Vishalmani-11/EndEye/internal/redact"
)

// Category is a conservative personal-data class.
type Category string

const (
	CategoryEmail        Category = "email"
	CategoryPhone        Category = "phone"
	CategoryGovernmentID Category = "government_id"
	CategoryCard         Category = "card"
	CategoryFinancial    Category = "financial"
)

const maxMatchesPerCategory = 1000

var (
	emailPattern = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}`)
	// Phone matching keeps the original punctuation so the reported value and
	// its mask share the same structure. A leading plus and a parenthesized
	// country/area code are part of the value, not stripped before matching.
	phonePattern = regexp.MustCompile(`(?:\+?\(?[0-9]{1,4}\)?[ .\-]?){1,}[0-9]`)
	ssnPattern   = regexp.MustCompile(`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`)
	ninoPattern  = regexp.MustCompile(`\b[A-Z]{2}[ ]?[0-9]{2}[ ]?[0-9]{2}[ ]?[0-9]{2}[ ]?[A-Z]\b`)
	// The final digit is mandatory so a trailing space or dash is never part
	// of the reported card value.
	cardPattern = regexp.MustCompile(`\b[0-9](?:[ \-]?[0-9]){12,18}\b`)
	ibanPattern = regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b`)
	uuidPattern = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	hashPattern = regexp.MustCompile(`(?i)\b[0-9a-f]{32,128}\b`)

	// "contact" is deliberately not a phone label: it appears next to
	// unrelated numbers on contact pages. Card context is whole-word only, so
	// substrings such as "company" (pan) and "cardboard" (card) do not count.
	phoneContextPattern = regexp.MustCompile(`(?i)\b(?:phone|telephone|tel|mobile|cell|call|whatsapp|fax|hotline|dial)\b`)
	cardContextPattern  = regexp.MustCompile(`(?i)\b(?:card|credit|debit|payment|visa|mastercard|amex|american\s+express|cvv|cvc|expiry|expiration|checkout|billing|cardholder)(?:\s+(?:card|number|no|nr|ending|last|digits|details)){0,2}\b`)
)

// Match is a redacted detection result. Raw values never leave the detector.
// Suppressed matches describe facts that are recorded as observations rather
// than findings.
type Match struct {
	Category   Category
	Count      int
	Sample     string
	Line       int
	Confidence findings.Confidence
	Context    string
	Suppressed bool
	Reason     string
}

type candidate struct {
	category Category
	start    int
	end      int
	value    string
	conf     findings.Confidence
	context  string
	suppress bool
	reason   string
}

type byteRange struct {
	start int
	end   int
}

// UnmaskedMatch pairs a reportable match with the raw value behind its masked
// Sample. It exists only for the explicit terminal --show-pii path. Callers
// must never log, report, persist, or retain Value beyond the single terminal
// print that the operator requested.
type UnmaskedMatch struct {
	Match Match
	Value string
}

// Detect scans a response body for conservative PII patterns. It returns only
// reportable matches with masked samples and aggregate counts.
func Detect(body []byte) []Match {
	all := AnalyzeBody(body, "")
	out := make([]Match, 0, len(all))
	for _, match := range all {
		if match.Suppressed {
			continue
		}
		out = append(out, match)
	}
	return out
}

// AnalyzeBody scans a response body and returns both reportable matches and
// suppressed facts. pageURL is used only to recognize public contact pages; it
// is never stored in a match. Raw values are discarded.
func AnalyzeBody(body []byte, pageURL string) []Match {
	matches, _ := analyzeBody(body, pageURL)
	return matches
}

// UnmaskedMatches returns only reportable matches together with the raw first
// value behind each masked Sample. Suppressed matches are omitted, so public
// contact addresses and other suppressed facts can never be displayed in full.
// It re-runs the same deterministic detection over an already-fetched body; it
// performs no I/O and retains nothing.
func UnmaskedMatches(body []byte, pageURL string) []UnmaskedMatch {
	matches, values := analyzeBody(body, pageURL)
	out := make([]UnmaskedMatch, 0, len(matches))
	for i, match := range matches {
		if match.Suppressed || i >= len(values) {
			continue
		}
		out = append(out, UnmaskedMatch{Match: match, Value: values[i]})
	}
	return out
}

func analyzeBody(body []byte, pageURL string) ([]Match, []string) {
	text := string(body)
	if text == "" {
		return nil, nil
	}
	scriptRanges := scriptStyleRanges(body)
	identifierRanges := identifierLikeRanges(text)
	var candidates []candidate
	for _, loc := range emailPattern.FindAllStringIndex(text, maxMatchesPerCategory) {
		value := text[loc[0]:loc[1]]
		if !validEmail(value) || !validEmailToken(text, loc[0], loc[1]) {
			continue
		}
		c := candidate{category: CategoryEmail, start: loc[0], end: loc[1], value: value, conf: findings.ConfidenceHigh}
		switch {
		case inRanges(loc[0], scriptRanges):
			c.suppress, c.reason = true, "script_or_style"
		case inRanges(loc[0], identifierRanges):
			c.suppress, c.reason = true, "identifier_like"
		case isPublicContact(text, value, loc[0], pageURL):
			c.suppress, c.reason = true, "public_contact"
		}
		candidates = append(candidates, c)
	}
	for _, loc := range ssnPattern.FindAllStringIndex(text, maxMatchesPerCategory) {
		value := text[loc[0]:loc[1]]
		if !validSSN(value) {
			continue
		}
		c := candidate{category: CategoryGovernmentID, start: loc[0], end: loc[1], value: value, conf: findings.ConfidenceHigh}
		if inRanges(loc[0], scriptRanges) || inRanges(loc[0], identifierRanges) {
			c.suppress, c.reason = true, "script_or_style_or_identifier"
		}
		candidates = append(candidates, c)
	}
	for _, loc := range ninoPattern.FindAllStringIndex(text, maxMatchesPerCategory) {
		value := text[loc[0]:loc[1]]
		c := candidate{category: CategoryGovernmentID, start: loc[0], end: loc[1], value: value, conf: findings.ConfidenceMedium}
		if inRanges(loc[0], scriptRanges) || inRanges(loc[0], identifierRanges) {
			c.suppress, c.reason = true, "script_or_style_or_identifier"
		}
		candidates = append(candidates, c)
	}
	// A Luhn-valid bare digit run is not enough evidence of a payment card.
	// Collect valid candidates first, then require per-candidate payment
	// context. This prevents a keyword that belongs to one card from
	// validating an unrelated card next to it.
	var cardCandidates []candidate
	for _, loc := range cardPattern.FindAllStringIndex(text, maxMatchesPerCategory) {
		value := text[loc[0]:loc[1]]
		if !validCard(value) {
			continue
		}
		c := candidate{category: CategoryCard, start: loc[0], end: loc[1], value: value, conf: findings.ConfidenceHigh}
		switch {
		case inRanges(loc[0], scriptRanges):
			c.suppress, c.reason = true, "script_or_style"
		case inRanges(loc[0], identifierRanges):
			c.suppress, c.reason = true, "identifier_like"
		case looksLikeTimestamp(text, loc[0], loc[1]):
			c.suppress, c.reason = true, "timestamp"
		}
		cardCandidates = append(cardCandidates, c)
	}
	applyCardContexts(text, cardCandidates)
	for _, c := range cardCandidates {
		if c.context == "payment" {
			candidates = append(candidates, c)
		}
	}
	for _, loc := range ibanPattern.FindAllStringIndex(text, maxMatchesPerCategory) {
		value := text[loc[0]:loc[1]]
		if !validIBAN(value) {
			continue
		}
		c := candidate{category: CategoryFinancial, start: loc[0], end: loc[1], value: value, conf: findings.ConfidenceMedium, context: "financial"}
		if inRanges(loc[0], scriptRanges) || inRanges(loc[0], identifierRanges) {
			c.suppress, c.reason = true, "script_or_style_or_identifier"
		}
		candidates = append(candidates, c)
	}
	for _, loc := range phonePattern.FindAllStringIndex(text, maxMatchesPerCategory) {
		value := text[loc[0]:loc[1]]
		if !validPhone(value, text, loc[0], loc[1]) {
			continue
		}
		c := candidate{category: CategoryPhone, start: loc[0], end: loc[1], value: value, conf: findings.ConfidenceMedium, context: "phone"}
		switch {
		case inRanges(loc[0], scriptRanges):
			c.suppress, c.reason = true, "script_or_style"
		case inRanges(loc[0], identifierRanges):
			c.suppress, c.reason = true, "identifier_like"
		case looksLikeTimestamp(text, loc[0], loc[1]):
			c.suppress, c.reason = true, "timestamp"
		}
		candidates = append(candidates, c)
	}
	candidates = removeOverlaps(candidates)
	return aggregate(candidates, text)
}

func aggregate(candidates []candidate, text string) ([]Match, []string) {
	type key struct {
		category Category
		context  string
		suppress bool
		reason   string
		value    string
	}
	groups := make(map[key][]candidate)
	for _, c := range candidates {
		// Keep distinct emails, phones, and cards separate so a finding's
		// masked sample and the raw value exposed by --show-pii always come
		// from the same literal candidate. Repeated occurrences of the same
		// value still aggregate into one match.
		identity := ""
		switch c.category {
		case CategoryEmail, CategoryPhone, CategoryCard:
			identity = strings.ToLower(c.value)
		}
		k := key{category: c.category, context: c.context, suppress: c.suppress, reason: c.reason, value: identity}
		groups[k] = append(groups[k], c)
	}
	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].category != keys[j].category {
			return keys[i].category < keys[j].category
		}
		if keys[i].suppress != keys[j].suppress {
			return !keys[i].suppress
		}
		if keys[i].reason != keys[j].reason {
			return keys[i].reason < keys[j].reason
		}
		if keys[i].context != keys[j].context {
			return keys[i].context < keys[j].context
		}
		return keys[i].value < keys[j].value
	})
	out := make([]Match, 0, len(keys))
	values := make([]string, 0, len(keys))
	for _, k := range keys {
		items := groups[k]
		sort.Slice(items, func(i, j int) bool { return items[i].start < items[j].start })
		first := items[0]
		out = append(out, Match{
			Category:   k.category,
			Count:      len(items),
			Sample:     mask(k.category, first.value),
			Line:       lineAt(text, first.start),
			Confidence: highestConfidence(items),
			Context:    k.context,
			Suppressed: k.suppress,
			Reason:     k.reason,
		})
		values = append(values, first.value)
	}
	return out, values
}

func highestConfidence(items []candidate) findings.Confidence {
	rank := func(c findings.Confidence) int {
		switch c {
		case findings.ConfidenceHigh:
			return 3
		case findings.ConfidenceMedium:
			return 2
		default:
			return 1
		}
	}
	best := findings.ConfidenceLow
	for _, item := range items {
		if rank(item.conf) > rank(best) {
			best = item.conf
		}
	}
	return best
}

func removeOverlaps(candidates []candidate) []candidate {
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].start != candidates[j].start {
			return candidates[i].start < candidates[j].start
		}
		if candidates[i].suppress != candidates[j].suppress {
			return !candidates[i].suppress
		}
		if categoryPriority(candidates[i].category) != categoryPriority(candidates[j].category) {
			return categoryPriority(candidates[i].category) > categoryPriority(candidates[j].category)
		}
		return candidates[i].end > candidates[j].end
	})
	out := make([]candidate, 0, len(candidates))
	for _, c := range candidates {
		if len(out) > 0 && c.start < out[len(out)-1].end {
			continue
		}
		out = append(out, c)
	}
	return out
}

func categoryPriority(category Category) int {
	switch category {
	case CategoryCard:
		return 5
	case CategoryFinancial:
		return 4
	case CategoryGovernmentID:
		return 3
	case CategoryEmail:
		return 2
	case CategoryPhone:
		return 1
	default:
		return 0
	}
}

func scriptStyleRanges(body []byte) []byteRange {
	tokenizer := html.NewTokenizer(bytes.NewReader(body))
	var ranges []byteRange
	offset := 0
	openTag := ""
	openStart := 0
	for {
		tokenType := tokenizer.Next()
		raw := tokenizer.Raw()
		if tokenType == html.ErrorToken {
			if openTag != "" {
				ranges = append(ranges, byteRange{start: openStart, end: len(body)})
			}
			return ranges
		}
		switch tokenType {
		case html.StartTagToken:
			name, _ := tokenizer.TagName()
			tag := strings.ToLower(string(name))
			if tag == "script" || tag == "style" {
				openTag = tag
				openStart = offset + len(raw)
			}
		case html.EndTagToken:
			name, _ := tokenizer.TagName()
			tag := strings.ToLower(string(name))
			if openTag == tag {
				ranges = append(ranges, byteRange{start: openStart, end: offset})
				openTag = ""
			}
		}
		offset += len(raw)
	}
}

func identifierLikeRanges(text string) []byteRange {
	var out []byteRange
	for _, loc := range uuidPattern.FindAllStringIndex(text, maxMatchesPerCategory) {
		out = append(out, byteRange{start: loc[0], end: loc[1]})
	}
	for _, loc := range hashPattern.FindAllStringIndex(text, maxMatchesPerCategory) {
		out = append(out, byteRange{start: loc[0], end: loc[1]})
	}
	return out
}

func inRanges(index int, ranges []byteRange) bool {
	for _, r := range ranges {
		if index >= r.start && index < r.end {
			return true
		}
	}
	return false
}

func validEmail(value string) bool {
	if len(value) > 254 || strings.Count(value, "@") != 1 {
		return false
	}
	parts := strings.SplitN(value, "@", 2)
	local, domain := parts[0], parts[1]
	if len(local) == 0 || len(local) > 64 || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return false
	}
	// A numeric-only local part is far more likely to be a year, version, or
	// identifier than a personal email address. Requiring at least one ASCII
	// letter keeps year-like tokens such as 2026@example.com out of findings.
	hasLetter := false
	for i := 0; i < len(local); i++ {
		c := local[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasLetter = true
			break
		}
	}
	if !hasLetter {
		return false
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

// validEmailToken rejects matches that are only a slice of a larger token.
// The regexp is intentionally left simple, so this check supplies the
// boundaries: an email must not be preceded or followed by another
// email-shaped byte, a Unicode letter/digit, or a fragment of a URL authority.
func validEmailToken(text string, start, end int) bool {
	if start < 0 || end > len(text) || start >= end {
		return false
	}
	if start > 0 {
		previous, _ := utf8.DecodeLastRuneInString(text[:start])
		if isEmailTokenRune(previous) {
			return false
		}
	}
	if end < len(text) {
		next, size := utf8.DecodeRuneInString(text[end:])
		switch {
		case next == '.' || next == '-':
			// Sentence punctuation may follow an address, but a dot or dash
			// followed by another token byte means the regexp stopped early.
			rest := text[end+size:]
			if rest != "" {
				after, _ := utf8.DecodeRuneInString(rest)
				if isEmailTokenRune(after) {
					return false
				}
			}
		case isEmailTokenRune(next):
			return false
		}
	}
	return !inURLUserInfo(text, start)
}

func isEmailTokenRune(r rune) bool {
	switch r {
	case '@', '.', '-', '_', '%', '+':
		return true
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// inURLUserInfo identifies the part before the at sign in a URL authority
// (for example https://2026@example.com/). That is a URL credential or
// userinfo value, not an email token.
func inURLUserInfo(text string, start int) bool {
	from := start
	for from > 0 && !isURLTokenBoundary(text[from-1]) {
		from--
	}
	token := text[from:start]
	scheme := strings.Index(token, "://")
	if scheme < 0 {
		if !strings.HasPrefix(token, "//") {
			return false
		}
		token = token[2:]
	} else {
		token = token[scheme+3:]
	}
	return !strings.ContainsAny(token, "/?#")
}

func isURLTokenBoundary(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\f', '\v', '"', '\'', '<', '>', '(', ')', '[', ']', '{', '}',
		',', ';', '=', '&', '?', '#':
		return true
	}
	return false
}

func validSSN(value string) bool {
	digits := strings.ReplaceAll(value, "-", "")
	if len(digits) != 9 {
		return false
	}
	if digits == "000000000" || digits[:3] == "000" || digits[3:5] == "00" || digits[5:] == "0000" {
		return false
	}
	return digits[:3] != "666" && digits[0] != '9'
}

func validPhone(value, text string, start, end int) bool {
	digits := digitsOnly(value)
	if len(digits) < 7 || len(digits) > 15 {
		return false
	}
	if allSameDigit(digits) {
		return false
	}
	if looksLikeDate(value) {
		return false
	}
	if !validPhoneToken(text, start, end) {
		return false
	}

	groups := phoneGroups(value)
	hasPlus := strings.HasPrefix(strings.TrimSpace(value), "+")
	hasParen := strings.ContainsAny(value, "()")
	labeled := hasPhoneContext(text, start)

	// A leading plus is the strongest international signal. A parenthesized
	// country or area code is also structural. Without either, require enough
	// grouped digits or an explicit phone label; a bare unlabeled run is an
	// identifier or price, not a phone number.
	if hasPlus {
		return true
	}
	if hasParen {
		return len(digits) >= 10
	}
	// Four-part dotted values without a plus or parentheses are too easy to
	// confuse with software build numbers such as 16.0.5517.1000. Require an
	// explicit phone label for this shape; ordinary three-part numbers remain
	// structural phone evidence.
	if !labeled && isFourPartDotted(value, groups) {
		return false
	}
	if len(groups) == 0 || isYearGroup(groups[0]) {
		return false
	}
	if len(groups) > 5 {
		return false
	}
	if len(digits) < 10 {
		return labeled
	}
	if len(digits) > 13 && !labeled {
		return false
	}
	if len(groups) < 2 {
		return labeled
	}
	return true
}

// validPhoneToken rejects a candidate that is only a slice of a larger
// identifier, URL, email, or numeric run. A trailing sentence period or dash
// is allowed, but not when it continues into another token.
func validPhoneToken(text string, start, end int) bool {
	if start < 0 || end > len(text) || start >= end {
		return false
	}
	if start > 0 {
		previous, _ := utf8.DecodeLastRuneInString(text[:start])
		if isPhoneTokenRune(previous) {
			return false
		}
		if previous == '-' || previous == '.' {
			before := rune(0)
			if start > 1 {
				before, _ = utf8.DecodeLastRuneInString(text[:start-1])
			}
			if unicode.IsLetter(before) || unicode.IsDigit(before) {
				return false
			}
		}
	}
	if end < len(text) {
		next, size := utf8.DecodeRuneInString(text[end:])
		switch {
		case next == '.' || next == '-':
			rest := text[end+size:]
			if rest != "" {
				after, _ := utf8.DecodeRuneInString(rest)
				if isPhoneTokenRune(after) {
					return false
				}
			}
		case isPhoneTokenRune(next):
			return false
		}
	}
	return true
}

func isPhoneTokenRune(r rune) bool {
	if unicode.IsLetter(r) || unicode.IsDigit(r) {
		return true
	}
	switch r {
	case '@', '_', '%', '+', '/', '\\':
		return true
	}
	return false
}

func phoneGroups(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r < '0' || r > '9' })
}

// isFourPartDotted reports whether value has four numeric groups separated by
// three dots. Unlabeled values of this shape are treated as version or build
// strings rather than phones.
func isFourPartDotted(value string, groups []string) bool {
	return len(groups) == 4 && strings.Count(value, ".") == 3
}

func isYearGroup(group string) bool {
	if len(group) != 4 {
		return false
	}
	year, err := strconv.Atoi(group)
	return err == nil && year >= 1900 && year <= 2100
}

// hasPhoneContext accepts a label only when it is on the same line and no
// other digit run or sentence boundary sits between the label and the value.
// This prevents "Phone:" for one number from labeling an unrelated number
// later in the window.
func hasPhoneContext(text string, start int) bool {
	lineStart := start
	for lineStart > 0 && text[lineStart-1] != '\n' && text[lineStart-1] != '\r' {
		lineStart--
	}
	from := start - 48
	if from < lineStart {
		from = lineStart
	}
	if from >= start {
		return false
	}
	before := text[from:start]
	for _, loc := range phoneContextPattern.FindAllStringIndex(before, -1) {
		gap := before[loc[1]:]
		if len(gap) > 24 || strings.ContainsAny(gap, "0123456789.!?;") {
			continue
		}
		return true
	}
	return false
}

// applyCardContexts accepts a payment keyword only when it appears on the
// same line before the card and after the previous card on that line. A
// keyword that belongs to one card therefore cannot also validate an
// unrelated Luhn-valid run next to it.
func applyCardContexts(text string, cards []candidate) {
	for i := range cards {
		lineStart := cards[i].start
		for lineStart > 0 && text[lineStart-1] != '\n' && text[lineStart-1] != '\r' {
			lineStart--
		}
		from := cards[i].start - 48
		if from < lineStart {
			from = lineStart
		}
		for j := range cards {
			if j != i && cards[j].end <= cards[i].start && cards[j].end > from {
				from = cards[j].end
			}
		}
		if from >= cards[i].start {
			continue
		}
		if cardContextPattern.MatchString(text[from:cards[i].start]) {
			cards[i].context = "payment"
		}
	}
}

func looksLikeTimestamp(text string, start, end int) bool {
	value := strings.TrimSpace(text[start:end])
	digits := digitsOnly(value)
	if value != digits || (len(digits) != 10 && len(digits) != 13) {
		return false
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return false
	}
	if len(digits) == 10 {
		if n < 946684800 || n > 2524608000 {
			return false
		}
	} else {
		if n < 946684800000 || n > 2524608000000 {
			return false
		}
	}
	from := start - 64
	if from < 0 {
		from = 0
	}
	context := strings.ToLower(text[from:start])
	for _, marker := range []string{"timestamp", "epoch", "created", "updated", "modified", "time", "date", "expires", "iat", "nbf"} {
		if strings.Contains(context, marker) {
			return true
		}
	}
	return len(digits) == 13
}

func looksLikeDate(value string) bool {
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == '-' || r == '/' || r == '.' || r == ' ' })
	if len(parts) != 3 {
		return false
	}
	nums := make([]int, 0, 3)
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return false
		}
		nums = append(nums, n)
	}
	return nums[0] >= 1900 && nums[0] <= 2100 && nums[1] >= 1 && nums[1] <= 12 && nums[2] >= 1 && nums[2] <= 31
}

func validCard(value string) bool {
	digits := digitsOnly(value)
	if len(digits) < 13 || len(digits) > 19 || allSameDigit(digits) {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

func validIBAN(value string) bool {
	value = strings.ReplaceAll(value, " ", "")
	if len(value) < 15 || len(value) > 34 {
		return false
	}
	rearranged := value[4:] + value[:4]
	var mod int
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		var n int
		switch {
		case c >= '0' && c <= '9':
			n = int(c - '0')
		case c >= 'A' && c <= 'Z':
			n = int(c-'A') + 10
		default:
			return false
		}
		if n < 10 {
			mod = (mod*10 + n) % 97
		} else {
			mod = (mod*100 + n) % 97
		}
	}
	return mod == 1
}

func allSameDigit(digits string) bool {
	if digits == "" {
		return true
	}
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			return false
		}
	}
	return true
}

func digitsOnly(value string) string {
	out := make([]byte, 0, len(value))
	for i := 0; i < len(value); i++ {
		if value[i] >= '0' && value[i] <= '9' {
			out = append(out, value[i])
		}
	}
	return string(out)
}

func mask(category Category, value string) string {
	switch category {
	case CategoryEmail:
		return redact.Email(value)
	case CategoryPhone:
		return phoneMask(value)
	case CategoryGovernmentID:
		return redact.Identifier(value)
	case CategoryCard:
		return cardMask(value)
	case CategoryFinancial:
		return redact.Financial(value)
	default:
		return "[redacted-pii]"
	}
}

// phoneMask preserves the value's punctuation and length, keeps a leading
// country code visible, and reveals only the final two digits. The sample is
// therefore structurally comparable with the unmasked value shown by
// --show-pii.
func phoneMask(value string) string {
	digits := digitsOnly(value)
	if len(digits) < 2 {
		return "[redacted-pii]"
	}
	keepPrefix := phonePrefixDigits(value)
	keepFromSuffix := len(digits) - 2
	out := []byte(value)
	seen := 0
	for i := 0; i < len(out); i++ {
		if out[i] < '0' || out[i] > '9' {
			continue
		}
		if seen >= keepPrefix && seen < keepFromSuffix {
			out[i] = '*'
		}
		seen++
	}
	return string(out)
}

// phonePrefixDigits returns how many leading digits belong to a visible
// international prefix: +1, +44, or a parenthesized +(91). It never returns
// more than three digits.
func phonePrefixDigits(value string) int {
	if !strings.HasPrefix(value, "+") {
		return 0
	}
	i := 1
	if i < len(value) && value[i] == '(' {
		count := 0
		for j := i + 1; j < len(value) && value[j] != ')'; j++ {
			if value[j] >= '0' && value[j] <= '9' {
				count++
			}
		}
		return count
	}
	count := 0
	for i < len(value) && count < 3 && value[i] >= '0' && value[i] <= '9' {
		count++
		i++
	}
	return count
}

// cardMask preserves separators and length while revealing only the final
// four digits.
func cardMask(value string) string {
	digits := digitsOnly(value)
	if len(digits) < 4 {
		return "[redacted-pii]"
	}
	keepFrom := len(digits) - 4
	out := []byte(value)
	seen := 0
	for i := 0; i < len(out); i++ {
		if out[i] < '0' || out[i] > '9' {
			continue
		}
		if seen < keepFrom {
			out[i] = '*'
		}
		seen++
	}
	return string(out)
}

func isPublicContact(text, value string, start int, pageURL string) bool {
	if pageURL != "" {
		if parsed, err := url.Parse(pageURL); err == nil {
			path := strings.ToLower(parsed.Path)
			for _, marker := range []string{"contact", "about", "support", "privacy", "legal", "imprint", "help", "company", "team", "press", "career", "jobs", "accessibility", "terms"} {
				if strings.Contains(path, marker) {
					return true
				}
			}
		}
	}
	local := strings.ToLower(strings.SplitN(value, "@", 2)[0])
	switch local {
	case "info", "support", "sales", "contact", "hello", "admin", "privacy", "legal",
		"security", "press", "jobs", "careers", "help", "team", "office", "billing",
		"abuse", "postmaster", "webmaster", "noreply", "no-reply":
		return true
	}
	from := start - 160
	if from < 0 {
		from = 0
	}
	to := start + 160
	if to > len(text) {
		to = len(text)
	}
	context := strings.ToLower(text[from:to])
	for _, marker := range []string{"contact us", "contact", "email us", "reach us", "get in touch", "customer service", "help center", "privacy policy", "legal notice", "imprint", "press", "media enquiries", "careers", "jobs"} {
		if strings.Contains(context, marker) {
			return true
		}
	}
	return false
}

func lineAt(text string, index int) int {
	if index < 0 {
		return 0
	}
	if index > len(text) {
		index = len(text)
	}
	return strings.Count(text[:index], "\n") + 1
}
