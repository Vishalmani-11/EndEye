package pii

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// The randomized harness validates two properties that ordinary table tests
// miss:
//   - every reported value is exactly one planted value of that category, with
//     no cross-token or cross-number contamination; and
//   - the masked sample has the same length and formatting skeleton as the
//     value reported by --show-pii, keeps the phone country prefix, and keeps
//     only the final digits.
//
// It is deterministic: the same seed always generates the same cases.
type harnessCase struct {
	body   string
	emails map[string]string // value -> value
	phones map[string]string // digit string -> exact raw value
	cards  map[string]string // digit string -> exact raw value
}

func TestPIIRandomizedHarness(t *testing.T) {
	const iterations = 1200
	rng := rand.New(rand.NewSource(20261207))
	failureCount := 0
	kindCounts := make(map[string]int)
	var failures []string
	for i := 0; i < iterations; i++ {
		tc := generateHarnessCase(rng, i)
		for _, failure := range runHarnessCase(tc) {
			failureCount++
			kind := failure
			if bracket := strings.IndexByte(kind, ']'); bracket >= 0 {
				kind = kind[:bracket+1]
			}
			kindCounts[kind]++
			if len(failures) < 25 {
				failures = append(failures, fmt.Sprintf("case %d: %s\ninput: %s", i, failure, tc.body))
			}
		}
	}
	if failureCount != 0 {
		kinds := make([]string, 0, len(kindCounts))
		for kind, count := range kindCounts {
			kinds = append(kinds, fmt.Sprintf("%s=%d", kind, count))
		}
		sort.Strings(kinds)
		t.Fatalf("randomized PII harness: %d failure(s) across %d cases (%s)\n%s",
			failureCount, iterations, strings.Join(kinds, ", "), strings.Join(failures, "\n\n"))
	}
	t.Logf("randomized PII harness: %d cases, 0 failures", iterations)
}

func runHarnessCase(tc harnessCase) []string {
	var failures []string
	fail := func(format string, args ...any) {
		failures = append(failures, fmt.Sprintf(format, args...))
	}
	seenEmails := make(map[string]bool)
	seenPhones := make(map[string]bool)
	seenCards := make(map[string]bool)

	for _, match := range UnmaskedMatches([]byte(tc.body), "") {
		switch match.Match.Category {
		case CategoryEmail:
			if _, ok := tc.emails[match.Value]; !ok {
				fail("[unexpected] email value %q is not one of the planted emails %v", match.Value, sortedKeys(tc.emails))
				continue
			}
			if problem := checkEmailMask(match.Value, match.Match.Sample); problem != "" {
				fail("[mask] email %q: %s", match.Value, problem)
			}
			seenEmails[match.Value] = true
		case CategoryPhone:
			digits := digitsOnly(match.Value)
			want, ok := tc.phones[digits]
			if !ok {
				fail("[unexpected] phone value %q (digits %q) is not one of the planted phones %v",
					match.Value, digits, sortedKeys(tc.phones))
				continue
			}
			if match.Value != want {
				fail("[wrong-value] phone value %q does not match planted formatting %q", match.Value, want)
			}
			if problem := checkPhoneMask(match.Value, match.Match.Sample); problem != "" {
				fail("[mask] phone %q: %s", match.Value, problem)
			}
			seenPhones[digits] = true
		case CategoryCard:
			digits := digitsOnly(match.Value)
			want, ok := tc.cards[digits]
			if !ok {
				fail("[unexpected] card value %q (digits %q) is not one of the planted payment-context cards %v",
					match.Value, digits, sortedKeys(tc.cards))
				continue
			}
			if match.Value != want {
				fail("[wrong-value] card value %q does not match planted formatting %q", match.Value, want)
			}
			if problem := checkCardMask(match.Value, match.Match.Sample); problem != "" {
				fail("[mask] card %q: %s", match.Value, problem)
			}
			seenCards[digits] = true
		default:
			fail("[category] unexpected category %q with value %q", match.Match.Category, match.Value)
		}
	}
	for email := range tc.emails {
		if !seenEmails[email] {
			fail("[missing] planted email %q was not reported", email)
		}
	}
	for digits := range tc.phones {
		if !seenPhones[digits] {
			fail("[missing] planted phone with digits %q was not reported", digits)
		}
	}
	for digits := range tc.cards {
		if !seenCards[digits] {
			fail("[missing] planted card with digits %q was not reported", digits)
		}
	}
	return failures
}

func generateHarnessCase(rng *rand.Rand, index int) harnessCase {
	tc := harnessCase{
		emails: make(map[string]string),
		phones: make(map[string]string),
		cards:  make(map[string]string),
	}
	var segments []string
	segments = append(segments, randomNoise(rng))

	switch index % 7 {
	case 0: // email near copyright years and unrelated numbers
		segments = append(segments, "© 2026 Company")
		email := randomEmail(rng)
		segments = append(segments, "Profile: "+email)
		tc.emails[email] = email
		segments = append(segments, "Archive 2027 item 99887766")
	case 1: // genuine phone with realistic formatting and nearby noise
		phone := randomPhone(rng)
		segments = append(segments, phone.prefix+phone.raw)
		tc.phones[digitsOnly(phone.raw)] = phone.raw
		segments = append(segments, "© 2026 Price $19.99 SKU-2026-0042")
	case 2: // genuine card with payment context and non-card noise
		card := randomCard(rng)
		segments = append(segments, randomCardContext(rng)+" "+card.raw)
		tc.cards[digitsOnly(card.raw)] = card.raw
		segments = append(segments, "Price $19.99 SKU-2026-0042 Product ID 99887766")
	case 3: // adversarial email cross-token cases
		segments = append(segments, "© 2026 Company")
		segments = append(segments, `<a href="https://2026@example-shop.test/archive">archive</a>`)
		segments = append(segments, `<span>2026</span><span>@example-shop.test</span>`)
		email := "alice@example-shop.test"
		segments = append(segments, "Profile: "+email)
		tc.emails[email] = email
		segments = append(segments, "Archive 2026")
	case 4: // noise only: no category may fire
		segments = append(segments, "Product price 4111111111111111 SKU-2026-0042 Product ID 99887766")
		segments = append(segments, "Company cardboard Japanese 4111111111111111")
		segments = append(segments, "Unlabeled 9150870543 and 2026 91508 70543 and 3782 822463 10005")
		segments = append(segments, "Version-like 1.2.3.4.5.6.7.8.9.10")
		segments = append(segments, "alice@example.com2 alice@example.com_logo 2026@example-shop.test")
		segments = append(segments, `alice<span>@</span>example.com bob&#64;example.com carol@example&#46;com`)
	case 5: // phone cross-token cases plus one genuine formatted phone
		segments = append(segments, "Phone: 2026 91508 70543")
		segments = append(segments, "Unlabeled 9150870543")
		phone := randomPhone(rng)
		segments = append(segments, phone.prefix+phone.raw)
		tc.phones[digitsOnly(phone.raw)] = phone.raw
		segments = append(segments, "Archive 2027 item 99887766")
	case 6: // card false context plus one genuine payment-context card
		segments = append(segments, "Company cardboard Japanese 4111111111111111")
		card := randomCard(rng)
		segments = append(segments, randomCardContext(rng)+" "+card.raw)
		tc.cards[digitsOnly(card.raw)] = card.raw
		segments = append(segments, "Product price 4111111111111111 SKU-2026-0042")
	}
	segments = append(segments, randomAddressLike(rng))

	for i := range segments {
		segments[i] = wrapHarnessSegment(rng, segments[i])
	}
	tc.body = "<html><body>\n" + strings.Join(segments, "\n") + "\n</body></html>"
	return tc
}

type harnessPhone struct {
	prefix string
	raw    string
}

func randomPhone(rng *rand.Rand) harnessPhone {
	phones := []harnessPhone{
		{raw: "+(91) 91508 70543"},
		{raw: "+1 (415) 555-0199"},
		{raw: "+44 20 7946 0958"},
		{raw: "+49 30 123456"},
		{raw: "(415) 555-0199"},
		{raw: "415-555-0199"},
		{raw: "415.555.0199"},
		{raw: "+919150870543"},
		{raw: "+1-415-555-0199"},
		{prefix: "Phone: ", raw: "9150870543"},
		{prefix: "Tel: ", raw: "91508 70543"},
	}
	return phones[rng.Intn(len(phones))]
}

type harnessCard struct{ raw string }

func randomCard(rng *rand.Rand) harnessCard {
	cards := []harnessCard{
		{raw: "4111 1111 1111 1111"},
		{raw: "4111111111111111"},
		{raw: "5555 5555 5555 4444"},
		{raw: "3782 822463 10005"},
	}
	return cards[rng.Intn(len(cards))]
}

func randomCardContext(rng *rand.Rand) string {
	contexts := []string{
		"Pay with card",
		"Card number:",
		"Checkout payment",
		"Visa billing",
		"Mastercard payment",
	}
	return contexts[rng.Intn(len(contexts))]
}

func randomEmail(rng *rand.Rand) string {
	emails := []string{
		"alice@example.com",
		"bob.smith+tag@mail.example.co.uk",
		"carol@sub.example.org",
		"dave.2026@example.net",
	}
	return emails[rng.Intn(len(emails))]
}

func randomNoise(rng *rand.Rand) string {
	noise := []string{
		"© 2026 Company",
		"Price $19.99",
		"SKU-2026-0042",
		"Product ID 99887766",
		"Version 2.7.1",
		"Order 20260042",
		"Street 12, 10115 Berlin",
		"rue de la Paix 8, 75002 Paris",
		"Archive 2027",
	}
	return noise[rng.Intn(len(noise))]
}

func randomAddressLike(rng *rand.Rand) string {
	addresses := []string{
		"10115 Berlin, Deutschland",
		"75002 Paris, France",
		"東京都渋谷区1-2-3",
		"Straße 12, 10115 Berlin",
	}
	return addresses[rng.Intn(len(addresses))]
}

func wrapHarnessSegment(rng *rand.Rand, segment string) string {
	switch rng.Intn(4) {
	case 0:
		return "<p>" + segment + "</p>"
	case 1:
		return "<div>" + segment + "</div>"
	case 2:
		return "<span>" + segment + "</span>"
	default:
		return segment
	}
}

func checkEmailMask(value, sample string) string {
	if sample == "" || strings.Contains(sample, value) {
		return fmt.Sprintf("sample %q is empty or contains the full value", sample)
	}
	at := strings.LastIndexByte(value, '@')
	if at <= 0 {
		return "value has no usable at sign"
	}
	local, domain := value[:at], value[at+1:]
	dot := strings.LastIndexByte(domain, '.')
	if dot <= 0 {
		return "value has no usable domain suffix"
	}
	wantPrefix := string(local[0]) + "***@" + string(domain[0]) + "***"
	if !strings.HasPrefix(sample, wantPrefix) || !strings.HasSuffix(sample, domain[dot:]) {
		return fmt.Sprintf("sample %q does not retain the expected masked shape %q...%q", sample, wantPrefix, domain[dot:])
	}
	return ""
}

func checkPhoneMask(value, sample string) string {
	if len(sample) != len(value) {
		return fmt.Sprintf("sample %q length %d does not match value length %d", sample, len(sample), len(value))
	}
	if sample == value {
		return "sample reveals the full value"
	}
	prefixEnd := harnessPhonePrefixEnd(value)
	lastTwo := len(value) - 2
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			if sample[i] != value[i] {
				return fmt.Sprintf("sample %q does not preserve non-digit formatting at byte %d", sample, i)
			}
			continue
		}
		want := byte('*')
		if i < prefixEnd || i >= lastTwo {
			want = value[i]
		}
		if sample[i] != want {
			return fmt.Sprintf("sample %q digit %d = %q, want %q (prefixEnd=%d)", sample, i, sample[i], want, prefixEnd)
		}
	}
	return ""
}

func checkCardMask(value, sample string) string {
	if len(sample) != len(value) {
		return fmt.Sprintf("sample %q length %d does not match value length %d", sample, len(sample), len(value))
	}
	if sample == value {
		return "sample reveals the full value"
	}
	digits := 0
	for i := 0; i < len(value); i++ {
		if value[i] >= '0' && value[i] <= '9' {
			digits++
		}
	}
	keepFrom := digits - 4
	seen := 0
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			if sample[i] != value[i] {
				return fmt.Sprintf("sample %q does not preserve non-digit formatting at byte %d", sample, i)
			}
			continue
		}
		want := byte('*')
		if seen >= keepFrom {
			want = value[i]
		}
		if sample[i] != want {
			return fmt.Sprintf("sample %q digit %d = %q, want %q", sample, i, sample[i], want)
		}
		seen++
	}
	return ""
}

// harnessPhonePrefixEnd mirrors the expected public mask prefix: a leading
// plus, a parenthesized country code, or up to three leading country-code
// digits. The harness keeps this local so it compiles and fails against the
// old mask implementation before the fix exists.
func harnessPhonePrefixEnd(value string) int {
	if value == "" || value[0] != '+' {
		return 0
	}
	i := 1
	if i < len(value) && value[i] == '(' {
		if close := strings.IndexByte(value[i:], ')'); close >= 0 {
			return i + close + 1
		}
	}
	for count := 0; i < len(value) && count < 3 && value[i] >= '0' && value[i] <= '9'; i++ {
		count++
	}
	return i
}

func sortedKeys(values map[string]string) []string {
	out := make([]string, 0, len(values))
	for key := range values {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}
