package reporting

import (
	"sort"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/findings"
)

// reportText sanitizes a target-controlled value for every report sink. It
// removes ANSI/OSC sequences and control characters, so JSON, HTML, and TXT
// reports cannot carry terminal escapes or forged lines.
func reportText(value string) string {
	return findings.SanitizeDisplay(value)
}

// reportStrings sanitizes a slice without aliasing the caller's backing array.
func reportStrings(values []string) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = reportText(value)
	}
	return out
}

// reportStringMap sanitizes both keys and values of a string map.
func reportStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[reportText(key)] = reportText(value)
	}
	return out
}

// sanitizeJSONValue recursively sanitizes the dynamic values placed in a JSON
// report finding map. Non-string values (counts, booleans) are unchanged.
func sanitizeJSONValue(value interface{}) interface{} {
	switch typed := value.(type) {
	case string:
		return reportText(typed)
	case []string:
		return reportStrings(typed)
	case map[string]string:
		return reportStringMap(typed)
	case map[string]interface{}:
		out := make(map[string]interface{}, len(typed))
		for key, item := range typed {
			out[reportText(key)] = sanitizeJSONValue(item)
		}
		return out
	default:
		return value
	}
}

// sanitizeJSONFindings returns a sanitized copy of the finding maps.
func sanitizeJSONFindings(items []map[string]interface{}) []map[string]interface{} {
	if items == nil {
		return nil
	}
	out := make([]map[string]interface{}, len(items))
	for i, item := range items {
		sanitized, _ := sanitizeJSONValue(item).(map[string]interface{})
		out[i] = sanitized
	}
	return out
}

// sortedStringKeys returns map keys in deterministic order for text and HTML
// reports. Map iteration order is otherwise randomized.
func sortedStringKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// sanitizeCountMap sanitizes string keys of a count map.
func sanitizeCountMap(values map[string]int) map[string]int {
	if values == nil {
		return nil
	}
	out := make(map[string]int, len(values))
	for key, value := range values {
		out[reportText(key)] = value
	}
	return out
}

// sanitizeFindingStats returns a sanitized copy of the finding statistics.
func sanitizeFindingStats(stats *FindingStats) *FindingStats {
	if stats == nil {
		return nil
	}
	return &FindingStats{
		StatusCounts:     sanitizeCountMap(stats.StatusCounts),
		SeverityCounts:   sanitizeCountMap(stats.SeverityCounts),
		ConfidenceCounts: sanitizeCountMap(stats.ConfidenceCounts),
	}
}

// classToken converts a status/severity/confidence value into a CSS-safe class
// token. Unknown values become "unknown" so target-controlled text can never
// become part of an attribute beyond an allowlisted token.
func classToken(value string, allowed ...string) string {
	normalized := strings.ToLower(strings.TrimSpace(value))
	normalized = strings.ReplaceAll(normalized, "_", "-")
	for _, candidate := range allowed {
		if normalized == candidate {
			return normalized
		}
	}
	return "unknown"
}
