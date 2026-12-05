package terminal

import (
	"fmt"
	"os"
	"strings"
)

// ColorMode selects the terminal color depth. Detection is centralized here so
// the banner and finding output share exactly the same --no-color, NO_COLOR,
// TERM, and TTY policy.
type ColorMode int

const (
	ColorNone ColorMode = iota
	ColorBasic
	ColorANSI256
	ColorTrueColor
)

// Short aliases for callers that prefer the palette names directly.
const (
	None      = ColorNone
	Basic     = ColorBasic
	ANSI256   = ColorANSI256
	TrueColor = ColorTrueColor
)

// Compatibility aliases kept for internal callers and tests.
const (
	capNone = ColorNone
	capANSI = ColorBasic
	cap256  = ColorANSI256
	capTrue = ColorTrueColor
)

// DetectColorMode resolves the effective color mode from environment values,
// TTY state, and the --no-color flag. NO_COLOR is honored for any non-empty
// value; callers that use a lookup-based environment should represent an
// explicitly empty NO_COLOR as a non-empty sentinel, matching the NO_COLOR
// specification.
func DetectColorMode(env func(string) string, isTTY bool, noColorFlag bool) ColorMode {
	if env == nil {
		env = func(string) string { return "" }
	}
	if noColorFlag || !isTTY || strings.EqualFold(strings.TrimSpace(env("TERM")), "dumb") || env("NO_COLOR") != "" {
		return ColorNone
	}
	colorTerm := strings.ToLower(strings.TrimSpace(env("COLORTERM")))
	switch {
	case colorTerm == "truecolor" || colorTerm == "24bit":
		return ColorTrueColor
	case strings.Contains(strings.ToLower(env("TERM")), "256color"):
		return ColorANSI256
	default:
		return ColorBasic
	}
}

// detectCapabilities determines the highest color capability available from
// the process environment. It respects NO_COLOR (including an explicitly empty
// value) and non-TTY output.
func detectCapabilities() ColorMode {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return ColorNone
	}
	return DetectColorMode(os.Getenv, isTTY(), false)
}

// isTTY checks if stdout is connected to a terminal.
func isTTY() bool {
	f, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return f.Mode()&os.ModeCharDevice != 0
}

// colorPair holds a basic ANSI foreground code and an optional extended
// SGR parameter sequence used by 256-color and truecolor terminals.
type colorPair struct {
	code     int
	extended string
	res      string
}

// ANSI SGR foreground codes. Basic ANSI has no dedicated orange slot, so
// orange falls back to the normal yellow slot (33). Yellow uses bright yellow
// (93) so it stays visually distinct. Extended terminals use the dedicated
// orange values required by M3.
const (
	ansiGreen        = 32
	ansiOrange       = 33
	ansiBlue         = 34
	ansiGray         = 90
	ansiBrightRed    = 91
	ansiBrightYellow = 93

	// orange256 is the xterm 256-color orange and orangeTrue is #FF8C00.
	orange256  = "38;5;208"
	orangeTrue = "38;2;255;140;0"
)

// resetSeq returns the ANSI escape sequence for resetting color.
func resetSeq() string {
	return "\033[0m"
}

// ColorMap holds ANSI color codes for different finding dimensions.
// The map keys are the semantic values (status/severity/confidence strings)
// and the values are tuples of (SGR parameters, reset sequence).
type ColorMap struct {
	mode       ColorMode
	status     map[string]colorPair
	severity   map[string]colorPair
	confidence map[string]colorPair
	reset      string
}

// NewColorMap creates a ColorMap for the given color mode.
func NewColorMap(mode ColorMode) ColorMap {
	cm := ColorMap{
		mode:       mode,
		status:     make(map[string]colorPair),
		severity:   make(map[string]colorPair),
		confidence: make(map[string]colorPair),
		reset:      resetSeq(),
	}

	if mode == ColorNone {
		// No color capability: leave the maps empty so Color and its
		// dimension-specific helpers return the original value.
		return cm
	}

	// Each dimension has its own map. The same value can therefore mean
	// different things in different dimensions: "low" severity is blue while
	// "low" confidence is gray.
	cm.status["potential"] = colorPair{code: ansiBrightYellow, res: cm.reset} // Yellow
	cm.status["suspected"] = cm.orangePair()                                  // Orange
	cm.status["discovered"] = colorPair{code: ansiBlue, res: cm.reset}        // Blue
	cm.status["validated"] = colorPair{code: ansiGreen, res: cm.reset}        // Green (confirmed state)
	cm.status["confirmed"] = colorPair{code: ansiGreen, res: cm.reset}        // Green
	cm.status["inconclusive"] = colorPair{code: ansiGray, res: cm.reset}      // Gray
	cm.status["not_applicable"] = colorPair{code: ansiGray, res: cm.reset}    // Gray
	cm.status["error"] = colorPair{code: ansiBrightRed, res: cm.reset}        // Bright red

	cm.severity["informational"] = colorPair{code: ansiGray, res: cm.reset}  // Gray
	cm.severity["info"] = colorPair{code: ansiGray, res: cm.reset}           // Gray alias
	cm.severity["low"] = colorPair{code: ansiBlue, res: cm.reset}            // Blue
	cm.severity["medium"] = colorPair{code: ansiBrightYellow, res: cm.reset} // Yellow
	cm.severity["high"] = cm.orangePair()                                    // Orange
	cm.severity["critical"] = colorPair{code: ansiBrightRed, res: cm.reset}  // Bright red

	cm.confidence["low"] = colorPair{code: ansiGray, res: cm.reset}            // Gray
	cm.confidence["medium"] = colorPair{code: ansiBrightYellow, res: cm.reset} // Yellow
	cm.confidence["high"] = colorPair{code: ansiGreen, res: cm.reset}          // Green

	return cm
}

// orangePair returns the mode-appropriate orange. Basic terminals fall back to
// the normal yellow slot because they have no dedicated orange; 256-color and
// truecolor terminals get the exact M3 orange.
func (cm ColorMap) orangePair() colorPair {
	switch cm.mode {
	case ColorANSI256:
		return colorPair{extended: orange256, res: cm.reset}
	case ColorTrueColor:
		return colorPair{extended: orangeTrue, res: cm.reset}
	default:
		return colorPair{code: ansiOrange, res: cm.reset}
	}
}

// NewColorMapFor creates a basic-ANSI ColorMap after the caller has already
// resolved --no-color, NO_COLOR, and TTY state. Prefer NewColorMapForMode when
// the caller knows the detected color depth.
func NewColorMapFor(enabled bool) ColorMap {
	if !enabled {
		return NewColorMap(ColorNone)
	}
	return NewColorMap(ColorBasic)
}

// NewColorMapForMode creates a ColorMap for an already-detected color mode.
func NewColorMapForMode(mode ColorMode) ColorMap {
	return NewColorMap(mode)
}

// Color returns the ANSI-colored string for the given value and dimension.
// Lookup is case-insensitive and ignores surrounding whitespace; the original
// value is preserved in the output. Unknown values are returned unchanged so
// unexpected input never receives a stray color sequence.
func (cm ColorMap) Color(value string, dimension string) string {
	key := strings.ToLower(strings.TrimSpace(value))

	var pair colorPair
	var ok bool
	switch dimension {
	case "status":
		pair, ok = cm.status[key]
	case "severity":
		pair, ok = cm.severity[key]
	case "confidence":
		pair, ok = cm.confidence[key]
	}
	if !ok {
		return value
	}
	return fmt.Sprintf("\033[%sm%s%s", cm.sgrParams(pair), value, pair.res)
}

// sgrParams returns the SGR parameter string for a pair in the current mode.
func (cm ColorMap) sgrParams(pair colorPair) string {
	if pair.extended != "" && (cm.mode == ColorANSI256 || cm.mode == ColorTrueColor) {
		return pair.extended
	}
	return fmt.Sprintf("%d", pair.code)
}

// Status returns the colored status string.
func (cm ColorMap) Status(value string) string {
	return cm.Color(value, "status")
}

// Severity returns the colored severity string.
func (cm ColorMap) Severity(value string) string {
	return cm.Color(value, "severity")
}

// Confidence returns the colored confidence string.
func (cm ColorMap) Confidence(value string) string {
	return cm.Color(value, "confidence")
}

// StatusLabel returns the formatted status label like "[POTENTIAL]".
func (cm ColorMap) StatusLabel(value string) string {
	colored := cm.Color(value, "status")
	return fmt.Sprintf("[%s]", colored)
}

// SeverityLabel returns the formatted severity label.
func (cm ColorMap) SeverityLabel(value string) string {
	colored := cm.Color(value, "severity")
	return colored
}

// ConfidenceLabel returns the formatted confidence label.
func (cm ColorMap) ConfidenceLabel(value string) string {
	colored := cm.Color(value, "confidence")
	return colored
}

// IsColorEnabled checks whether ANSI colors should be emitted for the
// current terminal configuration. This respects NO_COLOR and non-TTY
// output. The --no-color flag should be checked by the caller.
func IsColorEnabled() bool {
	return detectCapabilities() != ColorNone
}

// StripANSI removes all ANSI escape sequences from a string. It understands
// CSI, OSC (including OSC 8 hyperlinks), and two-byte escapes, and consumes an
// unterminated sequence to the end of the string.
func StripANSI(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			i = skipEscapeSequence(s, i)
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// skipEscapeSequence returns the index after a complete ESC sequence. It
// understands CSI (ESC [ ... final), OSC (ESC ] ... BEL or ST), and simple
// two-byte escapes. An unterminated sequence consumes the rest of the value.
func skipEscapeSequence(value string, start int) int {
	if start+1 >= len(value) {
		return len(value)
	}
	switch value[start+1] {
	case '[':
		for i := start + 2; i < len(value); i++ {
			if value[i] >= 0x40 && value[i] <= 0x7e {
				return i + 1
			}
		}
		return len(value)
	case ']':
		for i := start + 2; i < len(value); i++ {
			if value[i] == 0x07 {
				return i + 1
			}
			if value[i] == 0x1b && i+1 < len(value) && value[i+1] == '\\' {
				return i + 2
			}
		}
		return len(value)
	default:
		return start + 2
	}
}

// SummaryData holds the data needed to render a scan summary.
type SummaryData struct {
	// Scan metadata
	PagesCrawled int
	Endpoints    int
	Forms        int
	JavaScript   int

	// Status counts (using finding status strings)
	StatusDiscovered    int
	StatusSuspected     int
	StatusPotential     int
	StatusValidated     int
	StatusInconclusive  int
	StatusNotApplicable int

	// Severity counts (using severity strings)
	SeverityCritical      int
	SeverityHigh          int
	SeverityMedium        int
	SeverityLow           int
	SeverityInformational int

	// Confidence counts (using confidence strings)
	ConfidenceHigh   int
	ConfidenceMedium int
	ConfidenceLow    int
}

// SummaryFormatter formats a scan summary for terminal display with optional colors.
type SummaryFormatter struct {
	cm      ColorMap
	mode    ColorMode
	quiet   bool
	noColor bool
}

// NewSummaryFormatter creates a new SummaryFormatter.
func NewSummaryFormatter(mode ColorMode, quiet, noColor bool) *SummaryFormatter {
	cm := NewColorMap(mode)
	return &SummaryFormatter{
		cm:      cm,
		mode:    mode,
		quiet:   quiet,
		noColor: noColor,
	}
}

// Format renders the scan summary using provided counts. Color is applied
// when the terminal supports it and --no-color is not set.
func (sf *SummaryFormatter) Format(data SummaryData) string {
	var lines []string

	showColor := !sf.noColor && !sf.quiet && sf.mode != ColorNone

	lines = append(lines, "SCAN SUMMARY")
	lines = append(lines, fmt.Sprintf("Pages Crawled        : %d", data.PagesCrawled))
	lines = append(lines, fmt.Sprintf("Endpoints Discovered : %d", data.Endpoints))
	lines = append(lines, fmt.Sprintf("Forms Analyzed       : %d", data.Forms))
	lines = append(lines, fmt.Sprintf("JavaScript Analyzed  : %d", data.JavaScript))

	lines = append(lines, "")

	lines = append(lines, "FINDING SUMMARY")

	// Status counts with optional coloring
	statusLabels := []struct {
		key     string
		label   string
		colored bool
	}{
		{"discovered", "Discovered", showColor},
		{"suspected", "Suspected", showColor},
		{"potential", "Potential", showColor},
		{"validated", "Validated", showColor},
		{"inconclusive", "Inconclusive", showColor},
		{"not_applicable", "Not Applicable", showColor},
	}

	for _, sl := range statusLabels {
		count := 0
		switch sl.key {
		case "discovered":
			count = data.StatusDiscovered
		case "suspected":
			count = data.StatusSuspected
		case "potential":
			count = data.StatusPotential
		case "validated":
			count = data.StatusValidated
		case "inconclusive":
			count = data.StatusInconclusive
		case "not_applicable":
			count = data.StatusNotApplicable
		}
		if showColor && sl.colored {
			lines = append(lines, sf.cm.StatusLabel(sl.key)+" : "+fmt.Sprintf("%d", count))
		} else {
			lines = append(lines, sl.label+": "+fmt.Sprintf("%d", count))
		}
	}

	lines = append(lines, "")

	// Severity counts
	severityLabels := []string{"Critical", "High", "Medium", "Low", "Informational"}
	for _, name := range severityLabels {
		count := 0
		switch name {
		case "Critical":
			count = data.SeverityCritical
		case "High":
			count = data.SeverityHigh
		case "Medium":
			count = data.SeverityMedium
		case "Low":
			count = data.SeverityLow
		case "Informational":
			count = data.SeverityInformational
		}
		lines = append(lines, name+": "+fmt.Sprintf("%d", count))
	}

	lines = append(lines, "")

	// Confidence counts
	confidenceLabels := []string{"High", "Medium", "Low"}
	for _, name := range confidenceLabels {
		count := 0
		switch name {
		case "High":
			count = data.ConfidenceHigh
		case "Medium":
			count = data.ConfidenceMedium
		case "Low":
			count = data.ConfidenceLow
		}
		lines = append(lines, name+": "+fmt.Sprintf("%d", count))
	}

	return strings.Join(lines, "\n")
}

// FindingDisplay represents a single finding for terminal output.
type FindingDisplay struct {
	ID          string
	Module      string
	Title       string
	URL         string
	Method      string
	Parameter   string
	Status      string // status as string (e.g., "potential", "validated")
	Severity    string // severity as string (e.g., "medium", "high")
	Confidence  string // confidence as string (e.g., "medium", "high")
	Evidence    string // evidence summary
	Remediation string // remediation text
}

// Display renders the finding for terminal output with optional coloring.
func (fd *FindingDisplay) Display(cm ColorMap) string {
	var lines []string

	// Status line with colorized label
	statusLabel := cm.StatusLabel(fd.Status)
	lines = append(lines, statusLabel+" "+fd.Title)

	// Module
	lines = append(lines, "Module: "+fd.Module)

	// URL
	lines = append(lines, "URL: "+fd.URL)

	// Method
	lines = append(lines, "Method: "+fd.Method)

	// Parameter
	if fd.Parameter != "" {
		lines = append(lines, "Parameter: "+fd.Parameter)
	}

	// Severity with color
	lines = append(lines, "Severity: "+cm.Severity(fd.Severity))

	// Confidence with color
	lines = append(lines, "Confidence: "+cm.Confidence(fd.Confidence))

	// Evidence
	if fd.Evidence != "" {
		lines = append(lines, "Evidence: "+fd.Evidence)
	}
	if fd.Remediation != "" {
		lines = append(lines, "Remediation: "+fd.Remediation)
	}

	return strings.Join(lines, "\n")
}
