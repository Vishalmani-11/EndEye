package terminal

import (
	"fmt"
	"strings"
	"testing"
)

func wantColor(code int, value string) string {
	return fmt.Sprintf("\x1b[%dm%s\x1b[0m", code, value)
}

func TestColorMapStatusMappings(t *testing.T) {
	cm := NewColorMapFor(true)
	tests := []struct {
		name  string
		value string
		code  int
	}{
		{"potential yellow", "potential", ansiBrightYellow},
		{"suspected orange", "suspected", ansiOrange},
		{"discovered blue", "discovered", ansiBlue},
		{"confirmed green", "confirmed", ansiGreen},
		{"validated is the confirmed state", "validated", ansiGreen},
		{"inconclusive gray", "inconclusive", ansiGray},
		{"not applicable gray", "not_applicable", ansiGray},
		{"error bright red", "error", ansiBrightRed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, want := cm.Status(tt.value), wantColor(tt.code, tt.value); got != want {
				t.Fatalf("Status(%q) = %q, want %q", tt.value, got, want)
			}
		})
	}
}

func TestColorMapSeverityMappings(t *testing.T) {
	cm := NewColorMapFor(true)
	tests := []struct {
		name  string
		value string
		code  int
	}{
		{"critical bright red", "critical", ansiBrightRed},
		{"high orange", "high", ansiOrange},
		{"medium yellow", "medium", ansiBrightYellow},
		{"low blue", "low", ansiBlue},
		{"informational gray", "informational", ansiGray},
		{"info gray alias", "info", ansiGray},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, want := cm.Severity(tt.value), wantColor(tt.code, tt.value); got != want {
				t.Fatalf("Severity(%q) = %q, want %q", tt.value, got, want)
			}
		})
	}
}

func TestColorMapConfidenceMappings(t *testing.T) {
	cm := NewColorMapFor(true)
	tests := []struct {
		name  string
		value string
		code  int
	}{
		{"low gray", "low", ansiGray},
		{"medium yellow", "medium", ansiBrightYellow},
		{"high green", "high", ansiGreen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, want := cm.Confidence(tt.value), wantColor(tt.code, tt.value); got != want {
				t.Fatalf("Confidence(%q) = %q, want %q", tt.value, got, want)
			}
		})
	}
}

func TestColorMapDimensionsAreIndependent(t *testing.T) {
	cm := NewColorMapFor(true)
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"low severity blue", cm.Severity("low"), wantColor(ansiBlue, "low")},
		{"low confidence gray", cm.Confidence("low"), wantColor(ansiGray, "low")},
		{"high severity orange", cm.Severity("high"), wantColor(ansiOrange, "high")},
		{"high confidence green", cm.Confidence("high"), wantColor(ansiGreen, "high")},
		{"medium severity yellow", cm.Severity("medium"), wantColor(ansiBrightYellow, "medium")},
		{"medium confidence yellow", cm.Confidence("medium"), wantColor(ansiBrightYellow, "medium")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("%s = %q, want %q", tt.name, tt.got, tt.want)
			}
		})
	}
}

func TestColorMapNormalizesCaseAndWhitespace(t *testing.T) {
	cm := NewColorMapFor(true)
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"uppercase status", cm.Status("POTENTIAL"), wantColor(ansiBrightYellow, "POTENTIAL")},
		{"mixed case severity", cm.Severity("High"), wantColor(ansiOrange, "High")},
		{"padded confidence", cm.Confidence("  low  "), wantColor(ansiGray, "  low  ")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("%s = %q, want %q", tt.name, tt.got, tt.want)
			}
		})
	}
}

func TestColorMapUnknownValuesRemainPlain(t *testing.T) {
	cm := NewColorMapFor(true)
	for _, dimension := range []string{"status", "severity", "confidence", "unknown"} {
		for _, value := range []string{"mystery", "", "not-a-real-value", "potentially"} {
			got := cm.Color(value, dimension)
			if got != value {
				t.Fatalf("Color(%q, %q) = %q, want original value", value, dimension, got)
			}
			if strings.Contains(got, "\x1b[") {
				t.Fatalf("unknown value %q in %q contains ANSI: %q", value, dimension, got)
			}
		}
	}
}

func TestColorMapDisabledReturnsPlainValues(t *testing.T) {
	values := []string{
		"potential", "suspected", "discovered", "confirmed", "validated",
		"inconclusive", "not_applicable", "low", "medium", "high", "critical",
		"informational", "info", "mystery",
	}
	for _, cm := range []ColorMap{NewColorMapFor(false), NewColorMap(capNone)} {
		for _, dimension := range []string{"status", "severity", "confidence"} {
			for _, value := range values {
				got := cm.Color(value, dimension)
				if got != value {
					t.Fatalf("disabled Color(%q, %q) = %q, want original value", value, dimension, got)
				}
				if strings.Contains(got, "\x1b[") {
					t.Fatalf("disabled Color(%q, %q) contains ANSI: %q", value, dimension, got)
				}
			}
		}
	}
}

func TestColorMapUsesCompleteANSISequences(t *testing.T) {
	cm := NewColorMapFor(true)
	for _, got := range []string{
		cm.Status("potential"),
		cm.Severity("high"),
		cm.Confidence("high"),
	} {
		if !strings.HasPrefix(got, "\x1b[") || !strings.HasSuffix(got, "\x1b[0m") {
			t.Fatalf("ANSI sequence is malformed: %q", got)
		}
	}
}

func TestSummaryFormatterUsesCanonicalStatusKeys(t *testing.T) {
	sf := NewSummaryFormatter(capANSI, false, false)
	out := sf.Format(SummaryData{StatusPotential: 2})
	if !strings.Contains(out, "\x1b[93mpotential\x1b[0m") {
		t.Fatalf("summary status was not colored with the potential mapping: %q", out)
	}
	if strings.Contains(out, "statusPotential") {
		t.Fatalf("summary leaked the internal camelCase status key: %q", out)
	}
}

func TestOrangeUsesModeAppropriateSequence(t *testing.T) {
	tests := []struct {
		name string
		mode ColorMode
		want string
	}{
		{"basic falls back to yellow", ColorBasic, "\x1b[33msuspected\x1b[0m"},
		{"256 color orange", ColorANSI256, "\x1b[38;5;208msuspected\x1b[0m"},
		{"truecolor orange", ColorTrueColor, "\x1b[38;2;255;140;0msuspected\x1b[0m"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cm := NewColorMap(tt.mode)
			if got := cm.Status("suspected"); got != tt.want {
				t.Fatalf("Status(suspected) = %q, want %q", got, tt.want)
			}
			wantSeverity := strings.Replace(tt.want, "suspected", "high", 1)
			if got := cm.Severity("high"); got != wantSeverity {
				t.Fatalf("Severity(high) = %q, want %q", got, wantSeverity)
			}
		})
	}
}

func TestDetectColorMode(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		isTTY   bool
		noColor bool
		want    ColorMode
	}{
		{name: "truecolor COLORTERM", env: map[string]string{"COLORTERM": "truecolor", "TERM": "xterm-256color"}, isTTY: true, want: ColorTrueColor},
		{name: "24bit COLORTERM", env: map[string]string{"COLORTERM": "24bit", "TERM": "xterm"}, isTTY: true, want: ColorTrueColor},
		{name: "256 term", env: map[string]string{"TERM": "screen-256color"}, isTTY: true, want: ColorANSI256},
		{name: "basic term", env: map[string]string{"TERM": "xterm"}, isTTY: true, want: ColorBasic},
		{name: "empty env", env: map[string]string{}, isTTY: true, want: ColorBasic},
		{name: "no tty", env: map[string]string{"COLORTERM": "truecolor"}, isTTY: false, want: ColorNone},
		{name: "no color flag", env: map[string]string{"COLORTERM": "truecolor"}, isTTY: true, noColor: true, want: ColorNone},
		{name: "NO_COLOR any value", env: map[string]string{"NO_COLOR": "1", "COLORTERM": "truecolor"}, isTTY: true, want: ColorNone},
		{name: "TERM dumb", env: map[string]string{"TERM": "dumb", "COLORTERM": "truecolor"}, isTTY: true, want: ColorNone},
		{name: "TERM DUMB case insensitive", env: map[string]string{"TERM": "DUMB"}, isTTY: true, want: ColorNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := func(key string) string { return tt.env[key] }
			if got := DetectColorMode(env, tt.isTTY, tt.noColor); got != tt.want {
				t.Fatalf("DetectColorMode() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStripANSI(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "csi", in: "a\x1b[31mred\x1b[0mb", want: "aredb"},
		{name: "osc 8 bel", in: "a\x1b]8;;https://evil.example\x07b", want: "ab"},
		{name: "osc 8 st", in: "a\x1b]8;;https://evil.example\x1b\\b", want: "ab"},
		{name: "two byte escape", in: "a\x1bMb", want: "ab"},
		{name: "plain", in: "plain text", want: "plain text"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := StripANSI(tt.in); got != tt.want {
				t.Fatalf("StripANSI(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
