package cli

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/terminal"
)

const (
	fullBannerMinWidth = 56
	defaultBannerWidth = 80
	fullBannerLines    = 6
)

// ColorMode is the shared terminal color-depth type. The aliases keep the
// banner API stable while detection lives in internal/terminal.
type ColorMode = terminal.ColorMode

const (
	ColorNone      = terminal.ColorNone
	ColorBasic     = terminal.ColorBasic
	ColorANSI256   = terminal.ColorANSI256
	ColorTrueColor = terminal.ColorTrueColor
)

// Short aliases for callers that prefer the palette names directly.
const (
	None      = terminal.None
	Basic     = terminal.Basic
	ANSI256   = terminal.ANSI256
	TrueColor = terminal.TrueColor
)

// BannerOptions controls banner rendering. Render reads no environment or
// terminal state; callers use DetectBannerOptions to derive these values.
type BannerOptions struct {
	Version   string
	Width     int
	ColorMode ColorMode
	Compact   bool
}

const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"

	// Palette values from the EndEye purple theme.
	purplePrimaryR = 0x7C
	purplePrimaryG = 0x3A
	purplePrimaryB = 0xED
	purpleLightR   = 0xC0
	purpleLightG   = 0x84
	purpleLightB   = 0xFC
	purpleDimR     = 0xA7
	purpleDimG     = 0x8B
	purpleDimB     = 0xFA

	// ANSI 256 purple ramp for the six art lines, plus the tagline.
	ansi256Art1    = 141
	ansi256Art2    = 135
	ansi256Art3    = 99
	ansi256Art4    = 98
	ansi256Art5    = 93
	ansi256Art6    = 57
	ansi256Tagline = 183

	fullBannerArt = `███████╗███╗   ██╗██████╗ ███████╗██╗   ██╗███████╗
██╔════╝████╗  ██║██╔══██╗██╔════╝╚██╗ ██╔╝██╔════╝
█████╗  ██╔██╗ ██║██║  ██║█████╗   ╚████╔╝ █████╗
██╔══╝  ██║╚██╗██║██║  ██║██╔══╝    ╚██╔╝  ██╔══╝
███████╗██║ ╚████║██████╔╝███████╗   ██║   ███████╗
╚══════╝╚═╝  ╚═══╝╚═════╝ ╚══════╝   ╚═╝   ╚══════╝`

	bannerTaglinePrefix = "        WEB SECURITY RECONNAISSANCE  |  v"
	bannerLegalNotice   = "  Use only on systems you are authorized to test."
	compactBannerPrefix = "◉ ENDEYE  |  Web Security Reconnaissance  |  v"
	plainBannerPrefix   = "EndEye v"

	// bannerEnvSet lets the string-only environment callback represent an
	// explicitly set but empty NO_COLOR value.
	bannerEnvSet = "\x00set"
)

type rgbColor struct {
	r int
	g int
	b int
}

// Render returns the banner for opts without a trailing newline. Plain mode is
// always the one-line form; color modes may use the full or compact layout.
func Render(opts BannerOptions) string {
	version := opts.Version
	if version == "" {
		version = "dev"
	}

	switch opts.ColorMode {
	case ColorBasic, ColorANSI256, ColorTrueColor:
	default:
		return plainBannerPrefix + version
	}

	width := opts.Width
	if width <= 0 {
		width = defaultBannerWidth
	}
	if opts.Compact || width < fullBannerMinWidth {
		return renderCompact(version, opts.ColorMode)
	}
	return renderFull(version, opts.ColorMode)
}

// DetectBannerOptions derives banner settings from environment values and the
// caller's terminal/flag state. The env callback returns "" for unset values.
func DetectBannerOptions(env func(string) string, isTTY bool, noColorFlag bool) BannerOptions {
	if env == nil {
		env = func(string) string { return "" }
	}
	width := bannerWidth(env("COLUMNS"))
	return BannerOptions{
		Width:     width,
		Compact:   width < fullBannerMinWidth,
		ColorMode: terminal.DetectColorMode(env, isTTY, noColorFlag),
	}
}

// bannerEnv adapts a lookup-style environment function to the string-only form
// used by DetectBannerOptions, preserving an explicitly empty NO_COLOR.
func bannerEnv(lookup func(string) (string, bool)) func(string) string {
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	return func(key string) string {
		value, ok := lookup(key)
		if !ok {
			return ""
		}
		if key == "NO_COLOR" && value == "" {
			return bannerEnvSet
		}
		return value
	}
}

func bannerWidth(raw string) int {
	width, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || width <= 0 {
		return defaultBannerWidth
	}
	return width
}

func renderFull(version string, mode ColorMode) string {
	var b strings.Builder
	for i, line := range strings.Split(fullBannerArt, "\n") {
		b.WriteString(artColor(mode, i))
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString(ansiReset)
	b.WriteString(taglineStyle(mode))
	b.WriteString(bannerTaglinePrefix)
	b.WriteString(version)
	b.WriteByte('\n')
	b.WriteString(ansiReset)
	b.WriteString(legalStyle(mode))
	b.WriteString(bannerLegalNotice)
	b.WriteString(ansiReset)
	return b.String()
}

// renderFullText is the uncolored full layout. It is used by tests to prove
// that stripping color does not change the banner text.
func renderFullText(version string) string {
	return fullBannerArt + "\n" + bannerTaglinePrefix + version + "\n" + bannerLegalNotice
}

func renderCompact(version string, mode ColorMode) string {
	return ansiBold + compactColor(mode) + compactBannerPrefix + version + ansiReset
}

func artColor(mode ColorMode, line int) string {
	switch mode {
	case ColorTrueColor:
		return trueColorSequence(gradientColor(line))
	case ColorANSI256:
		return ansi256Sequence(ansi256ArtColor(line))
	case ColorBasic:
		if line < fullBannerLines/2 {
			return "\x1b[95m"
		}
		return "\x1b[35m"
	default:
		return ""
	}
}

func gradientColor(line int) rgbColor {
	t := float64(line) / float64(fullBannerLines-1)
	return rgbColor{
		r: interpolate(purpleLightR, purplePrimaryR, t),
		g: interpolate(purpleLightG, purplePrimaryG, t),
		b: interpolate(purpleLightB, purplePrimaryB, t),
	}
}

func interpolate(start, end int, t float64) int {
	return int(math.Round(float64(start) + (float64(end)-float64(start))*t))
}

func trueColorSequence(c rgbColor) string {
	return fmt.Sprintf("\x1b[38;2;%d;%d;%dm", c.r, c.g, c.b)
}

func ansi256Sequence(code int) string {
	return fmt.Sprintf("\x1b[38;5;%dm", code)
}

func ansi256ArtColor(line int) int {
	switch line {
	case 0:
		return ansi256Art1
	case 1:
		return ansi256Art2
	case 2:
		return ansi256Art3
	case 3:
		return ansi256Art4
	case 4:
		return ansi256Art5
	default:
		return ansi256Art6
	}
}

func compactColor(mode ColorMode) string {
	switch mode {
	case ColorTrueColor:
		return trueColorSequence(rgbColor{purpleLightR, purpleLightG, purpleLightB})
	case ColorANSI256:
		return ansi256Sequence(ansi256Tagline)
	default:
		return "\x1b[95m"
	}
}

func taglineStyle(mode ColorMode) string {
	switch mode {
	case ColorTrueColor:
		return ansiBold + trueColorSequence(rgbColor{purpleDimR, purpleDimG, purpleDimB})
	case ColorANSI256:
		return ansiBold + ansi256Sequence(ansi256Tagline)
	default:
		return ansiBold + "\x1b[95m"
	}
}

func legalStyle(mode ColorMode) string {
	switch mode {
	case ColorTrueColor:
		return ansiDim + trueColorSequence(rgbColor{purpleDimR, purpleDimG, purpleDimB})
	case ColorANSI256:
		return ansiDim + ansi256Sequence(ansi256Tagline)
	default:
		return ansiDim + "\x1b[35m"
	}
}
