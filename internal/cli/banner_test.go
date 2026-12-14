package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/config"
	"github.com/Vishalmani-11/EndEye/internal/scope"
)

var ansiPattern = regexp.MustCompile(`\x1b\[([0-9;]*)m`)

func stripANSI(s string) string {
	return ansiPattern.ReplaceAllString(s, "")
}

func TestRenderPlain(t *testing.T) {
	got := Render(BannerOptions{Version: "1.2.3", Width: 80, ColorMode: ColorNone})
	if got != "EndEye v1.2.3" {
		t.Fatalf("plain banner = %q", got)
	}
	if strings.ContainsRune(got, '\x1b') {
		t.Fatalf("plain banner contains ESC: %q", got)
	}
}

func TestRenderColorModes(t *testing.T) {
	tests := []struct {
		name       string
		mode       ColorMode
		contains   []string
		notContain []string
	}{
		{
			name:     "truecolor",
			mode:     ColorTrueColor,
			contains: []string{"38;2;", "\x1b[38;2;192;132;252m", "\x1b[38;2;124;58;237m"},
		},
		{
			name: "ansi256",
			mode: ColorANSI256,
			contains: []string{
				"38;5;141m", "38;5;135m", "38;5;99m", "38;5;98m",
				"38;5;93m", "38;5;57m", "38;5;183m",
			},
			notContain: []string{"38;2;"},
		},
		{
			name:     "basic",
			mode:     ColorBasic,
			contains: []string{"\x1b[95m", "\x1b[35m", "\x1b[1m", "\x1b[2m"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Render(BannerOptions{Version: "9.9.9", Width: 80, ColorMode: tt.mode})
			for _, want := range tt.contains {
				if !strings.Contains(got, want) {
					t.Fatalf("banner missing %q:\n%q", want, got)
				}
			}
			for _, unwanted := range tt.notContain {
				if strings.Contains(got, unwanted) {
					t.Fatalf("banner unexpectedly contains %q:\n%q", unwanted, got)
				}
			}
			if !strings.HasSuffix(got, ansiReset) {
				t.Fatalf("banner does not end with reset: %q", got)
			}
			if !strings.Contains(got, "9.9.9") {
				t.Fatalf("banner missing version: %q", got)
			}
			if tt.mode == ColorBasic {
				assertBasicColorCodes(t, got)
			}
		})
	}
}

func TestRenderCompactThreshold(t *testing.T) {
	tests := []struct {
		name    string
		width   int
		compact bool
		want    string
	}{
		{name: "55 columns compact", width: 55, want: "◉ ENDEYE"},
		{name: "56 columns full", width: 56, want: "███████╗"},
		{name: "explicit compact", width: 80, compact: true, want: "◉ ENDEYE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Render(BannerOptions{
				Version:   "1.0.0",
				Width:     tt.width,
				ColorMode: ColorTrueColor,
				Compact:   tt.compact,
			})
			if !strings.Contains(got, tt.want) {
				t.Fatalf("banner = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDetectBannerOptions(t *testing.T) {
	tests := []struct {
		name        string
		env         map[string]string
		isTTY       bool
		noColorFlag bool
		wantMode    ColorMode
		wantWidth   int
		wantCompact bool
	}{
		{
			name:      "truecolor",
			env:       map[string]string{"COLORTERM": "truecolor", "TERM": "xterm-256color"},
			isTTY:     true,
			wantMode:  ColorTrueColor,
			wantWidth: 80,
		},
		{
			name:      "24bit",
			env:       map[string]string{"COLORTERM": "24bit", "TERM": "xterm"},
			isTTY:     true,
			wantMode:  ColorTrueColor,
			wantWidth: 80,
		},
		{
			name:      "ansi256",
			env:       map[string]string{"TERM": "screen-256color"},
			isTTY:     true,
			wantMode:  ColorANSI256,
			wantWidth: 80,
		},
		{
			name:      "basic",
			env:       map[string]string{"TERM": "xterm"},
			isTTY:     true,
			wantMode:  ColorBasic,
			wantWidth: 80,
		},
		{
			name:        "no color flag",
			env:         map[string]string{"COLORTERM": "truecolor", "TERM": "xterm"},
			isTTY:       true,
			noColorFlag: true,
			wantMode:    ColorNone,
			wantWidth:   80,
		},
		{
			name:      "NO_COLOR",
			env:       map[string]string{"NO_COLOR": "1", "COLORTERM": "truecolor"},
			isTTY:     true,
			wantMode:  ColorNone,
			wantWidth: 80,
		},
		{
			name:      "TERM dumb",
			env:       map[string]string{"TERM": "dumb", "COLORTERM": "truecolor"},
			isTTY:     true,
			wantMode:  ColorNone,
			wantWidth: 80,
		},
		{
			name:      "not a tty",
			env:       map[string]string{"COLORTERM": "truecolor"},
			wantMode:  ColorNone,
			wantWidth: 80,
		},
		{
			name:        "55 columns",
			env:         map[string]string{"COLUMNS": "55", "COLORTERM": "truecolor"},
			isTTY:       true,
			wantMode:    ColorTrueColor,
			wantWidth:   55,
			wantCompact: true,
		},
		{
			name:      "56 columns",
			env:       map[string]string{"COLUMNS": "56", "COLORTERM": "truecolor"},
			isTTY:     true,
			wantMode:  ColorTrueColor,
			wantWidth: 56,
		},
		{
			name:      "invalid columns",
			env:       map[string]string{"COLUMNS": "wide", "COLORTERM": "truecolor"},
			isTTY:     true,
			wantMode:  ColorTrueColor,
			wantWidth: 80,
		},
		{
			name:      "zero columns",
			env:       map[string]string{"COLUMNS": "0", "COLORTERM": "truecolor"},
			isTTY:     true,
			wantMode:  ColorTrueColor,
			wantWidth: 80,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := func(key string) string { return tt.env[key] }
			got := DetectBannerOptions(env, tt.isTTY, tt.noColorFlag)
			if got.ColorMode != tt.wantMode {
				t.Fatalf("ColorMode = %v, want %v", got.ColorMode, tt.wantMode)
			}
			if got.Width != tt.wantWidth {
				t.Fatalf("Width = %d, want %d", got.Width, tt.wantWidth)
			}
			if got.Compact != tt.wantCompact {
				t.Fatalf("Compact = %v, want %v", got.Compact, tt.wantCompact)
			}
		})
	}
}

func TestDetectBannerOptionsEmptyNoColor(t *testing.T) {
	lookup := func(key string) (string, bool) {
		if key == "NO_COLOR" {
			return "", true
		}
		return "", false
	}
	got := DetectBannerOptions(bannerEnv(lookup), true, false)
	if got.ColorMode != ColorNone {
		t.Fatalf("explicitly empty NO_COLOR was not honored: %v", got.ColorMode)
	}
}

func TestStripANSIEqualsUncoloredLayout(t *testing.T) {
	for _, mode := range []ColorMode{ColorBasic, ColorANSI256, ColorTrueColor} {
		t.Run(colorModeName(mode), func(t *testing.T) {
			full := Render(BannerOptions{Version: "2.0.0", Width: 80, ColorMode: mode})
			if got, want := stripANSI(full), renderFullText("2.0.0"); got != want {
				t.Fatalf("stripped full banner differs:\ngot:  %q\nwant: %q", got, want)
			}
			compact := Render(BannerOptions{Version: "2.0.0", Width: 40, ColorMode: mode})
			if got, want := stripANSI(compact), compactBannerPrefix+"2.0.0"; got != want {
				t.Fatalf("stripped compact banner differs:\ngot:  %q\nwant: %q", got, want)
			}
		})
	}
}

func TestRenderVersionInEveryMode(t *testing.T) {
	tests := []BannerOptions{
		{Version: "7.8.9", ColorMode: ColorNone},
		{Version: "7.8.9", Width: 40, ColorMode: ColorBasic},
		{Version: "7.8.9", Width: 80, ColorMode: ColorANSI256},
		{Version: "7.8.9", Width: 80, ColorMode: ColorTrueColor},
	}
	for _, opts := range tests {
		if got := Render(opts); !strings.Contains(got, "7.8.9") {
			t.Fatalf("version missing for mode %v: %q", opts.ColorMode, got)
		}
	}
}

func TestGoldenPlainFullBanner(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "plain_full_banner.golden"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	want := renderFullText("test-version") + "\n"
	if string(golden) != want {
		t.Fatalf("golden mismatch:\ngot:\n%s\nwant:\n%s", golden, want)
	}
}

func TestRunnerBannerWiring(t *testing.T) {
	t.Run("non tty prints plain banner to stderr", func(t *testing.T) {
		code, _, stderr := runBannerCLI(t, []string{"-u", "https://example.com"}, nil, false)
		if code != ExitClean {
			t.Fatalf("exit = %d, stderr = %q", code, stderr)
		}
		if stderr != "EndEye vtest-version\n" {
			t.Fatalf("stderr = %q", stderr)
		}
	})

	t.Run("quiet suppresses banner", func(t *testing.T) {
		code, _, stderr := runBannerCLI(t, []string{"-u", "https://example.com", "--quiet"}, nil, false)
		if code != ExitClean {
			t.Fatalf("exit = %d, stderr = %q", code, stderr)
		}
		if stderr != "" {
			t.Fatalf("stderr = %q", stderr)
		}
	})

	t.Run("tty uses full truecolor banner", func(t *testing.T) {
		env := map[string]string{"COLORTERM": "truecolor", "TERM": "xterm", "COLUMNS": "80"}
		code, _, stderr := runBannerCLI(t, []string{"-u", "https://example.com"}, env, true)
		if code != ExitClean {
			t.Fatalf("exit = %d, stderr = %q", code, stderr)
		}
		if !strings.Contains(stderr, "38;2;") || !strings.Contains(stderr, "WEB SECURITY RECONNAISSANCE") {
			t.Fatalf("stderr is not a full color banner: %q", stderr)
		}
	})

	t.Run("version and help have no banner", func(t *testing.T) {
		for _, args := range [][]string{{"--version"}, {"--help"}} {
			code, _, stderr := runBannerCLI(t, args, nil, true)
			if code != ExitClean {
				t.Fatalf("%v exit = %d", args, code)
			}
			if stderr != "" {
				t.Fatalf("%v stderr = %q", args, stderr)
			}
		}
	})
}

func runBannerCLI(t *testing.T, args []string, env map[string]string, tty bool) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	runner := Runner{
		Version: "test-version",
		LookupEnv: func(key string) (string, bool) {
			value, ok := env[key]
			return value, ok
		},
		Stdout:      &stdout,
		Stderr:      &stderr,
		StderrIsTTY: tty,
		Crawl: func(context.Context, config.Config, *scope.Manager) (CrawlResult, error) {
			return CrawlResult{Pages: 1, Endpoints: 1}, nil
		},
	}
	code := runner.Run(context.Background(), args)
	return code, stdout.String(), stderr.String()
}

func assertBasicColorCodes(t *testing.T, s string) {
	t.Helper()
	for _, match := range ansiPattern.FindAllStringSubmatch(s, -1) {
		for _, param := range strings.Split(match[1], ";") {
			switch param {
			case "0", "1", "2", "35", "95":
			default:
				t.Fatalf("basic mode used unsupported ANSI parameter %q in %q", param, match[0])
			}
		}
	}
}

func colorModeName(mode ColorMode) string {
	switch mode {
	case ColorBasic:
		return "basic"
	case ColorANSI256:
		return "ansi256"
	case ColorTrueColor:
		return "truecolor"
	default:
		return "none"
	}
}
