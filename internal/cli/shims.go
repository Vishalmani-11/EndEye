package cli

import "strings"

// flagsTakingValue lists flags whose following argument is a value, not a
// flag. The shim must not rewrite a value that happens to be "-vul".
var flagsTakingValue = map[string]struct{}{
	"-u": {}, "--url": {},
	"-V": {}, "--vulnerability": {},
	"-O": {}, "--output": {},
	"-d": {}, "--depth": {},
	"-t": {}, "--threads": {},
	"--timeout": {}, "--rate": {}, "--scope": {}, "--cookie-file": {},
	"--auth-a": {}, "--auth-b": {}, "--resources": {}, "--exclude": {}, "--proxy": {},
	"--max-pages": {}, "--log-level": {}, "--config": {},
}

// rewriteLegacyVul rewrites the historical single-dash -vul spelling into
// --vulnerability before pflag sees it. pflag does not support multi-letter
// single-dash flags. The rewrite stops at the -- terminator, only matches the
// exact flag or its =value form, and never rewrites a value belonging to
// another flag.
func rewriteLegacyVul(args []string) []string {
	out := make([]string, 0, len(args))
	expectValue := false
	for i, arg := range args {
		if arg == "--" {
			out = append(out, args[i:]...)
			break
		}
		if expectValue {
			out = append(out, arg)
			expectValue = false
			continue
		}
		switch {
		case arg == "-vul":
			out = append(out, "--vulnerability")
			continue
		case strings.HasPrefix(arg, "-vul="):
			out = append(out, "--vulnerability="+strings.TrimPrefix(arg, "-vul="))
			continue
		}
		out = append(out, arg)
		if _, ok := flagsTakingValue[arg]; ok {
			expectValue = true
		}
	}
	return out
}
