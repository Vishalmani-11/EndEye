package scope

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

type target struct {
	anyScheme  bool
	scheme     string
	anyPort    bool
	port       int
	host       string
	wildcard   bool
	cidr       netip.Prefix
	pathPrefix string
}

func parseTarget(raw string) (target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return target{}, fmt.Errorf("%w: target is empty", ErrInvalidScope)
	}
	if strings.Contains(raw, `\`) {
		return target{}, fmt.Errorf("%w: target contains a backslash", ErrInvalidScope)
	}
	for _, r := range raw {
		if r <= 0x1f || r == 0x7f || r == ' ' {
			return target{}, fmt.Errorf("%w: target contains whitespace or control characters", ErrInvalidScope)
		}
	}

	if !strings.Contains(raw, "://") {
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			return target{cidr: prefix.Masked()}, nil
		}
		if strings.Contains(raw, "/") {
			return target{}, fmt.Errorf("%w: a target path requires an http(s) scheme", ErrInvalidScope)
		}
	}

	hasScheme := strings.Contains(raw, "://")
	parseInput := raw
	if !hasScheme {
		parseInput = "//" + raw
	}
	u, err := url.Parse(parseInput)
	if err != nil {
		return target{}, fmt.Errorf("%w: target URL is invalid", ErrInvalidScope)
	}
	if u.User != nil {
		return target{}, fmt.Errorf("%w: target must not contain credentials", ErrInvalidScope)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return target{}, fmt.Errorf("%w: target must not contain a query or fragment", ErrInvalidScope)
	}
	if strings.HasSuffix(u.Host, ":") {
		return target{}, fmt.Errorf("%w: target port is invalid", ErrInvalidScope)
	}
	host := u.Hostname()
	if host == "" {
		return target{}, fmt.Errorf("%w: target host is required", ErrInvalidScope)
	}
	wildcard := false
	if strings.HasPrefix(host, "*.") {
		wildcard = true
		host = strings.TrimPrefix(host, "*.")
	}
	if strings.Contains(host, "*") {
		return target{}, fmt.Errorf("%w: wildcard is only supported as a leading label", ErrInvalidScope)
	}
	normalizedHost, err := endpoint.NormalizeHost(host)
	if err != nil {
		return target{}, fmt.Errorf("%w: target host is invalid", ErrInvalidScope)
	}
	if wildcard {
		if _, err := netip.ParseAddr(normalizedHost); err == nil {
			return target{}, fmt.Errorf("%w: wildcard cannot be an IP address", ErrInvalidScope)
		}
	}

	t := target{host: normalizedHost, wildcard: wildcard}
	if hasScheme {
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return target{}, fmt.Errorf("%w: target scheme must be http or https", ErrInvalidScope)
		}
		t.scheme = scheme
		if prefix := u.Path; prefix != "" && prefix != "/" {
			if strings.ContainsRune(prefix, 0) || strings.Contains(prefix, `\`) {
				return target{}, fmt.Errorf("%w: target path is invalid", ErrInvalidScope)
			}
			cleaned := path.Clean("/" + prefix)
			if cleaned != "/" {
				t.pathPrefix = cleaned
			}
		}
	} else {
		t.anyScheme = true
		if u.Path != "" && u.Path != "/" {
			return target{}, fmt.Errorf("%w: target path requires a scheme", ErrInvalidScope)
		}
	}

	if portRaw := u.Port(); portRaw != "" {
		port, err := strconv.Atoi(portRaw)
		if err != nil || port < 1 || port > 65535 {
			return target{}, fmt.Errorf("%w: target port is invalid", ErrInvalidScope)
		}
		t.port = port
	} else if hasScheme {
		if t.scheme == "https" {
			t.port = 443
		} else {
			t.port = 80
		}
	} else {
		t.anyPort = true
	}
	return t, nil
}

func (t target) matches(scheme, host string, port int, urlPath string, isIP bool, addr netip.Addr, includeSubdomains bool) bool {
	if t.cidr.IsValid() {
		return isIP && t.cidr.Contains(addr)
	}
	if !t.schemeMatches(scheme) {
		return false
	}
	if !t.portMatches(port) {
		return false
	}
	if t.pathPrefix != "" && !pathHasPrefix(urlPath, t.pathPrefix) {
		return false
	}
	if t.wildcard {
		if host == t.host {
			return false
		}
		return strings.HasSuffix(host, "."+t.host)
	}
	if host == t.host {
		return true
	}
	if !isIP && includeSubdomains {
		return strings.HasSuffix(host, "."+t.host)
	}
	return false
}

func (t target) schemeMatches(scheme string) bool {
	return t.anyScheme || t.scheme == scheme
}

func (t target) portMatches(port int) bool {
	return t.anyPort || t.port == port
}

func pathHasPrefix(candidate, prefix string) bool {
	if candidate == prefix {
		return true
	}
	if prefix == "/" {
		return true
	}
	return strings.HasPrefix(candidate, prefix+"/")
}
