// Package endpoint contains the immutable endpoint model and URL
// normalization used by every network-facing part of EndEye.
package endpoint

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// ErrInvalidURL is returned for any URL that EndEye refuses to canonicalize.
// Error messages deliberately never include the offending URL, which may
// contain credentials, tokens, or other sensitive material.
var ErrInvalidURL = errors.New("invalid URL")

// NormalizeURL canonicalizes an absolute HTTP(S) URL. It rejects credentials
// in the URL, fragments are removed, default ports are stripped, and the host
// is canonicalized. The query string is preserved because changing it would
// change request semantics.
func NormalizeURL(raw string) (string, error) {
	if raw == "" {
		return "", invalidURL("empty value")
	}
	for _, r := range raw {
		if r <= 0x1f || r == 0x7f || unicode.IsSpace(r) {
			return "", invalidURL("contains whitespace or control characters")
		}
	}
	// Browsers and some servers disagree about backslashes. Refuse to guess.
	if strings.Contains(raw, `\`) {
		return "", invalidURL("contains a backslash")
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", invalidURL("cannot be parsed")
	}
	if !u.IsAbs() || u.Opaque != "" {
		return "", invalidURL("must be absolute")
	}
	if u.User != nil {
		return "", invalidURL("must not contain credentials")
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", invalidURL("scheme must be http or https")
	}
	if u.Host == "" {
		return "", invalidURL("host is required")
	}

	host := u.Hostname()
	if host == "" {
		return "", invalidURL("host is required")
	}
	if strings.Contains(host, "%") {
		return "", invalidURL("host must not contain an IPv6 zone or escape")
	}
	host, err = NormalizeHost(host)
	if err != nil {
		return "", err
	}

	port := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return "", invalidURL("port is invalid")
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", invalidURL("port is invalid")
		}
		port = strconv.Itoa(n)
		if (scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
			port = ""
		}
	}

	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort += ":" + port
	}

	u.Scheme = scheme
	u.Host = hostPort
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	if u.Path == "" {
		u.Path = "/"
		u.RawPath = ""
	}
	return u.String(), nil
}

// NormalizeHost canonicalizes a DNS name or IP literal. It rejects
// ambiguous numeric host forms that some resolvers interpret as loopback or
// private addresses, such as 2130706433 and 127.1.
func NormalizeHost(host string) (string, error) {
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", invalidURL("host is empty")
	}
	if strings.Contains(host, "%") {
		return "", invalidURL("host must not contain an IPv6 zone or escape")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if !isASCII(host) {
		return "", invalidURL("host must be ASCII")
	}
	host = strings.ToLower(host)
	if len(host) > 253 {
		return "", invalidURL("host is too long")
	}
	if strings.HasPrefix(host, "0x") {
		return "", invalidURL("ambiguous numeric host")
	}
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", invalidURL("host label is invalid")
		}
		if !isDomainLabel(label) {
			return "", invalidURL("host label is invalid")
		}
		for _, r := range label {
			if r < '0' || r > '9' {
				allNumeric = false
				break
			}
		}
	}
	if allNumeric {
		return "", invalidURL("ambiguous numeric host")
	}
	return host, nil
}

func isDomainLabel(label string) bool {
	if label == "" {
		return false
	}
	first, last := label[0], label[len(label)-1]
	if !isAlphaNumeric(first) || !isAlphaNumeric(last) {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !isAlphaNumeric(c) && c != '-' {
			return false
		}
	}
	return true
}

func isAlphaNumeric(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func invalidURL(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidURL, reason)
}
