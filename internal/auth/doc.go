// Package auth parses EndEye's isolated identity profiles, resolves secret
// references from the environment, and classifies authentication state. It
// performs no network I/O while parsing. Every identity owns a distinct cookie
// jar, header set, and HTTP client so credentials cannot cross identities.
package auth
