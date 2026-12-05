// Package crawler implements EndEye's scope-enforcing HTTP transport and
// bounded breadth-first crawler. It permits only GET, HEAD, and OPTIONS,
// checks scope on every request and redirect hop, validates resolved dial
// addresses, retains bounded response observations and in-scope script
// sources for passive analysis, and never submits forms or executes
// JavaScript.
package crawler
