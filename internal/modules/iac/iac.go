// Package iac keeps the IAC module registered for passive scans. The M4
// authenticated comparison runs in internal/idor only after the full active
// gate is satisfied; this passive analyzer never performs network I/O.
package iac

import (
	"context"

	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/findings"
)

// Analyzer is intentionally inert. Active IDOR comparison is implemented by
// internal/idor and invoked by the CLI only in explicitly authorized active
// mode. Keeping this analyzer passive preserves the M1-M3 contract.
type Analyzer struct{}

// New creates the passive IAC placeholder analyzer.
func New() *Analyzer { return &Analyzer{} }

// Name implements core.Module.
func (*Analyzer) Name() string { return "iac" }

// Description implements core.Module.
func (*Analyzer) Description() string {
	return "Passive placeholder; active IDOR comparison runs through internal/idor"
}

// Analyze returns no findings. It never compares identities, enumerates
// objects, or attempts unauthorized resource access.
func (*Analyzer) Analyze(ctx context.Context, _ core.ScanInput) ([]findings.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}
