// Package modules registers EndEye's passive analyzers. Registration is
// per-instance; there is no package-global registry.
package modules

import (
	"endeye/internal/core"
	"endeye/internal/modules/csrf"
	"endeye/internal/modules/gdpr"
	"endeye/internal/modules/iac"
	"endeye/internal/modules/misconfig"
	"endeye/internal/modules/pii"
	"endeye/internal/modules/redirect"
	"endeye/internal/modules/xss"
)

// Register adds every passive analyzer to a per-scan registry.
func Register(registry *core.Registry) error {
	if registry == nil {
		return core.ErrModuleNotFound
	}
	for _, module := range []core.Module{
		xss.New(),
		csrf.New(),
		iac.New(),
		gdpr.New(),
		pii.New(),
		redirect.New(),
		misconfig.New(),
	} {
		if err := registry.Register(module); err != nil {
			return err
		}
	}
	return nil
}
