// Package modules registers EndEye's passive analyzers. Registration is
// per-instance; there is no package-global registry.
package modules

import (
	"github.com/Vishalmani-11/EndEye/internal/core"
	"github.com/Vishalmani-11/EndEye/internal/modules/csrf"
	"github.com/Vishalmani-11/EndEye/internal/modules/gdpr"
	"github.com/Vishalmani-11/EndEye/internal/modules/iac"
	"github.com/Vishalmani-11/EndEye/internal/modules/misconfig"
	"github.com/Vishalmani-11/EndEye/internal/modules/pii"
	"github.com/Vishalmani-11/EndEye/internal/modules/redirect"
	"github.com/Vishalmani-11/EndEye/internal/modules/xss"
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
