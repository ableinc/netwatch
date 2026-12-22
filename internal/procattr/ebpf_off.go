//go:build !ebpf

package procattr

import (
	"context"
	"log/slog"
)

// StartEBPF does nothing in builds without the ebpf tag.
func (a *Attributor) StartEBPF(context.Context, *slog.Logger) {}
