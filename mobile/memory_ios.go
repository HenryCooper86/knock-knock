package mobile

import "runtime/debug"

// An iPhone ends a tunnel extension that uses more than about 50 MB. The
// garbage is collected sooner, and harder as that limit comes near.
func init() {
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(36 << 20)
}
