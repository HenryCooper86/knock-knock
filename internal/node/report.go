package node

import (
	"strings"

	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

// report is what this device says about itself. It is read once: a system
// update takes effect when knock starts again, as the update itself does.
func report() trust.Report {
	system, release := system()
	r := trust.Report{System: system, Release: clean(release), Knock: clean(version.Knock)}
	return r
}

// clean keeps the part of a version an announcement may carry, so that an
// odd one from the system cannot make every announcement invalid.
func clean(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexFunc(v, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '-' || c == '+' || c == '_')
	}); i >= 0 {
		v = v[:i]
	}
	return v[:min(len(v), 32)]
}
