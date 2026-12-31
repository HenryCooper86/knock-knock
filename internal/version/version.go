// Package version names this build of knock.
package version

// Knock is the version every device reports about itself. A requirement in
// the rules can ask for a least one. A release sets it when it is built:
//
//	go build -ldflags "-X github.com/HenryCooper86/knock-knock/internal/version.Knock=0.5.0" ./cmd/knk
var Knock = "0.5.0"
