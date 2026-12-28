// Package version names this build of knock.
package version

// Knock is the version every device reports about itself. A requirement in
// the rules can ask for a least one. A release sets it when it is built:
//
//	go build -ldflags "-X knock-knock/internal/version.Knock=0.2.0" ./cmd/knock
var Knock = "0.2.0"
