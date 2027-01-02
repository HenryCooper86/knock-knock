// Package version names this build of knock.
package version

// Knock is the version every device reports about itself. A requirement in
// the rules can ask for a least one. A release is tagged with it, so it is
// changed here and nowhere else. It is a variable only for the tests that need
// a program of another version.
var Knock = "0.9.0"
