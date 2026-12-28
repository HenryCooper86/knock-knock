//go:build tools

package mobile

// gomobile, which builds this package into a library for Android and iOS,
// needs its own bind package among this module's dependencies.
import _ "golang.org/x/mobile/bind"
