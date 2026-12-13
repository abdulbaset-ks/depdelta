// Package version holds the build version, set at release time with
// -ldflags "-X github.com/abdulbaset-ks/depdelta/internal/version.Version=v1.2.3".
package version

import "runtime/debug"

// Version is the depdelta version.
var Version = "dev"

func init() {
	if Version != "dev" {
		return
	}
	// Installed with "go install ...@vX.Y.Z": use the module version.
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		Version = info.Main.Version
	}
}
