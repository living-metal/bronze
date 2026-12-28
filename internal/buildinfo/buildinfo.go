// Package buildinfo holds build-time version metadata injected via -ldflags.
package buildinfo

import "fmt"

// Build metadata injected at link time via -ldflags.
// Defaults apply to local unversioned builds.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

// Info captures an immutable snapshot of the binary's build metadata.
type Info struct {
	Version   string
	Commit    string
	BuildDate string
}

// Current returns the active build metadata for the running binary.
func Current() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
	}
}

// String formats build metadata as a single machine-readable line.
func (i Info) String() string {
	return fmt.Sprintf("bronze %s (commit=%s built=%s)", i.Version, i.Commit, i.BuildDate)
}
