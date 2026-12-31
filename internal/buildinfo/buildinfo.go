package buildinfo

import (
	"runtime/debug"
	"strings"
)

// Resolve returns build version, commit, and timestamp, preferring explicit
// -ldflags values and falling back to runtime/debug.ReadBuildInfo() metadata.
func Resolve(ldVersion, ldCommit, ldBuilt string) (version, commit, built string) {
	bi, ok := debug.ReadBuildInfo()
	return resolveFromBuildInfo(ldVersion, ldCommit, ldBuilt, bi, ok)
}

func resolveFromBuildInfo(ldVersion, ldCommit, ldBuilt string, bi *debug.BuildInfo, ok bool) (version, commit, built string) {
	version = strings.TrimSpace(ldVersion)
	commit = strings.TrimSpace(ldCommit)
	built = strings.TrimSpace(ldBuilt)

	needVersion := version == "" || version == "dev"
	needCommit := commit == "" || commit == "dev" || commit == "unknown"
	needBuilt := built == "" || built == "unknown"

	if ok && bi != nil {
		if needVersion {
			if mv := strings.TrimSpace(bi.Main.Version); mv != "" && mv != "(devel)" {
				version = mv
			}
		}

		if needCommit || needBuilt {
			var rev, vcsTime string
			modified := false
			for _, s := range bi.Settings {
				switch s.Key {
				case "vcs.revision":
					rev = strings.TrimSpace(s.Value)
				case "vcs.time":
					vcsTime = strings.TrimSpace(s.Value)
				case "vcs.modified":
					modified = strings.EqualFold(strings.TrimSpace(s.Value), "true")
				}
			}
			if needCommit && rev != "" {
				if len(rev) > 7 {
					rev = rev[:7]
				}
				if modified {
					rev += "-dirty"
				}
				commit = rev
			}
			if needBuilt && vcsTime != "" {
				built = vcsTime
			}
		}
	}

	if version == "" {
		version = "dev"
	}
	if commit == "" {
		commit = "dev"
	}
	if built == "" {
		built = "unknown"
	}
	return version, commit, built
}
