package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestResolveLdflagsPrecedence(t *testing.T) {
	bi := &debug.BuildInfo{
		Main: debug.Module{Version: "v0.9.9"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abcdef1234567890"},
			{Key: "vcs.time", Value: "2026-01-01T00:00:00Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}
	v, c, b := resolveFromBuildInfo("v0.3.2", "deadbee", "2026-12-31T08:00:00Z", bi, true)
	if v != "v0.3.2" || c != "deadbee" || b != "2026-12-31T08:00:00Z" {
		t.Fatalf("expected ldflags to win, got (%q, %q, %q)", v, c, b)
	}
}

func TestResolveGoInstallTaggedModule(t *testing.T) {
	bi := &debug.BuildInfo{
		Main: debug.Module{Version: "v0.3.2"},
	}
	v, c, b := resolveFromBuildInfo("dev", "dev", "unknown", bi, true)
	if v != "v0.3.2" || c != "dev" || b != "unknown" {
		t.Fatalf("expected tagged module version, got (%q, %q, %q)", v, c, b)
	}
}

func TestResolveLocalGitBuild(t *testing.T) {
	biDirty := &debug.BuildInfo{
		Main: debug.Module{Version: "(devel)"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "1234567890abcdef"},
			{Key: "vcs.time", Value: "2026-12-31T07:00:00Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}
	v, c, b := resolveFromBuildInfo("dev", "dev", "unknown", biDirty, true)
	if v != "dev" || c != "1234567-dirty" || b != "2026-12-31T07:00:00Z" {
		t.Fatalf("dirty local build got (%q, %q, %q)", v, c, b)
	}

	biClean := &debug.BuildInfo{
		Main: debug.Module{Version: "(devel)"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "1234567890abcdef"},
			{Key: "vcs.time", Value: "2026-12-31T07:00:00Z"},
			{Key: "vcs.modified", Value: "false"},
		},
	}
	v, c, b = resolveFromBuildInfo("", "unknown", "", biClean, true)
	if v != "dev" || c != "1234567" || b != "2026-12-31T07:00:00Z" {
		t.Fatalf("clean local build got (%q, %q, %q)", v, c, b)
	}
}

func TestResolveMissingBuildInfo(t *testing.T) {
	v, c, b := resolveFromBuildInfo("", "", "", nil, false)
	if v != "dev" || c != "dev" || b != "unknown" {
		t.Fatalf("missing buildinfo got (%q, %q, %q)", v, c, b)
	}
}
