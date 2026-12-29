// Package version provides build-time version metadata for the Dynatrace
// Platform MCP server.
//
// Values are injected at build time via ldflags:
//
//	go build -ldflags "\
//	  -X dynatrace-account-mcp/internal/version.Version=v3.1.0 \
//	  -X dynatrace-account-mcp/internal/version.GitCommit=abc1234 \
//	  -X dynatrace-account-mcp/internal/version.BuildDate=2026-11-07T00:00:00Z"
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Set via ldflags at build time.
var (
	Version   = "dev"
	GitCommit = "unknown"
	BuildDate = "unknown"
)

// String returns a human-readable version string.
func String() string {
	commit := GitCommit
	if commit == "unknown" {
		if vcs := vcsRevision(); vcs != "" {
			commit = vcs
		}
	}
	return fmt.Sprintf("%s (commit: %s, built: %s, go: %s, %s/%s)",
		Version, short(commit), BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// Short returns just the version tag.
func Short() string {
	return Version
}

func short(s string) string {
	if len(s) > 7 {
		return s[:7]
	}
	return s
}

func vcsRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}
