// Package toolname provides TOOL_PREFIX-based tool name prefixing for
// multi-tenant MCP isolation. When TOOL_PREFIX is set in the environment, it
// replaces the server's built-in family prefix on every tool name, keeping
// final names within the MCP 64-character limit. When unset or empty, tool
// names are returned unchanged.
//
// Declare the server's family prefix once at startup:
//
//	toolname.Init("dt_pl_")
//
// Init must run before the first Name call — that is, as the first statement
// of main/run, ahead of tool registration and ahead of Prefix. The
// environment is read there rather than in an init function so tests can set
// TOOL_PREFIX and re-initialise.
package toolname

import (
	"os"
	"strings"
	"sync"
)

var (
	mu sync.RWMutex
	// family is the server's built-in tool-name prefix (e.g., "dt_pl_"),
	// the part TOOL_PREFIX replaces.
	defaultFamily = "dt_ac_"
	family        = defaultFamily
	// prefix is the configured TOOL_PREFIX with its joining underscore, or
	// empty when no prefix is configured.
	prefix string
)

// Init records this server's built-in family prefix and reads TOOL_PREFIX
// from the environment. Calling it again re-reads the environment and clears
// the recorded name problems, which is what a test needs; servers call it
// exactly once, before registering any tool.
//
// Trailing underscores in TOOL_PREFIX (e.g. TOOL_PREFIX="prod_") are trimmed
// before appending the joining underscore so final tool names never contain a
// double underscore ("prod__dql_query").
func init() {
	Init(defaultFamily)
}

func Init(fam ...string) {
	f := defaultFamily
	if len(fam) > 0 && fam[0] != "" {
		f = fam[0]
	}
	raw := os.Getenv("TOOL_PREFIX")
	p := strings.TrimRight(raw, "_")
	mu.Lock()
	family = f
	prefix = ""
	if p != "" {
		prefix = p + "_"
	} else if raw != "" {
		// Preserve underscore-only prefix verbatim rather than silently dropping.
		prefix = raw
	}
	mu.Unlock()
	resetProblems()
}

// Family returns this server's built-in tool-name prefix, as passed to Init.
func Family() string {
	mu.RLock()
	defer mu.RUnlock()
	return family
}

// Name returns the MCP-facing tool name. With no TOOL_PREFIX set, the base
// name is returned unchanged. With TOOL_PREFIX set, the built-in family
// prefix is stripped and TOOL_PREFIX takes its place
// (dt_pl_dql_query -> <prefix>_dql_query). A base name that does not carry
// the family prefix simply gains the prefix.
func Name(base string) string {
	mu.RLock()
	fam, pfx := family, prefix
	mu.RUnlock()

	name := base
	if pfx != "" {
		name = pfx + strings.TrimPrefix(base, fam)
	}
	checkName(name)
	return name
}

// Prefix returns the active TOOL_PREFIX value (without the joining
// underscore), or the empty string when unset.
func Prefix() string {
	mu.RLock()
	defer mu.RUnlock()
	return strings.TrimSuffix(prefix, "_")
}

// Base is the inverse of Name: it maps a wire tool name back to this server's
// built-in family name. Telemetry and log lines can use it so the same tool
// reports the same identity whatever TOOL_PREFIX a deployment sets.
func Base(wire string) string {
	mu.RLock()
	fam, pfx := family, prefix
	mu.RUnlock()

	if pfx != "" && strings.HasPrefix(wire, pfx) {
		return fam + strings.TrimPrefix(wire, pfx)
	}
	return wire
}
