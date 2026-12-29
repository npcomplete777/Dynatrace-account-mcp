package toolname

import (
	"fmt"
	"log/slog"
	"sync"
)

// MaxNameLen is the tool-name length limit enforced by MCP clients —
// Anthropic, OpenAI, and Google all cap tool names at or near 64 characters,
// and a single over-limit name can cause a client to reject the server's
// entire tool list.
const MaxNameLen = 64

var (
	problemsMu sync.Mutex
	warned     bool
	problems   []string
	reported   map[string]bool
)

// nameProblem describes how name violates MCP client tool-name rules, or
// returns the empty string when the name is acceptable.
func nameProblem(name string) string {
	if n := len(name); n > MaxNameLen {
		return fmt.Sprintf("is %d characters, over the %d-character limit enforced by MCP clients", n, MaxNameLen)
	}
	for _, r := range name {
		switch {
		case r == '_' || r == '-',
			r >= '0' && r <= '9',
			r >= 'A' && r <= 'Z',
			r >= 'a' && r <= 'z':
		default:
			return fmt.Sprintf("contains %q; MCP clients only accept [A-Za-z0-9_-]", r)
		}
	}
	return ""
}

// checkName logs a loud warning for any final tool name an MCP client would
// reject. Names are checked as registered (TOOL_PREFIX applied). Nothing is
// truncated, renamed, or dropped — the warning exists so a bad TOOL_PREFIX
// fails loudly at startup instead of opaquely in the client.
//
// Each distinct name is recorded and logged once: Name is also called after
// startup (to quote a tool's own name back in a response), and an unbounded
// problems slice would grow for the life of the process.
func checkName(name string) {
	problem := nameProblem(name)
	if problem == "" {
		return
	}
	problemsMu.Lock()
	if reported[name] {
		problemsMu.Unlock()
		return
	}
	if reported == nil {
		reported = make(map[string]bool)
	}
	reported[name] = true
	problems = append(problems, fmt.Sprintf("%q %s", name, problem))
	first := !warned
	warned = true
	problemsMu.Unlock()

	if first {
		slog.Warn("invalid tool names detected; MCP clients will likely reject this server's entire tool list")
	}
	slog.Warn("invalid tool name", "name", name, "problem", problem)
}

// resetProblems clears the recorded problems. Init calls it so a server (or a
// test) that re-initialises does not inherit names built under a previous
// prefix.
func resetProblems() {
	problemsMu.Lock()
	problems, reported, warned = nil, nil, false
	problemsMu.Unlock()
}

// Problems returns every distinct tool name checkName rejected so far, in the
// order they were first seen. main calls it after registering all tools so a
// bad TOOL_PREFIX surfaces at startup rather than opaquely in the client,
// which discards the whole tool list when a single name is invalid.
//
// A name appearing here is not proof that the tool was registered: the name
// is built while the tool is being described, which happens before
// safety.AddTool decides to skip it (DT_READ_ONLY discards every write tool
// at that point), and a handful of names are built only to be quoted inside
// another tool's description. Callers that abort startup on this list would
// therefore abort over names no client would ever see; use PrefixProblem to
// tell that case from one that is certainly fatal.
func Problems() []string {
	problemsMu.Lock()
	defer problemsMu.Unlock()
	return append([]string(nil), problems...)
}

// PrefixProblem describes how the configured TOOL_PREFIX itself violates MCP
// client tool-name rules, or returns the empty string when it is acceptable
// (including when no prefix is set).
//
// Unlike Problems, a non-empty result here is proof that *every* registered
// name is unusable, whichever tools were registered: the prefix is a literal
// prefix of all of them, so a character clients reject — or a prefix already
// past the length limit on its own — is present in every one. That makes it
// safe to fail startup on without knowing which tools survived registration.
func PrefixProblem() string {
	mu.RLock()
	pfx := prefix
	mu.RUnlock()
	if pfx == "" {
		return ""
	}
	return nameProblem(pfx)
}
