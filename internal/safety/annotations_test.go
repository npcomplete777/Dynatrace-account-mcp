package safety_test

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/safety"
)

// Under DT_READ_ONLY a tool stays registered only when annotated
// ReadOnlyHint: true, and the client backstop then permits POST from such a
// tool, because some Dynatrace APIs express reads as POST.
//
// This server does not rely on that exception. Its tools are generated from
// the Account Management spec and annotated strictly by HTTP verb, so every
// read-annotated tool issues GET and nothing else. That is a stronger
// guarantee than the sibling servers can make, and this test pins it:
//
//	a read-annotated tool must not issue POST, PUT or DELETE.
//
// If the generator ever changes such that a read tool needs POST (an Account
// API read expressed as POST, say), that is a deliberate decision and this
// test should be relaxed to a validator/lookup allowlist like the
// configuration and platform servers use, not simply deleted.
var (
	reAddTool  = regexp.MustCompile(`safety\.AddTool\(`)
	reToolName = regexp.MustCompile(`toolname\.Name\("([a-z0-9_]+)"\)`)
	reReadOnly = regexp.MustCompile(`ReadOnlyHint:\s*true\b`)
	reMutating = regexp.MustCompile(`dtClient\.(POST|PUT|DELETE|DELETEWithBody)\(`)
	// dtClient.Request takes the verb as an argument, so it has to be read
	// out of the call itself.
	reGenericVerb = regexp.MustCompile(`dtClient\.Request\(ctx,\s*(?:"([A-Za-z]+)"|http\.Method([A-Za-z]+))`)
)

// mutatingVerb returns the mutating HTTP verb a registration block issues, or
// "" when it issues none. It covers both the verb-named client helpers and
// the generic entry points that take the verb as an argument — a scanner that
// only knew the helpers would silently pass a read-annotated tool that writes
// through Request/RequestWithTextBody.
func mutatingVerb(block string) string {
	if m := reMutating.FindStringSubmatch(block); m != nil {
		return strings.ToUpper(strings.TrimSuffix(m[1], "WithBody"))
	}
	for _, m := range reGenericVerb.FindAllStringSubmatch(block, -1) {
		switch verb := strings.ToUpper(m[1] + m[2]); verb {
		case "POST", "PUT", "PATCH", "DELETE":
			return verb
		}
	}
	return ""
}

func TestReadAnnotatedToolsAreGetOnly(t *testing.T) {
	root := filepath.Join("..", "tools")
	var violations []string
	seenReadTools := 0

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") ||
			strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(src)

		idx := reAddTool.FindAllStringIndex(text, -1)
		for i, loc := range idx {
			end := len(text)
			if i+1 < len(idx) {
				end = idx[i+1][0]
			}
			block := text[loc[0]:end]

			nm := reToolName.FindStringSubmatch(block)
			if nm == nil || !reReadOnly.MatchString(block) {
				continue
			}
			seenReadTools++
			if verb := mutatingVerb(block); verb != "" {
				violations = append(violations,
					nm[1]+" is annotated read-only but issues "+verb+" in "+filepath.Base(path))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking tool sources: %v", err)
	}

	// Guard against the test silently passing because it matched nothing,
	// which is how a scanning test like this usually rots.
	if seenReadTools == 0 {
		t.Fatal("found no read-annotated tools at all; the scanner is not matching the source")
	}
	t.Logf("checked %d read-annotated tools", seenReadTools)

	for _, v := range violations {
		t.Errorf("read-only annotation violation: %s\n"+
			"  Read-annotated tools stay registered under DT_READ_ONLY. This server's tools are\n"+
			"  generated and annotated by HTTP verb, so a read tool issuing a mutating verb means\n"+
			"  the generator and the annotation have diverged.", v)
	}
}

// safety.AddTool is the single registration path for every tool in this
// server, and nothing else exercised it: this pins the two properties the
// DT_READ_ONLY contract rests on — write tools are absent from the session,
// and read tools run with a context Guard recognises.
func TestAddToolUnderReadOnly(t *testing.T) {
	t.Setenv("DT_READ_ONLY", "true")

	tagged := false
	handler := func(ctx context.Context, req *mcp.CallToolRequest, in struct{}) (*mcp.CallToolResult, any, error) {
		tagged = safety.FromReadTool(ctx)
		return &mcp.CallToolResult{}, nil, nil
	}

	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	safety.AddTool(s, &mcp.Tool{
		Name:        "read_tool",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, handler)
	safety.AddTool(s, &mcp.Tool{Name: "write_tool"}, handler)
	safety.AddTool(s, &mcp.Tool{
		Name:        "not_annotated_read",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false},
	}, handler)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverSession, err := s.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer serverSession.Close()

	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0"}, nil).
		Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cs.Close()

	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	if len(names) != 1 || names[0] != "read_tool" {
		t.Fatalf("read-only session exposes %v, want only [read_tool]", names)
	}

	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "read_tool"}); err != nil {
		t.Fatalf("calling the read tool: %v", err)
	}
	if !tagged {
		t.Error("a read tool's handler context must satisfy safety.FromReadTool, " +
			"otherwise Guard blocks the reads Dynatrace expresses as POST")
	}
}
