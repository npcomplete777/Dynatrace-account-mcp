package formatter

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

var def = New(Options{})

func assertContains(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Errorf("expected output to contain %q, got:\n%s", want, got)
	}
}

func TestTextAndErrorMetaOnTruncation(t *testing.T) {
	in := strings.Repeat("a", DefaultMaxResultBytes+5_000)
	r := def.Text(in)
	got := resultText(t, r)
	assertContains(t, got, "Output truncated")
	if !r.Meta[MetaTruncated].(bool) {
		t.Error("expected Meta to flag the result as truncated")
	}
	if r.Meta[MetaOriginalBytes] != len(in) {
		t.Errorf("expected original size %d in Meta, got %v", len(in), r.Meta[MetaOriginalBytes])
	}

	errIn := "API error 502: " + strings.Repeat("x", DefaultMaxErrorBytes+1_000)
	re := def.Error(errIn)
	if !re.IsError || !re.Meta[MetaTruncated].(bool) {
		t.Error("expected error result with MetaTruncated")
	}
}

func TestCap_CutsOnRuneAndJSONLineBoundaries(t *testing.T) {
	in := strings.Repeat("€", DefaultMaxResultBytes)
	got := def.Cap(in)
	body := got[:strings.Index(got, "\n\n[Output truncated")]
	if !utf8.ValidString(body) {
		t.Error("truncated body is not valid UTF-8")
	}

	var sb strings.Builder
	sb.WriteString("{\n")
	for i := 0; sb.Len() < DefaultMaxResultBytes+5_000; i++ {
		fmt.Fprintf(&sb, "  \"key%06d\": \"value%06d\",\n", i, i)
	}
	sb.WriteString("}\n")
	gotJSON := def.Cap(sb.String())
	jsonBody := gotJSON[:strings.Index(gotJSON, "\n\n[Output truncated")]
	if !strings.HasSuffix(jsonBody, ",") {
		t.Errorf("expected retained JSON to end on a complete line, got tail %q", jsonBody[len(jsonBody)-40:])
	}
}

func TestReadWriteAndTableHelpers(t *testing.T) {
	r := def.Read([]byte(`{"a":1}`), "yaml", func([]byte) string { return "# md" })
	if !r.IsError {
		t.Error("unknown format must return error")
	}

	if got := resultText(t, def.Write("created resource", nil)); got != "Successfully created resource" {
		t.Errorf("Write empty body = %q", got)
	}
	if got := resultText(t, def.Deleted("slo")); got != "Successfully deleted slo" {
		t.Errorf("Deleted = %q", got)
	}

	tbl := def.Table([]string{"a|b"}, [][]string{{"x|y"}, {"line1\nline2"}})
	assertContains(t, tbl, `| a\|b |`)
	assertContains(t, tbl, `| x\|y |`)
	assertContains(t, tbl, `| line1 line2 |`)

	if got := Truncate("日本語のホスト名です", 8); !utf8.ValidString(got) || utf8.RuneCountInString(got) != 8 {
		t.Errorf("Truncate UTF-8 = %q", got)
	}
	if got := HumanizeBytes(1073741824); got != "1.0 GB" {
		t.Errorf("HumanizeBytes = %q", got)
	}
}
