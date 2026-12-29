package formatter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// DefaultMaxResultBytes caps the text returned to the MCP client so a single
// huge API response cannot flood the model's context window.
const DefaultMaxResultBytes = 80_000

// DefaultMaxErrorBytes caps error text.
const DefaultMaxErrorBytes = 8_000

// DefaultNarrowHint is the advice sentence in the output-truncation notice
// when no custom NarrowHint is configured.
const DefaultNarrowHint = "Narrow the request (filters, page size) to reduce output."

// Meta keys set on a truncated result so callers, tests and telemetry can
// detect truncation without parsing the hint text.
const (
	MetaTruncated     = "dt.truncated"
	MetaOriginalBytes = "dt.original_bytes"
)

// Options configures a Formatter instance.
type Options struct {
	MaxResultBytes                 int
	MaxErrorBytes                  int
	NarrowHint                     string
	EmptyReadText                  string
	SuccessMarkers                 []string
	HeaderlessTableColumnsFromRows bool
}

// Formatter renders results according to Options.
type Formatter struct {
	maxResult      int
	maxError       int
	narrowHint     string
	emptyReadText  string
	successMarkers []string
	headerlessCols bool
}

// New returns a Formatter for Options.
func New(opts Options) *Formatter {
	f := &Formatter{
		maxResult:      opts.MaxResultBytes,
		maxError:       opts.MaxErrorBytes,
		narrowHint:     opts.NarrowHint,
		emptyReadText:  opts.EmptyReadText,
		successMarkers: append([]string(nil), opts.SuccessMarkers...),
		headerlessCols: opts.HeaderlessTableColumnsFromRows,
	}
	if f.maxResult <= 0 {
		f.maxResult = DefaultMaxResultBytes
	}
	if f.maxError <= 0 {
		f.maxError = DefaultMaxErrorBytes
	}
	if f.narrowHint == "" {
		f.narrowHint = DefaultNarrowHint
	}
	return f
}

// MaxResultBytes reports the output cap in force.
func (f *Formatter) MaxResultBytes() int { return f.maxResult }

// MaxErrorBytes reports the error-text cap in force.
func (f *Formatter) MaxErrorBytes() int { return f.maxError }

// Cap truncates oversized tool output on a valid UTF-8 rune boundary.
func (f *Formatter) Cap(text string) string {
	if len(text) <= f.maxResult {
		return text
	}
	cut := runeBoundary(text, f.maxResult)
	if looksLikeJSON(text) {
		if nl := strings.LastIndexByte(text[:cut], '\n'); nl > cut-cut/10 {
			cut = nl
		}
	}
	return text[:cut] + fmt.Sprintf(
		"\n\n[Output truncated: showing %d of %d bytes. %s]",
		cut, len(text), f.narrowHint)
}

// CapError truncates oversized error text on a valid UTF-8 rune boundary.
func (f *Formatter) CapError(text string) string {
	if len(text) <= f.maxError {
		return text
	}
	cut := runeBoundary(text, f.maxError)
	return text[:cut] + fmt.Sprintf(
		"\n\n[Error text truncated: showing %d of %d bytes.]", cut, len(text))
}

func looksLikeJSON(text string) bool {
	t := strings.TrimLeft(text, " \t\r\n")
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

func runeBoundary(s string, n int) int {
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return n
}

// JSONText pretty-prints a JSON body in one pass, preserving key order and
// exact numeric precision.
func (f *Formatter) JSONText(data []byte) string {
	if len(data) > f.maxResult {
		return string(data)
	}
	var buf bytes.Buffer
	buf.Grow(len(data) + len(data)/4)
	if err := json.Indent(&buf, data, "", "  "); err != nil {
		return string(data)
	}
	return buf.String()
}

// Text creates a CallToolResult with text content.
func (f *Formatter) Text(text string) *mcp.CallToolResult {
	res := &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: f.Cap(text)}},
	}
	if len(text) > f.maxResult {
		res.Meta = mcp.Meta{MetaTruncated: true, MetaOriginalBytes: len(text)}
	}
	return res
}

// Error creates an error CallToolResult.
func (f *Formatter) Error(text string) *mcp.CallToolResult {
	res := &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: f.CapError(text)}},
		IsError: true,
	}
	if len(text) > f.maxError {
		res.Meta = mcp.Meta{MetaTruncated: true, MetaOriginalBytes: len(text)}
	}
	return res
}

// JSON returns pretty-printed JSON as text.
func (f *Formatter) JSON(data []byte) *mcp.CallToolResult {
	return f.Text(f.JSONText(data))
}

// NormalizeFormat maps a caller-supplied format value onto "markdown" or "json".
func NormalizeFormat(format string) (mode string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "markdown", "md":
		return "markdown", true
	case "json", "raw":
		return "json", true
	default:
		return "", false
	}
}

// Read handles the format parameter for read operations.
func (f *Formatter) Read(body []byte, format string, markdownFn func([]byte) string) *mcp.CallToolResult {
	mode, ok := NormalizeFormat(format)
	if !ok {
		return f.Error(fmt.Sprintf("unknown format %q; use \"markdown\" (default) or \"json\"", format))
	}
	if len(body) == 0 && f.emptyReadText != "" {
		return f.Text(f.emptyReadText)
	}
	if mode == "json" || markdownFn == nil {
		return f.JSON(body)
	}
	md := markdownFn(body)
	if md == "" {
		return f.JSON(body)
	}
	return f.Text(md)
}

// Write creates a result for a write operation from the response bytes.
func (f *Formatter) Write(operation string, data []byte) *mcp.CallToolResult {
	if len(data) == 0 {
		if f.reportsSuccess(operation) {
			return f.Text(operation)
		}
		return f.Text(fmt.Sprintf("Successfully %s", operation))
	}
	return f.Text(f.JSONText(data))
}

func (f *Formatter) reportsSuccess(operation string) bool {
	if len(f.successMarkers) == 0 {
		return false
	}
	l := strings.ToLower(operation)
	for _, marker := range f.successMarkers {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

// Deleted returns the success message for a delete operation.
func (f *Formatter) Deleted(entityType string) *mcp.CallToolResult {
	return f.Text(fmt.Sprintf("Successfully deleted %s", entityType))
}

var tableCellReplacer = strings.NewReplacer("|", "\\|", "\r\n", " ", "\n", " ", "\r", " ")

// TableCell escapes a value for use inside a markdown table cell.
func TableCell(s string) string { return tableCellReplacer.Replace(s) }

// Table renders a markdown table.
func (f *Formatter) Table(headers []string, rows [][]string) string {
	if len(rows) == 0 {
		return ""
	}
	cols := len(headers)
	if cols == 0 && f.headerlessCols {
		for _, row := range rows {
			if len(row) > cols {
				cols = len(row)
			}
		}
		if cols == 0 {
			return ""
		}
	}
	var sb strings.Builder
	head := make([]string, cols)
	for i := range head {
		if i < len(headers) {
			head[i] = TableCell(headers[i])
		}
	}
	sb.WriteString("| " + strings.Join(head, " | ") + " |\n")
	sep := make([]string, cols)
	for i := range sep {
		sep[i] = "---"
	}
	sb.WriteString("| " + strings.Join(sep, " | ") + " |\n")
	cells := make([]string, cols)
	for _, row := range rows {
		for i := range cells {
			if i < len(row) {
				cells[i] = TableCell(row[i])
			} else {
				cells[i] = ""
			}
		}
		sb.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	}
	return sb.String()
}

// Truncate cuts a string to maxLen characters with "..." on rune boundaries.
func Truncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if len(s) <= maxLen {
		return s
	}
	if utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	runes := []rune(s)
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

// HumanizeBytes converts a byte count to a human-readable size.
func HumanizeBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// Cell renders a value decoded from JSON for display.
func Cell(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t)
		}
		return string(b)
	}
}

// SortedKeys returns the keys of m in ascending order.
func SortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
