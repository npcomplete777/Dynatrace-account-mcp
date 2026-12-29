// Package dynatraceaccountmcp embeds bundled MCP skills and prompt templates
// so single-binary deployments (both stdio and remote Streamable HTTP) serve
// the complete catalog over the wire without external filesystem dependencies.
package dynatraceaccountmcp

import "embed"

// SkillsFS contains all bundled Dynatrace skills under skills/<name>/SKILL.md
// (plus optional skills/<name>/references/*).
//
//go:embed skills
var SkillsFS embed.FS

// PromptsFS contains all bundled MCP prompt templates under prompts/*.prompt.md.
//
//go:embed prompts
var PromptsFS embed.FS
