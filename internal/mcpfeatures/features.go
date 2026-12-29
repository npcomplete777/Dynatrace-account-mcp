// Package mcpfeatures registers embedded MCP Prompts, Resources,
// ResourceTemplates, and argument/URI Completions on an mcp.Server.
package mcpfeatures

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	dynatraceaccountmcp "dynatrace-account-mcp"
	"dynatrace-account-mcp/internal/client"
	"dynatrace-account-mcp/internal/config"
	"dynatrace-account-mcp/internal/safety"
	"dynatrace-account-mcp/internal/toolname"
	"dynatrace-account-mcp/internal/version"
)

type SkillMeta struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	URI         string   `json:"uri"`
	References  []string `json:"references,omitempty"`
}

type promptEntry struct {
	Name        string
	Title       string
	Description string
	Body        string
}

type catalog struct {
	skills      []SkillMeta
	skillByName map[string]SkillMeta
	skillRefs   map[string][]string
	prompts     []promptEntry
}

var (
	catalogOnce sync.Once
	cachedCat   *catalog
)

func loadCatalog() *catalog {
	catalogOnce.Do(func() {
		cat := &catalog{
			skillByName: make(map[string]SkillMeta),
			skillRefs:   make(map[string][]string),
		}
		if entries, err := fs.ReadDir(dynatraceaccountmcp.SkillsFS, "skills"); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				name := e.Name()
				raw, err := fs.ReadFile(dynatraceaccountmcp.SkillsFS, path.Join("skills", name, "SKILL.md"))
				if err != nil {
					continue
				}
				fm, _ := splitFrontmatter(string(raw))
				var refs []string
				refRoot := path.Join("skills", name, "references")
				if _, rerr := fs.Stat(dynatraceaccountmcp.SkillsFS, refRoot); rerr == nil {
					_ = fs.WalkDir(dynatraceaccountmcp.SkillsFS, refRoot, func(p string, d fs.DirEntry, werr error) error {
						if werr != nil || d.IsDir() {
							return nil
						}
						if rel, ok := strings.CutPrefix(p, refRoot+"/"); ok && rel != "" {
							refs = append(refs, rel)
						}
						return nil
					})
					slices.Sort(refs)
				}
				var refURIs []string
				for _, rf := range refs {
					refURIs = append(refURIs, fmt.Sprintf("dynatrace://skills/%s/references/%s", name, rf))
				}
				meta := SkillMeta{
					Name:        name,
					Description: fm["description"],
					URI:         "dynatrace://skills/" + name,
					References:  refURIs,
				}
				cat.skills = append(cat.skills, meta)
				cat.skillByName[name] = meta
				cat.skillRefs[name] = refs
			}
			slices.SortFunc(cat.skills, func(a, b SkillMeta) int { return strings.Compare(a.Name, b.Name) })
		}
		if entries, err := fs.ReadDir(dynatraceaccountmcp.PromptsFS, "prompts"); err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".prompt.md") {
					continue
				}
				raw, err := fs.ReadFile(dynatraceaccountmcp.PromptsFS, path.Join("prompts", e.Name()))
				if err != nil {
					continue
				}
				name := strings.TrimSuffix(e.Name(), ".prompt.md")
				fm, body := splitFrontmatter(string(raw))
				cat.prompts = append(cat.prompts, promptEntry{
					Name:        name,
					Title:       humanTitle(name),
					Description: fm["description"],
					Body:        strings.TrimSpace(body),
				})
			}
			slices.SortFunc(cat.prompts, func(a, b promptEntry) int { return strings.Compare(a.Name, b.Name) })
		}
		cachedCat = cat
	})
	return cachedCat
}

func splitFrontmatter(src string) (map[string]string, string) {
	out := make(map[string]string)
	trimmed := strings.TrimLeft(src, "\ufeff\r\n")
	if !strings.HasPrefix(trimmed, "---\n") && !strings.HasPrefix(trimmed, "---\r\n") {
		return out, src
	}
	lines := strings.Split(trimmed, "\n")
	endIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		return out, src
	}
	for _, line := range lines[1:endIdx] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out, strings.Join(lines[endIdx+1:], "\n")
}

func humanTitle(slug string) string {
	s := strings.TrimPrefix(slug, "dt-")
	parts := strings.Split(s, "-")
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return "Dynatrace: " + strings.Join(parts, " ")
}

func Register(s *mcp.Server, _ *client.Client, cfg *config.Config) {
	cat := loadCatalog()
	registerPrompts(s, cat)
	registerResources(s, cat, cfg)
}

func registerPrompts(s *mcp.Server, cat *catalog) {
	commonArgs := []*mcp.PromptArgument{
		{Name: "timeframe", Title: "Timeframe", Description: "Optional analysis window (e.g. 15m, 1h, 24h, 7d, 30d)"},
		{Name: "target", Title: "Target Account / Environment", Description: "Optional account, environment, group, or policy target"},
		{Name: "severity", Title: "Minimum Severity", Description: "Optional severity filter (e.g. CRITICAL, ERROR, WARN)"},
	}
	for _, pe := range cat.prompts {
		entry := pe
		s.AddPrompt(&mcp.Prompt{
			Name:        entry.Name,
			Title:       entry.Title,
			Description: entry.Description,
			Arguments:   commonArgs,
		}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			var sb strings.Builder
			sb.WriteString(entry.Body)
			if req != nil && req.Params != nil && len(req.Params.Arguments) > 0 {
				var scopes []string
				if tf := strings.TrimSpace(req.Params.Arguments["timeframe"]); tf != "" {
					scopes = append(scopes, "- **Timeframe**: `"+tf+"`")
				}
				if tgt := strings.TrimSpace(req.Params.Arguments["target"]); tgt != "" {
					scopes = append(scopes, "- **Target Scope**: `"+tgt+"`")
				}
				if sev := strings.TrimSpace(req.Params.Arguments["severity"]); sev != "" {
					scopes = append(scopes, "- **Minimum Severity**: `"+sev+"`")
				}
				if len(scopes) > 0 {
					sb.WriteString("\n\n## Requested Investigation Scope\n")
					sb.WriteString(strings.Join(scopes, "\n"))
				}
			}
			return &mcp.GetPromptResult{
				Description: entry.Description,
				Messages: []*mcp.PromptMessage{{
					Role:    "user",
					Content: &mcp.TextContent{Text: sb.String()},
				}},
			}, nil
		})
	}
}

func registerResources(s *mcp.Server, cat *catalog, cfg *config.Config) {
	indexJSON, _ := json.MarshalIndent(map[string]any{
		"count":  len(cat.skills),
		"skills": cat.skills,
	}, "", "  ")

	s.AddResource(&mcp.Resource{
		URI:         "dynatrace://skills/index",
		Name:        "dynatrace-skills-index",
		Title:       fmt.Sprintf("Dynatrace Account Skills Catalog (%d Skills)", len(cat.skills)),
		Description: "Bundled Dynatrace Account Management & multi-MCP routing skills. Read individual skills via dynatrace://skills/{name}.",
		MIMEType:    "application/json",
		Size:        int64(len(indexJSON)),
	}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      "dynatrace://skills/index",
				MIMEType: "application/json",
				Text:     string(indexJSON),
			}},
		}, nil
	})

	infoHandler := func(uri string) mcp.ResourceHandler {
		return func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			info := map[string]any{
				"family":     "account",
				"version":    version.Short(),
				"toolPrefix": toolname.Prefix(),
				"readOnly":   safety.ReadOnly(),
			}
			if cfg != nil {
				base := cfg.BaseURL
				if base == "" {
					base = "https://api.dynatrace.com"
				}
				info["baseURL"] = base
				info["accountUuid"] = cfg.AccountUUID
				info["authMode"] = cfg.AuthMethod()
				info["dynamicToolsets"] = cfg.DynamicToolsets
			}
			b, _ := json.MarshalIndent(info, "", "  ")
			return &mcp.ReadResourceResult{
				Contents: []*mcp.ResourceContents{{
					URI:      uri,
					MIMEType: "application/json",
					Text:     string(b),
				}},
			}, nil
		}
	}

	s.AddResource(&mcp.Resource{
		URI:         "dynatrace://account/info",
		Name:        "dynatrace-account-info",
		Title:       "Dynatrace Account & Safety Status",
		Description: "Live sanitized metadata for the configured Dynatrace Account UUID, server version, DT_READ_ONLY posture, and auth mode.",
		MIMEType:    "application/json",
	}, infoHandler("dynatrace://account/info"))

	s.AddResource(&mcp.Resource{
		URI:         "dynatrace://environment/info",
		Name:        "dynatrace-environment-info",
		Title:       "Dynatrace Server Info",
		Description: "Alias for dynatrace://account/info providing uniform multi-MCP server introspection.",
		MIMEType:    "application/json",
	}, infoHandler("dynatrace://environment/info"))

	s.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "dynatrace://skills/{name}",
		Name:        "dynatrace-skill",
		Title:       "Dynatrace Skill Guide (SKILL.md)",
		Description: "Read progressive-disclosure instructions for a specific bundled Dynatrace skill.",
		MIMEType:    "text/markdown",
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		rawURI := req.Params.URI
		name, ok := parseSingleSegment(rawURI, "dynatrace://skills/")
		if !ok {
			return nil, mcp.ResourceNotFoundError(rawURI)
		}
		data, err := fs.ReadFile(dynatraceaccountmcp.SkillsFS, path.Join("skills", name, "SKILL.md"))
		if err != nil {
			return nil, mcp.ResourceNotFoundError(rawURI)
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      rawURI,
				MIMEType: "text/markdown",
				Text:     string(data),
			}},
		}, nil
	})

	s.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "dynatrace://skills/{name}/references/{+file}",
		Name:        "dynatrace-skill-reference",
		Title:       "Dynatrace Skill Reference Document",
		Description: "Read reference documentation bundled inside a Dynatrace skill.",
		MIMEType:    "text/markdown",
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		rawURI := req.Params.URI
		skillName, refFile, ok := parseSkillRefURI(rawURI)
		if !ok {
			return nil, mcp.ResourceNotFoundError(rawURI)
		}
		data, err := fs.ReadFile(dynatraceaccountmcp.SkillsFS, path.Join("skills", skillName, "references", refFile))
		if err != nil {
			return nil, mcp.ResourceNotFoundError(rawURI)
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      rawURI,
				MIMEType: "text/markdown",
				Text:     string(data),
			}},
		}, nil
	})
}

func parseSingleSegment(rawURI, prefix string) (string, bool) {
	rest, ok := strings.CutPrefix(rawURI, prefix)
	if !ok || rest == "" || strings.ContainsAny(rest, "/\\?#") {
		return "", false
	}
	decoded, err := url.PathUnescape(rest)
	if err != nil || decoded == "" || decoded == "." || decoded == ".." || strings.ContainsAny(decoded, "/\\") {
		return "", false
	}
	return decoded, true
}

func parseSkillRefURI(rawURI string) (skillName, refFile string, ok bool) {
	rest, has := strings.CutPrefix(rawURI, "dynatrace://skills/")
	if !has {
		return "", "", false
	}
	sName, filePart, has := strings.Cut(rest, "/references/")
	if !has || sName == "" || filePart == "" || strings.ContainsAny(filePart, "\\?#") {
		return "", "", false
	}
	sDecoded, err1 := url.PathUnescape(sName)
	if err1 != nil || sDecoded == "" || sDecoded == "." || sDecoded == ".." || strings.ContainsAny(sDecoded, "/\\?#") {
		return "", "", false
	}
	parts := strings.Split(filePart, "/")
	cleanSegs := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" {
			return "", "", false
		}
		dec, err := url.PathUnescape(seg)
		if err != nil || dec == "" || dec == "." || dec == ".." || strings.ContainsAny(dec, "/\\?#") {
			return "", "", false
		}
		cleanSegs = append(cleanSegs, dec)
	}
	return sDecoded, strings.Join(cleanSegs, "/"), true
}

func CompletionHandler() func(context.Context, *mcp.CompleteRequest) (*mcp.CompleteResult, error) {
	cat := loadCatalog()
	timeframes := []string{"15m", "30m", "1h", "2h", "6h", "12h", "24h", "7d", "30d"}
	severities := []string{"CRITICAL", "ERROR", "WARN", "INFO"}

	return func(_ context.Context, req *mcp.CompleteRequest) (*mcp.CompleteResult, error) {
		if req == nil || req.Params == nil || req.Params.Ref == nil {
			return &mcp.CompleteResult{Completion: mcp.CompletionResultDetails{Values: []string{}}}, nil
		}
		argName := req.Params.Argument.Name
		prefix := strings.ToLower(strings.TrimSpace(req.Params.Argument.Value))
		var candidates []string
		switch req.Params.Ref.Type {
		case "ref/prompt":
			switch argName {
			case "timeframe":
				candidates = timeframes
			case "severity":
				candidates = severities
			}
		case "ref/resource":
			switch argName {
			case "name":
				for _, sk := range cat.skills {
					candidates = append(candidates, sk.Name)
				}
			case "file":
				var skillCtx string
				if req.Params.Context != nil {
					skillCtx = req.Params.Context.Arguments["name"]
				}
				if skillCtx != "" {
					candidates = cat.skillRefs[skillCtx]
				}
			}
		}
		var matched []string
		for _, c := range candidates {
			if prefix == "" || strings.Contains(strings.ToLower(c), prefix) {
				matched = append(matched, c)
			}
		}
		if matched == nil {
			matched = []string{}
		}
		return &mcp.CompleteResult{
			Completion: mcp.CompletionResultDetails{
				Values: matched,
				Total:  len(matched),
			},
		}, nil
	}
}
