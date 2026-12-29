package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ToolConfig controls whether an individual MCP tool is enabled.
type ToolConfig struct {
	Enabled *bool `yaml:"enabled"`
}

// yamlConfig is the raw YAML file structure.
type yamlConfig struct {
	Default         string                `yaml:"default"`
	DynamicToolsets bool                  `yaml:"dynamic_toolsets"`
	Tools           map[string]ToolConfig `yaml:"tools"`
}

// ToolFilter decides which tools a server registers.
type ToolFilter struct {
	Path            string
	Found           bool
	MissingErr      error
	Tools           map[string]ToolConfig
	DefaultDisabled bool
	DynamicToolsets bool
}

// Messages lets callers customise file-level error wording.
type Messages struct {
	ParseError     func(path string, err error) error
	InvalidDefault func(path, got string) error
}

// LoadToolFilter reads the YAML tool rules at path using strict field checking
// (KnownFields(true)) so typos like `defaults: disabled` fail closed instead
// of silently enabling every tool.
func LoadToolFilter(path string) (*ToolFilter, error) {
	return LoadToolFilterWith(path, Messages{})
}

// LoadToolFilterWith is LoadToolFilter with customisable error wording.
func LoadToolFilterWith(path string, m Messages) (*ToolFilter, error) {
	f := &ToolFilter{Path: path, Tools: make(map[string]ToolConfig)}

	data, err := readConfinedConfigFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			f.MissingErr = err
			return f, nil
		}
		return nil, MissingFileError(path, err)
	}
	f.Found = true

	var y yamlConfig
	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&y); err != nil && !errors.Is(err, io.EOF) {
			if m.ParseError != nil {
				return nil, m.ParseError(path, err)
			}
			return nil, fmt.Errorf("parsing config file %q: %w", path, err)
		}
	}
	if y.Tools != nil {
		f.Tools = y.Tools
	}
	f.DynamicToolsets = y.DynamicToolsets
	switch strings.ToLower(strings.TrimSpace(y.Default)) {
	case "", "enabled":
	case "disabled":
		f.DefaultDisabled = true
	default:
		if m.InvalidDefault != nil {
			return nil, m.InvalidDefault(path, y.Default)
		}
		return nil, fmt.Errorf("config %q: default must be \"enabled\" or \"disabled\", got %q", path, y.Default)
	}
	return f, nil
}

// Rules reports how many tool or prefix entries the file carried.
func (f *ToolFilter) Rules() int {
	if f == nil {
		return 0
	}
	return len(f.Tools)
}

// IsEnabled reports whether the named tool should be registered.
func (f *ToolFilter) IsEnabled(name string) bool {
	if f == nil {
		return true
	}
	if tc, ok := f.Tools[name]; ok {
		return tc.Enabled == nil || *tc.Enabled
	}
	bestLen := -1
	enabled := !f.DefaultDisabled
	for pattern, tc := range f.Tools {
		if !strings.HasSuffix(pattern, "*") {
			continue
		}
		prefix := strings.TrimSuffix(pattern, "*")
		if strings.HasPrefix(name, prefix) && len(prefix) > bestLen {
			bestLen = len(prefix)
			enabled = tc.Enabled == nil || *tc.Enabled
		}
	}
	return enabled
}

// UnknownRules returns sorted config rules (exact tool names or prefix
// patterns) that did not match any tool name in knownTools. Useful at startup
// to warn operators about typos in config.yaml.
func (f *ToolFilter) UnknownRules(knownTools map[string]bool) []string {
	if f == nil || len(f.Tools) == 0 || len(knownTools) == 0 {
		return nil
	}
	var unknown []string
	for rule := range f.Tools {
		if rule == "*" {
			continue
		}
		if before, ok := strings.CutSuffix(rule, "*"); ok {
			pfx := before
			matched := false
			for name := range knownTools {
				if strings.HasPrefix(name, pfx) {
					matched = true
					break
				}
			}
			if !matched {
				unknown = append(unknown, rule)
			}
			continue
		}
		if !knownTools[rule] {
			unknown = append(unknown, rule)
		}
	}
	sort.Strings(unknown)
	return unknown
}

// ResolveConfigPath returns the config file to read and whether the operator
// named it explicitly.
func ResolveConfigPath() (path string, explicit bool) {
	if p := strings.TrimSpace(os.Getenv("DYNATRACE_CONFIG_FILE")); p != "" {
		return p, true
	}
	const name = "config.yaml"
	if _, err := os.Stat(name); err == nil {
		return name, false
	}
	if exe, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(exe), name); p != name {
			if _, err := os.Stat(p); err == nil {
				return p, false
			}
		}
	}
	return name, false
}

// LoadToolFilterFromEnv resolves, reads, and logs the optional YAML tool filter.
func LoadToolFilterFromEnv() (*ToolFilter, error) {
	return LoadToolFilterFromEnvWith(Messages{})
}

// LoadToolFilterFromEnvWith is LoadToolFilterFromEnv with customisable messages.
func LoadToolFilterFromEnvWith(m Messages) (*ToolFilter, error) {
	path, explicit := ResolveConfigPath()
	f, err := LoadToolFilterWith(path, m)
	if err != nil {
		return nil, err
	}
	if !f.Found {
		if explicit {
			return nil, MissingFileError(path, f.MissingErr)
		}
		LogNoConfigFile(path)
		return f, nil
	}
	LogConfigMode(path, f.DefaultDisabled, f.Rules())
	return f, nil
}

// LogConfigMode logs which file shaped the tool surface via structured slog.
func LogConfigMode(path string, defaultDisabled bool, rules int) {
	mode := "denylist"
	if defaultDisabled {
		mode = "allowlist"
	}
	slog.Info("loaded tool filter config", "path", path, "mode", mode, "rules", rules)
}

// LogNoConfigFile logs that no config file was found via structured slog.
func LogNoConfigFile(path string) {
	slog.Info("no config file found; all tools enabled", "looked_for", path)
}

func readConfinedConfigFile(path string) ([]byte, error) {
	cleaned := filepath.Clean(path)
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	if base == "." || base == "/" || base == string(filepath.Separator) {
		return os.ReadFile(cleaned)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(base)
}

// MissingFileError formats an error for an unreadable config file.
func MissingFileError(path string, err error) error {
	return fmt.Errorf("reading config file %q: %w", path, err)
}
