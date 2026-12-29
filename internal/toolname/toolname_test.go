package toolname

import (
	"log/slog"
	"testing"
)

func initWith(t *testing.T, family, toolPrefix string) {
	t.Helper()
	oldFamily, oldPrefix := Family(), Prefix()
	t.Cleanup(func() {
		t.Setenv("TOOL_PREFIX", oldPrefix)
		Init(oldFamily)
	})
	t.Setenv("TOOL_PREFIX", toolPrefix)
	Init(family)
}

func quietLogs(t *testing.T) {
	t.Helper()
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(prev) })
}

func TestNameWithoutPrefixIsUnchanged(t *testing.T) {
	initWith(t, "dt_pl_", "")
	base := "dt_pl_example_tool"
	if got := Name(base); got != base {
		t.Errorf("Name(%q) = %q, want unchanged", base, got)
	}
}

func TestNameReplacesFamilyPrefix(t *testing.T) {
	initWith(t, "dt_pl_", "tenant")
	got, want := Name("dt_pl_example_tool"), "tenant_example_tool"
	if got != want {
		t.Errorf("Name = %q, want %q", got, want)
	}
}

func TestTrailingUnderscoreInPrefixIsNormalised(t *testing.T) {
	initWith(t, "dt_pl_", "prod_")
	if got, want := Name("dt_pl_dql_query"), "prod_dql_query"; got != want {
		t.Errorf("Name with TOOL_PREFIX=prod_ = %q, want %q", got, want)
	}
	if got, want := Prefix(), "prod"; got != want {
		t.Errorf("Prefix() = %q, want %q", got, want)
	}
	if got, want := Base("prod_dql_query"), "dt_pl_dql_query"; got != want {
		t.Errorf("Base() = %q, want %q", got, want)
	}
}

func TestNamePrependsWhenFamilyAbsent(t *testing.T) {
	initWith(t, "dt_pl_", "tenant")
	got, want := Name("other_tool"), "tenant_other_tool"
	if got != want {
		t.Errorf("Name = %q, want %q", got, want)
	}
}

func TestPrefixAccessor(t *testing.T) {
	initWith(t, "dt_cl_", "")
	if got := Prefix(); got != "" {
		t.Errorf("Prefix() with no TOOL_PREFIX = %q, want empty", got)
	}
	initWith(t, "dt_cl_", "tenant")
	if got := Prefix(); got != "tenant" {
		t.Errorf("Prefix() = %q, want %q", got, "tenant")
	}
}

func TestNameAndBaseAcrossFamilies(t *testing.T) {
	cases := []struct {
		name       string
		family     string
		toolPrefix string
		base       string
		wantWire   string
		wantBase   string
	}{
		{"account, no prefix", "dt_ac_", "", "dt_ac_users_list", "dt_ac_users_list", ""},
		{"classic, no prefix", "dt_cl_", "", "dt_cl_entities_list", "dt_cl_entities_list", ""},
		{"configuration, no prefix", "dt_cfg_", "", "dt_cfg_dashboard_list", "dt_cfg_dashboard_list", ""},
		{"platform, no prefix", "dt_pl_", "", "dt_pl_dql_query", "dt_pl_dql_query", ""},

		{"account renamed", "dt_ac_", "acme", "dt_ac_users_list", "acme_users_list", ""},
		{"classic renamed", "dt_cl_", "acme", "dt_cl_entities_list", "acme_entities_list", ""},
		{"configuration renamed", "dt_cfg_", "acme", "dt_cfg_dashboard_list", "acme_dashboard_list", ""},
		{"platform renamed", "dt_pl_", "acme", "dt_pl_dql_query", "acme_dql_query", ""},

		{"foreign base keeps its whole name", "dt_pl_", "acme", "dt_cl_entities_list", "acme_dt_cl_entities_list", "dt_pl_dt_cl_entities_list"},
		{"prefix may contain digits", "dt_pl_", "t2", "dt_pl_dql_query", "t2_dql_query", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			initWith(t, tc.family, tc.toolPrefix)
			got := Name(tc.base)
			if got != tc.wantWire {
				t.Errorf("Name(%q) = %q, want %q", tc.base, got, tc.wantWire)
			}
			wantBase := tc.wantBase
			if wantBase == "" {
				wantBase = tc.base
			}
			if back := Base(got); back != wantBase {
				t.Errorf("Base(%q) = %q, want %q", got, back, wantBase)
			}
		})
	}
}

func TestBaseLeavesForeignNamesAlone(t *testing.T) {
	initWith(t, "dt_pl_", "acme")
	if got := Base("something_else"); got != "something_else" {
		t.Errorf("Base(%q) = %q, want it unchanged", "something_else", got)
	}
	initWith(t, "dt_pl_", "")
	if got := Base("dt_pl_dql_query"); got != "dt_pl_dql_query" {
		t.Errorf("Base with no prefix must be identity, got %q", got)
	}
}

func TestFamilyReportsWhatInitWasGiven(t *testing.T) {
	initWith(t, "dt_cfg_", "")
	if got := Family(); got != "dt_cfg_" {
		t.Errorf("Family() = %q, want %q", got, "dt_cfg_")
	}
}

func TestInitReadsTheEnvironmentEachTime(t *testing.T) {
	initWith(t, "dt_ac_", "one")
	if got := Name("dt_ac_x"); got != "one_x" {
		t.Fatalf("Name = %q, want %q", got, "one_x")
	}
	t.Setenv("TOOL_PREFIX", "two")
	Init("dt_ac_")
	if got := Name("dt_ac_x"); got != "two_x" {
		t.Errorf("Name = %q, want %q", got, "two_x")
	}
}
