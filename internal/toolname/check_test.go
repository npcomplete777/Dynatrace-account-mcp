package toolname

import (
	"strings"
	"testing"
)

func TestNameProblem(t *testing.T) {
	if p := nameProblem(strings.Repeat("a", 64)); p != "" {
		t.Errorf("64-char name should pass, got %q", p)
	}
	if p := nameProblem(strings.Repeat("a", 65)); p == "" {
		t.Error("65-char name should be flagged")
	}
	if p := nameProblem("bad.name"); p == "" {
		t.Error("invalid character should be flagged")
	}
	if p := nameProblem("ok-name_2"); p != "" {
		t.Errorf("valid name flagged: %q", p)
	}
}

func TestNameProblemTable(t *testing.T) {
	cases := []struct {
		name        string
		in          string
		wantProblem bool
	}{
		{"empty", "", false},
		{"lower snake", "dt_pl_dql_query", false},
		{"upper and digits", "DT_PL_Query2", false},
		{"hyphen", "dt-pl-query", false},
		{"exactly at the limit", strings.Repeat("a", MaxNameLen), false},
		{"one over the limit", strings.Repeat("a", MaxNameLen+1), true},
		{"dot", "dt.pl.query", true},
		{"space", "dt pl query", true},
		{"slash", "dt/pl", true},
		{"colon", "dt:pl", true},
		{"non-ascii", "dt_pl_qüery", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nameProblem(tc.in)
			if tc.wantProblem && got == "" {
				t.Errorf("nameProblem(%q) = %q, want a problem", tc.in, got)
			}
			if !tc.wantProblem && got != "" {
				t.Errorf("nameProblem(%q) = %q, want none", tc.in, got)
			}
		})
	}
}

func TestPrefixCountsTowardLimit(t *testing.T) {
	quietLogs(t)
	initWith(t, "dt_pl_", strings.Repeat("p", 20))

	name := Name("dt_pl_" + strings.Repeat("a", 50))
	if len(name) <= MaxNameLen {
		t.Fatalf("test setup: expected an oversized final name, got %d chars", len(name))
	}
	if nameProblem(name) == "" {
		t.Error("oversized prefixed name should be flagged")
	}
	if len(Problems()) != 1 {
		t.Errorf("expected the oversized name to be recorded, got %v", Problems())
	}
}

func TestRenameChangesWhetherNamesFit(t *testing.T) {
	quietLogs(t)
	const base = "dt_cfg_" + "settings_objects_effective_values_for_schema_and_scope_x"
	if len(base) > MaxNameLen {
		t.Fatalf("test setup: base name is already %d chars", len(base))
	}

	initWith(t, "dt_cfg_", strings.Repeat("t", 30))
	long := Name(base)
	if nameProblem(long) == "" {
		t.Errorf("expected %d-char renamed name to be flagged", len(long))
	}

	initWith(t, "dt_cfg_", "t")
	short := Name(base)
	if nameProblem(short) != "" {
		t.Errorf("renamed name %q (%d chars) should be acceptable", short, len(short))
	}
	if len(Problems()) != 0 {
		t.Errorf("expected no problems after the short rename, got %v", Problems())
	}
}

func TestPrefixProblem(t *testing.T) {
	initWith(t, "dt_pl_", "")
	if p := PrefixProblem(); p != "" {
		t.Errorf("no prefix should be acceptable, got %q", p)
	}
	initWith(t, "dt_pl_", "dtprod")
	if p := PrefixProblem(); p != "" {
		t.Errorf("valid prefix flagged: %q", p)
	}
	initWith(t, "dt_pl_", "dt.prod")
	if PrefixProblem() == "" {
		t.Error("prefix with an invalid character should be flagged")
	}
	initWith(t, "dt_pl_", strings.Repeat("p", MaxNameLen))
	if PrefixProblem() == "" {
		t.Error("over-length prefix should be flagged")
	}
}

func TestProblemsRecordEachNameOnce(t *testing.T) {
	quietLogs(t)
	initWith(t, "dt_pl_", "")

	bad := strings.Repeat("a", MaxNameLen+1)
	for range 3 {
		checkName(bad)
	}
	checkName(strings.Repeat("b", MaxNameLen+1))
	if got := len(Problems()); got != 2 {
		t.Errorf("expected 2 distinct problems, got %d: %v", got, Problems())
	}
}

func TestProblemsAreOrderedAndDescriptive(t *testing.T) {
	quietLogs(t)
	initWith(t, "dt_pl_", "")

	Name("dt_pl_" + strings.Repeat("a", MaxNameLen))
	Name("dt_pl_bad.name")

	got := Problems()
	if len(got) != 2 {
		t.Fatalf("expected 2 problems, got %v", got)
	}
	if !strings.Contains(got[0], "over the 64-character limit") {
		t.Errorf("first problem should name the length rule: %q", got[0])
	}
	if !strings.Contains(got[1], "only accept [A-Za-z0-9_-]") {
		t.Errorf("second problem should name the charset rule: %q", got[1])
	}
}

func TestNameIsNeverTruncated(t *testing.T) {
	quietLogs(t)
	initWith(t, "dt_pl_", "")
	base := "dt_pl_" + strings.Repeat("a", MaxNameLen)
	if got := Name(base); got != base {
		t.Errorf("Name truncated or renamed an invalid name: %q", got)
	}
}

func TestInitResetsProblems(t *testing.T) {
	quietLogs(t)
	initWith(t, "dt_pl_", "")
	Name("dt_pl_" + strings.Repeat("a", MaxNameLen))
	if len(Problems()) == 0 {
		t.Fatal("test setup: expected a recorded problem")
	}
	initWith(t, "dt_pl_", "")
	if got := Problems(); len(got) != 0 {
		t.Errorf("Init must clear recorded problems, got %v", got)
	}
}
