package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	if Version == "" || GitCommit == "" || BuildDate == "" {
		t.Fatalf("version vars must have defaults, got %q %q %q", Version, GitCommit, BuildDate)
	}
}

func TestShortReturnsTheTag(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v3.1.0"
	if got := Short(); got != "v3.1.0" {
		t.Errorf("Short() = %q, want %q", got, "v3.1.0")
	}
}

func TestStringIncludesEveryField(t *testing.T) {
	oldV, oldC, oldD := Version, GitCommit, BuildDate
	defer func() { Version, GitCommit, BuildDate = oldV, oldC, oldD }()
	Version, GitCommit, BuildDate = "v3.1.0", "abc1234def5678", "2026-11-07T18:00:00Z"

	got := String()
	for _, want := range []string{
		"v3.1.0", "abc1234", "2026-11-07T18:00:00Z",
		runtime.Version(), runtime.GOOS, runtime.GOARCH,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("String() = %q, missing %q", got, want)
		}
	}
	if strings.Contains(got, "abc1234def5678") {
		t.Errorf("String() should abbreviate the commit: %q", got)
	}
}

func TestShortCommitLeavesShortValuesAlone(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"abc", "abc"},
		{"1234567", "1234567"},
		{"12345678", "1234567"},
		{"unknown", "unknown"},
	} {
		if got := short(tc.in); got != tc.want {
			t.Errorf("short(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
