package buildinfo

import "testing"

func TestInfoString(t *testing.T) {
	info := Info{
		Version:   "v0.1.0",
		Commit:    "abc1234",
		BuildDate: "2026-12-28T00:00:00Z",
	}

	got := info.String()
	want := "bronze v0.1.0 (commit=abc1234 built=2026-12-28T00:00:00Z)"
	if got != want {
		t.Fatalf("Info.String() = %q, want %q", got, want)
	}
}

func TestCurrentDefaults(t *testing.T) {
	info := Current()
	if info.Version == "" {
		t.Fatal("Current().Version must not be empty")
	}
	if info.Commit == "" {
		t.Fatal("Current().Commit must not be empty")
	}
	if info.BuildDate == "" {
		t.Fatal("Current().BuildDate must not be empty")
	}
}
