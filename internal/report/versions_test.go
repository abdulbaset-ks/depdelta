package report

import (
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/analyze"
)

func TestNotesNameTheVersion(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	at := now.Add(-3 * time.Hour)
	c := analyze.Change{License: "MIT", PublishedAt: &at}
	if got, want := flagNote(c, analyze.FlagRecent, now), "published 3 hours ago"; got != want {
		t.Errorf("one version: %q, want %q", got, want)
	}
	c.Versions = []analyze.VersionInfo{{Version: "2.0.1", License: "MIT"},
		{Version: "1.0.1", License: "GPL-3.0", PreviousLicense: "MIT", Flags: []analyze.Flag{analyze.FlagLicenseChanged}}}
	if got, want := flagNote(c, analyze.FlagLicenseChanged, now), "1.0.1: license changed: MIT → GPL-3.0"; got != want {
		t.Errorf("two versions: %q, want %q", got, want)
	}
}
