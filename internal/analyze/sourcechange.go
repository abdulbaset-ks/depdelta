package analyze

import (
	"slices"

	"github.com/abdulbaset-ks/depdelta/internal/diff"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// addSourceChanges records where the registry packages of a change now come
// from. A registry the project did not use before counts as a source outside
// the registry (non-registry). A version that kept its number but moved, or
// has another digest, is flagged source-changed.
func (c *Change) addSourceChanges(changes []diff.SourceChange) {
	c.SourceChanges = changes
	moved := false
	for _, s := range changes {
		if s.NewHost && !slices.Contains(c.Sources, s.To) {
			c.Sources = append(c.Sources, s.To)
		}
		moved = moved || s.Moved()
	}
	if len(c.Sources) > 0 {
		c.Host = lockfile.SourceHost(c.Sources[0])
	}
	if moved {
		c.Flags = append(c.Flags, FlagSourceChanged)
	}
}

// allowSources removes the flags that sp answers: non-registry when it
// allows every source, and source-changed when it allows every registry the
// versions moved to. A changed digest is never excused.
func (c *Change) allowSources(sp SourcePolicy) {
	sources, moves := len(c.Sources) > 0, len(c.SourceChanges) > 0
	for _, s := range c.Sources {
		sources = sources && sp.Allows(s)
	}
	for _, s := range c.SourceChanges {
		moves = moves && !s.DigestChanged && sp.Allows(s.To)
	}
	c.SourcesAllowed = sources || (moves && len(c.Sources) == 0)
	c.Flags = slices.DeleteFunc(c.Flags, func(f Flag) bool {
		return (f == FlagNonRegistry && sources) || (f == FlagSourceChanged && moves)
	})
}
