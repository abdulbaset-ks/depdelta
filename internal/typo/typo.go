// Package typo flags package names that imitate popular packages
// (typosquatting), such as "reqeusts" for "requests" or "yarsg" for "yargs".
//
// It compares a name against embedded lists of the most popular packages of
// each ecosystem. A popular package is never flagged itself. The lists are
// refreshed with gen.go.
package typo

import (
	_ "embed"
	"strings"
	"sync"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

var (
	//go:embed data/npm.txt
	npmList string
	//go:embed data/pypi.txt
	pypiList string
	//go:embed data/crates.txt
	cratesList string
)

// targets is how many of the most popular names a lookalike is compared
// with. Squatters copy famous names; comparing against the long tail only
// adds false alarms between unrelated small packages.
const targets = 3000

type list struct {
	known   map[string]bool // every listed name, normalized
	targets []string        // the most popular names, normalized, by rank
	display map[string]string
}

var (
	once  sync.Once
	lists map[lockfile.Ecosystem]*list
)

func load() {
	lists = map[lockfile.Ecosystem]*list{
		lockfile.Npm:      parse(npmList, lockfile.Npm),
		lockfile.PyPI:     parse(pypiList, lockfile.PyPI),
		lockfile.CratesIO: parse(cratesList, lockfile.CratesIO),
	}
}

func parse(text string, eco lockfile.Ecosystem) *list {
	l := &list{known: map[string]bool{}, display: map[string]string{}}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n := normalize(eco, line)
		if l.known[n] {
			continue
		}
		l.known[n] = true
		l.display[n] = line
		if len(l.targets) < targets {
			l.targets = append(l.targets, n)
		}
	}
	return l
}

// normalize applies each registry's own name equivalence: PyPI treats runs
// of "-", "_" and "." alike and ignores case; crates.io treats "-" and "_"
// alike.
func normalize(eco lockfile.Ecosystem, name string) string {
	name = strings.ToLower(name)
	switch eco {
	case lockfile.PyPI:
		var b strings.Builder
		sep := false
		for _, r := range name {
			if r == '-' || r == '_' || r == '.' {
				sep = true
				continue
			}
			if sep && b.Len() > 0 {
				b.WriteByte('-')
			}
			sep = false
			b.WriteRune(r)
		}
		return b.String()
	case lockfile.CratesIO:
		return strings.ReplaceAll(name, "_", "-")
	}
	return name
}

// Match describes a lookalike.
type Match struct {
	// Target is the popular package the name imitates.
	Target string `json:"target"`
	// How explains the resemblance in plain words.
	How string `json:"how"`
}

// Known reports whether name is one of the popular packages.
func Known(eco lockfile.Ecosystem, name string) bool {
	once.Do(load)
	l := lists[eco]
	return l != nil && l.known[normalize(eco, name)]
}

// Check reports whether name imitates a popular package of its ecosystem.
func Check(eco lockfile.Ecosystem, name string) (Match, bool) {
	once.Do(load)
	l := lists[eco]
	if l == nil {
		return Match{}, false
	}
	n := normalize(eco, name)
	if l.known[n] {
		return Match{}, false
	}
	for _, t := range l.targets {
		if how := resemble(eco, n, t); how != "" {
			return Match{Target: l.display[t], How: how}, true
		}
	}
	return Match{}, false
}

// resemble returns how candidate imitates target, or "".
func resemble(eco lockfile.Ecosystem, c, t string) string {
	if c == t {
		return ""
	}
	// A scoped npm package copied without its scope, or a popular unscoped
	// name moved under a scope: "@types/node" vs "types-node", "@evil/lodash".
	if eco == lockfile.Npm {
		if scope, rest, ok := splitScope(t); ok {
			if (len(rest) >= 5 && c == rest) || c == scope+"-"+rest || (len(rest) >= 3 && c == scope+rest) {
				return "copies the scoped name without its scope"
			}
		}
		if _, rest, ok := splitScope(c); ok && len(t) >= 6 && rest == t && !strings.HasPrefix(t, "@") {
			return "puts the popular name under another scope"
		}
	}
	cs, ts := stripSeparators(c), stripSeparators(t)
	if len(ts) >= 5 && cs == ts {
		return "changes only the separators"
	}
	if homoglyphs(c) == homoglyphs(t) && len(t) >= 4 {
		return "swaps look-alike characters"
	}
	if d := absDiff(len(c), len(t)); d > 1 {
		return ""
	}
	// One edit is a typo for names long enough that one edit is a small
	// change; short names collide by chance ("ms" and "mz").
	if len(t) >= 5 && editDistance(c, t) == 1 {
		switch {
		case len(c) == len(t) && isSwap(c, t):
			return "swaps two letters"
		case len(c) > len(t):
			return "adds one character"
		case len(c) < len(t):
			return "drops one character"
		default:
			return "changes one character"
		}
	}
	return ""
}

func splitScope(name string) (scope, rest string, ok bool) {
	if !strings.HasPrefix(name, "@") {
		return "", "", false
	}
	i := strings.IndexByte(name, '/')
	if i < 0 {
		return "", "", false
	}
	return name[1:i], name[i+1:], true
}

func stripSeparators(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' {
			return -1
		}
		return r
	}, s)
}

// homoglyphs folds characters that read alike in many fonts.
func homoglyphs(s string) string {
	s = strings.ReplaceAll(s, "rn", "m")
	s = strings.ReplaceAll(s, "vv", "w")
	return strings.Map(func(r rune) rune {
		switch r {
		case '0':
			return 'o'
		case '1', 'i':
			return 'l'
		case '5':
			return 's'
		}
		return r
	}, s)
}

func isSwap(a, b string) bool {
	var diff []int
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			diff = append(diff, i)
		}
	}
	return len(diff) == 2 && diff[1] == diff[0]+1 && a[diff[0]] == b[diff[1]] && a[diff[1]] == b[diff[0]]
}

// editDistance is the optimal string alignment distance: insertions,
// deletions, substitutions and swaps of neighbors each cost one.
func editDistance(a, b string) int {
	prev2 := make([]int, len(b)+1)
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return prev[len(b)]
}

func absDiff(a, b int) int {
	if a > b {
		return a - b
	}
	return b - a
}
