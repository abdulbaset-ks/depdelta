package diff

import (
	"regexp"
	"strings"
)

var goPseudo = regexp.MustCompile(`^(\d+\.\d+\.\d+)-0\.(\d{14})-[0-9a-f]{12}$`)

// CompareVersions orders two version strings. It understands the common
// shapes used by npm, PyPI, Go and Cargo (semver, PEP 440 and Go
// pseudo-versions) well enough to tell an upgrade from a downgrade. It
// returns -1, 0 or 1.
func CompareVersions(a, b string) int {
	if a == b {
		return 0
	}
	ta, tb := tokenize(a), tokenize(b)
	for i := 0; i < len(ta) || i < len(tb); i++ {
		var x, y token
		if i < len(ta) {
			x = ta[i]
		} else {
			x = endToken
		}
		if i < len(tb) {
			y = tb[i]
		} else {
			y = endToken
		}
		// Trailing zeros do not count: 1.0 is 1.0.0 (PEP 440, Maven).
		if (x.kind == kindEnd && y.isZero()) || (y.kind == kindEnd && x.isZero()) {
			continue
		}
		if c := x.compare(y); c != 0 {
			return c
		}
	}
	return 0
}

type tokenKind int

// Ordering of kinds when two different kinds meet at the same position:
// a pre-release (1.0.0-rc1, 1.0rc1) sorts before the release, which sorts
// before a post-release or extra number (1.0.post1, 1.0.1).
const (
	kindPre tokenKind = iota
	kindEnd
	kindPost
	kindNum
)

type token struct {
	kind tokenKind
	num  string // digits without leading zeros
	str  string
}

var endToken = token{kind: kindEnd}

func (t token) isZero() bool { return t.kind == kindNum && t.num == "" }

func (t token) compare(o token) int {
	if t.kind != o.kind {
		if t.kind < o.kind {
			return -1
		}
		return 1
	}
	switch t.kind {
	case kindNum:
		if len(t.num) != len(o.num) {
			if len(t.num) < len(o.num) {
				return -1
			}
			return 1
		}
		return strings.Compare(t.num, o.num)
	case kindPre, kindPost:
		if r := preRank(t.str) - preRank(o.str); r != 0 {
			if r < 0 {
				return -1
			}
			return 1
		}
		return strings.Compare(t.str, o.str)
	}
	return 0
}

// preRank orders well-known pre-release labels.
func preRank(s string) int {
	if strings.HasPrefix(s, "~") {
		return -1 // a Go pseudo-version: before any named pre-release
	}
	switch s {
	case "dev":
		return 0
	case "a", "alpha":
		return 1
	case "b", "beta":
		return 2
	case "m", "milestone": // Maven: after beta, before release candidates
		return 3
	case "c", "rc", "cr", "pre", "preview":
		return 4
	}
	return 5
}

func tokenize(v string) []token {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i] // build metadata does not affect ordering
	}
	if i := strings.IndexByte(v, '!'); i >= 0 {
		v = v[i+1:] // PEP 440 epochs are rare; ignore them
	}
	// A Go pseudo-version "X.Y.Z-0.<timestamp>-<hash>" is a commit before
	// X.Y.Z: a pre-release ordered by its timestamp. (The other form,
	// "X.Y.Z-pre.0.<timestamp>-<hash>", already sorts after X.Y.Z-pre.)
	if m := goPseudo.FindStringSubmatch(v); m != nil {
		return append(tokenize(m[1]), token{kind: kindPre, str: "~" + m[2]})
	}
	var out []token
	for i := 0; i < len(v); {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			n := strings.TrimLeft(v[i:j], "0")
			out = append(out, token{kind: kindNum, num: n})
			i = j
		case c >= 'a' && c <= 'z':
			j := i
			for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				j++
			}
			word := v[i:j]
			i = j
			switch word {
			case "final", "ga", "release":
				continue // Maven: the release itself (5.4.0.Final is 5.4.0)
			case "cr":
				word = "rc" // Maven: same as rc
			case "milestone":
				word = "m"
			}
			kind := kindPre
			switch word {
			case "post", "r", "rev", "patch", "sp", "p", "pl":
				// Post-releases: PEP 440 .post, Maven service packs (sp),
				// Composer patch levels (-p1, -pl1).
				kind = kindPost
			}
			out = append(out, token{kind: kind, str: word})
		default:
			i++ // separators: . - _
		}
	}
	return out
}

// IsMajorBump reports whether the first non-zero component of the version
// grew, which is how semver signals breaking changes (0.x minors count).
func IsMajorBump(from, to string) bool {
	a, b := leading(from), leading(to)
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	// Zero components are stored as "" (leading zeros are trimmed). Walk
	// past equal zeros; the first differing or non-zero component decides.
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return cmpNum(b[i], a[i]) > 0
		}
		if a[i] != "" {
			return false
		}
	}
	return false
}

// leading returns up to three leading numeric components.
func leading(v string) []string {
	var nums []string
	for _, t := range tokenize(v) {
		if t.kind != kindNum || len(nums) == 3 {
			break
		}
		nums = append(nums, t.num)
	}
	return nums
}

func cmpNum(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}
