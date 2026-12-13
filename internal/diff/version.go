package diff

import (
	"strings"
)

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
	switch s {
	case "dev":
		return 0
	case "a", "alpha":
		return 1
	case "b", "beta":
		return 2
	case "c", "rc", "pre", "preview":
		return 3
	}
	return 4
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
			kind := kindPre
			if word == "post" || word == "r" || word == "rev" || word == "patch" {
				kind = kindPost
			}
			out = append(out, token{kind: kind, str: word})
			i = j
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
