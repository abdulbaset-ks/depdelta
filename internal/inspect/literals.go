package inspect

import (
	"bytes"
	"encoding/binary"
	"regexp/syntax"
	"slices"
	"strings"
)

// Most places where a pattern's keyword occurs do not match its expression,
// and running the expression to find out is slow. What it cannot match
// without is worked out from the expression itself: lists of strings, all
// lower case, of which every match contains at least one from each list.

// required returns such lists for an expression, the most telling first. No
// lists means nothing is known.
func required(expr string) [][]string {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	l := literalsOf(re)
	l.flush()
	byTelling(l.lists)
	return l.lists[:min(len(l.lists), 3)]
}

func byTelling(lists [][]string) {
	slices.SortStableFunc(lists, func(a, b []string) int { return telling(b) - telling(a) })
}

// literals describes what a part of an expression matches.
type literals struct {
	// exact, when not nil, is everything it can match, in lower case.
	exact []string
	// lists hold what every match contains.
	lists [][]string
}

const maxExact = 40

var nothing = []string{""}

func literalsOf(re *syntax.Regexp) literals {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return literals{exact: nothing}
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r > 0x7f {
				return literals{}
			}
		}
		return literals{exact: []string{strings.ToLower(string(re.Rune))}}
	case syntax.OpCharClass:
		var exact []string
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1] > 0x7f || int(re.Rune[i+1]-re.Rune[i])+len(exact) >= maxExact {
				return literals{}
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if s := strings.ToLower(string(r)); !slices.Contains(exact, s) {
					exact = append(exact, s)
				}
			}
		}
		return literals{exact: exact}
	case syntax.OpCapture:
		return literalsOf(re.Sub[0])
	case syntax.OpQuest:
		if l := literalsOf(re.Sub[0]); l.exact != nil && len(l.exact) < maxExact {
			return literals{exact: append(slices.Clone(l.exact), "")}
		}
	case syntax.OpPlus:
		l := literalsOf(re.Sub[0])
		l.flush()
		return l
	case syntax.OpRepeat:
		if re.Min > 0 {
			l := literalsOf(re.Sub[0])
			l.flush()
			return l
		}
	case syntax.OpConcat:
		all := literals{exact: nothing}
		for _, sub := range re.Sub {
			l := literalsOf(sub)
			if all.exact != nil && l.exact != nil && len(all.exact)*len(l.exact) <= maxExact {
				var joined []string
				for _, a := range all.exact {
					for _, b := range l.exact {
						joined = append(joined, a+b)
					}
				}
				all.exact = joined
				continue
			}
			all.flush()
			all.lists = append(all.lists, l.lists...)
			// What follows is joined to this part only when this part is known.
			if all.exact = l.exact; l.exact == nil {
				all.exact = nothing
			}
		}
		if len(all.lists) > 0 {
			all.flush()
		}
		return all
	case syntax.OpAlternate:
		var exact []string
		var known [][][]string // the lists of each alternative, most telling first
		isExact, most := true, 1<<20
		for _, sub := range re.Sub {
			l := literalsOf(sub)
			if isExact = isExact && l.exact != nil; isExact {
				exact = append(exact, l.exact...)
			}
			l.flush()
			byTelling(l.lists)
			known = append(known, l.lists)
			most = min(most, len(l.lists))
		}
		if isExact && len(exact) <= maxExact {
			return literals{exact: exact}
		}
		if most == 0 {
			return literals{}
		}
		// A match has something from the first list of one of the
		// alternatives, and also from the second list of one of them.
		var all literals
		for i := range 2 {
			var list []string
			for _, lists := range known {
				list = append(list, lists[min(i, len(lists)-1)]...)
			}
			if list = shortest(list); i == 0 || !slices.Equal(list, all.lists[0]) {
				all.lists = append(all.lists, list)
			}
		}
		return all
	}
	return literals{}
}

// flush turns the exact strings into a list.
func (l *literals) flush() {
	if l.exact != nil && telling(l.exact) > 0 {
		l.lists = append(l.lists, shortest(l.exact))
	}
	l.exact = nil
}

// shortest leaves out strings that contain another one.
func shortest(list []string) (out []string) {
	for i, s := range list {
		if !slices.ContainsFunc(list, func(o string) bool { return o != s && strings.Contains(s, o) }) && !slices.Contains(list[:i], s) {
			out = append(out, s)
		}
	}
	return out
}

// telling rates a list by its least telling string.
func telling(list []string) int {
	least := 1 << 20
	for _, s := range list {
		least = min(least, rarity([]byte(s)))
	}
	return least
}

// mayMatchIn reports whether text, cut around a keyword, has what the
// expression needs. lower is room for a copy of it.
func (p *pattern) mayMatchIn(text []byte, lower []byte) bool {
	if len(p.required) == 0 || len(text) > len(lower) {
		return true
	}
	lower = lower[:len(text)]
	if !lowerInto(lower, text) && (bytes.Contains(text, longS) || bytes.Contains(text, kelvin)) {
		return true
	}
	if p.quick != nil && !p.quick(lower) {
		return false
	}
	for _, list := range p.required {
		if !slices.ContainsFunc(list, func(s []byte) bool { return bytes.Contains(lower, s) }) {
			return false
		}
	}
	return true
}

// The characters other than ASCII that an expression with (?i) takes for an
// "s" and a "k".
var longS, kelvin = []byte("ſ"), []byte("K")

// lowerInto copies src to dst, of the same length, with A to Z in lower
// case, and reports whether all of it is ASCII.
func lowerInto(dst, src []byte) (ascii bool) {
	const (
		ones = 0x0101010101010101
		high = 0x80 * ones
	)
	var seen uint64
	i := 0
	for ; i+8 <= len(src) && i+8 <= len(dst); i += 8 {
		x := binary.LittleEndian.Uint64(src[i:])
		seen |= x
		// The high bit of each byte of upper: it is an ASCII letter A to Z.
		low := x &^ high
		upper := (low + (0x80-'A')*ones) &^ (low + (0x7f-'Z')*ones) &^ x & high
		binary.LittleEndian.PutUint64(dst[i:], x|upper>>2)
	}
	for ; i < len(src); i++ {
		c := src[i]
		seen |= uint64(c)
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst[i] = c
	}
	return seen&high == 0
}
