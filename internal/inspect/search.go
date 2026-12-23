package inspect

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"slices"
	"sync"
)

// A search finds the keywords of a set of patterns in one pass over a text,
// in upper or lower case, instead of one pass per keyword.
//
// It looks at four bytes at every second position. Whatever position a
// keyword starts at, one of two neighboring groups of four bytes in it is
// then seen; both are in a table. A look at the table is cheap and almost
// always says no. Only when it does not are the keywords compared.
type search struct {
	patterns []pattern
	keywords [][]int  // the keywords of each pattern, by number
	needles  [][]byte // all different keywords, lower case
	short    []int    // keywords of one or two bytes, which need a pass of their own

	table  [1 << (hashBits - 6)]uint64 // one bit per hash: some keyword has such a group
	number [1 << hashBits]uint16       // by hash, the index in groups
	groups [][]candidate               // keywords with a group of that hash
	before int                         // the farthest a group starts after its keyword
}

// candidate is a keyword with a group of four bytes at offset at.
type candidate struct{ needle, at int }

const (
	hashBits = 16
	fold     = 0x20202020 // makes letters lower case, and other bytes something fixed
)

func hashGroup(x uint32) uint32 { return x * 0x9e3779b1 >> (32 - hashBits) }

func newSearch(patterns []pattern) *search {
	s := &search{patterns: patterns, groups: [][]candidate{nil}}
	number := map[string]int{}
	for _, p := range patterns {
		var ks []int
		for _, n := range p.needles {
			k, ok := number[string(n)]
			if !ok {
				k = len(s.needles)
				number[string(n)] = k
				s.needles = append(s.needles, n)
				s.addNeedle(k, n)
			}
			ks = append(ks, k)
		}
		s.keywords = append(s.keywords, ks)
	}
	for _, c := range s.groups {
		// Of two overlapping keywords seen at once, the first one comes first.
		slices.SortFunc(c, func(a, b candidate) int { return b.at - a.at })
	}
	return s
}

func (s *search) addNeedle(k int, n []byte) {
	if len(n) < 3 {
		s.short = append(s.short, k)
		return
	}
	first := 0 // offset of the first of the two groups
	if len(n) == 3 {
		first = -1
	}
	for at := 1; at+5 <= len(n); at++ {
		if rarity(n[at:at+5]) > rarity(n[first:first+5]) {
			first = at
		}
	}
	for at := first; at <= first+1; at++ {
		s.before = max(s.before, at)
		// A byte outside the keyword can be anything.
		any, x := -1, uint32(0)
		for i := range 4 {
			if at+i < 0 || at+i >= len(n) {
				any = i
			} else {
				x |= uint32(n[at+i]|0x20) << (8 * i)
			}
		}
		if any < 0 {
			s.addGroup(x, candidate{k, at})
			continue
		}
		for c := range uint32(256) {
			if c&0x20 != 0 {
				s.addGroup(x|c<<(8*any), candidate{k, at})
			}
		}
	}
}

func (s *search) addGroup(x uint32, c candidate) {
	h := hashGroup(x)
	s.table[h/64] |= 1 << (h % 64)
	i := s.number[h]
	if i == 0 {
		i = uint16(len(s.groups))
		s.number[h] = i
		s.groups = append(s.groups, nil)
	}
	if !slices.Contains(s.groups[i], c) {
		s.groups[i] = append(s.groups[i], c)
	}
}

// rarity guesses how seldom a piece of a keyword occurs in source code.
func rarity(b []byte) int {
	sum := 0
	for _, c := range b {
		switch {
		case bytes.IndexByte([]byte("etaoinsr "), c) >= 0:
			sum++
		case bytes.IndexByte([]byte("lcdupmhfgbyv.(\"'"), c) >= 0:
			sum += 2
		default:
			sum += 3
		}
	}
	return sum
}

// hits are the places of each keyword in one region.
type hits struct {
	at   [][]int32
	used []int
	all  []int32                         // places of several keywords
	room [maxGroup + 2*window + 128]byte // for a copy of the text around some
}

var hitsPool = sync.Pool{New: func() any { return new(hits) }}

func (h *hits) reset(n int) {
	for _, k := range h.used {
		h.at[k] = h.at[k][:0]
	}
	h.used = h.used[:0]
	for len(h.at) < n {
		h.at = append(h.at, nil)
	}
}

// add records keyword k of length n at offset at, unless it overlaps the
// last place.
func (h *hits) add(k, at, n int) {
	l := h.at[k]
	if len(l) == 0 {
		h.used = append(h.used, k)
	} else if at < int(l[len(l)-1])+n {
		return
	}
	h.at[k] = append(l, int32(at))
}

// find records the keywords that start in text[from:to].
func (s *search) find(text []byte, from, to int, h *hits) {
	h.reset(len(s.needles))
	for _, k := range s.short {
		n := s.needles[k]
		for i := from; i < to; i++ {
			if matchFold(text, i, n) {
				h.add(k, i, len(n))
			}
		}
	}
	i := max(0, from-1) &^ 1
	end := min(len(text), to+s.before+1)
	table := &s.table
	for ; i < end && i+8 <= len(text); i += 6 {
		w := binary.LittleEndian.Uint64(text[i:]) | fold<<32 | fold
		h0, h1, h2 := hashGroup(uint32(w)), hashGroup(uint32(w>>16)), hashGroup(uint32(w>>32))
		found := table[h0/64]>>(h0%64)&1 | table[h1/64]>>(h1%64)&1<<1 | table[h2/64]>>(h2%64)&1<<2
		for ; found != 0; found &= found - 1 {
			j := bits.TrailingZeros64(found)
			s.compare(text, i+2*j, [3]uint32{h0, h1, h2}[j], from, to, h)
		}
	}
	for ; i < end; i += 2 {
		var last [4]byte
		copy(last[:], text[i:])
		if x := hashGroup(binary.LittleEndian.Uint32(last[:]) | fold); table[x/64]>>(x%64)&1 != 0 {
			s.compare(text, i, x, from, to, h)
		}
	}
}

func (s *search) compare(text []byte, i int, hash uint32, from, to int, h *hits) {
	for _, c := range s.groups[s.number[hash]] {
		if at := i - c.at; at >= from && at < to && matchFold(text, at, s.needles[c.needle]) {
			h.add(c.needle, at, len(s.needles[c.needle]))
		}
	}
}

// matchFold reports whether text has the lower-case word n at offset at, in
// any case.
func matchFold(text []byte, at int, n []byte) bool {
	if at+len(n) > len(text) {
		return false
	}
	for i, c := range text[at : at+len(n)] {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != n[i] {
			return false
		}
	}
	return true
}

// match is a pattern found in a region.
type match struct{ pattern, off int }

// run returns the first match of every pattern in each region of text, in
// the order of the patterns and then the regions. Of matches of the same rule
// that start in one region, only the first in this order counts. When expired
// says that time is up, it returns what it has found so far.
func (s *search) run(text []byte, style commentStyle, expired func() bool) []match {
	var out []match
	c := newComments(text, style)
	h := hitsPool.Get().(*hits)
	defer hitsPool.Put(h)
search:
	for from := 0; from < len(text) && !expired(); from += RegionSize {
		to := min(len(text), from+RegionSize)
		s.find(text, from, to, h)
		if len(h.used) == 0 {
			continue
		}
		start := len(out)
		for i := range s.patterns {
			p := &s.patterns[i]
			first, last := h.span(s.keywords[i])
			if first < 0 {
				continue
			}
			// A match can start in the region before or after its keyword's.
			inside := (from == 0 || first >= from+window) && (to == len(text) || last < to-2*window)
			if inside && slices.ContainsFunc(out[start:], func(m match) bool {
				return s.patterns[m.pattern].rule == p.rule && m.off >= from && m.off < to
			}) {
				continue
			}
			if expired() {
				break search
			}
			if off := p.first(text, c, s.keywords[i], h, expired); off >= 0 {
				out = append(out, match{i, off})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b match) int { return a.pattern - b.pattern })
	type place struct {
		rule   Rule
		region int
	}
	seen := map[place]bool{}
	return slices.DeleteFunc(out, func(m match) bool {
		at := place{s.patterns[m.pattern].rule, m.off / RegionSize}
		was := seen[at]
		seen[at] = true
		return was
	})
}

// span returns the first and last place of any of the keywords, or -1.
func (h *hits) span(keywords []int) (first, last int) {
	first, last = -1, -1
	for _, k := range keywords {
		if l := h.at[k]; len(l) > 0 {
			if at := int(l[0]); first < 0 || at < first {
				first = at
			}
			last = max(last, int(l[len(l)-1]))
		}
	}
	return first, last
}

// window is how far around a keyword an expression looks. Every pattern
// matches within a few hundred bytes, so the window loses nothing.
const window = 512

// maxGroup is how far keywords that are looked at together can be apart.
const maxGroup = 4096

// first returns the offset of the first match around the given keywords, or
// -1, passing over matches that are commented out or not valid. The
// expression only runs on a window around each keyword, which keeps large and
// minified files fast. Where windows overlap they are taken together, so that
// a text full of keywords takes no more time than it has to.
func (p *pattern) first(text []byte, c *comments, keywords []int, h *hits, expired func() bool) int {
	at := h.at[keywords[0]]
	if len(keywords) > 1 {
		h.all = h.all[:0]
		for _, k := range keywords {
			h.all = append(h.all, h.at[k]...)
		}
		slices.Sort(h.all)
		at = h.all
	}
	best := -1
	for i := 0; i < len(at); {
		start := int(at[i])
		end := start
		for i++; i < len(at) && int(at[i]) <= min(end+2*window, start+maxGroup); i++ {
			end = int(at[i])
		}
		lo := max(0, start-window)
		if best >= 0 && lo > best || expired() {
			break
		}
		if nl := bytes.LastIndexByte(text[lo:start], '\n'); nl >= 0 {
			lo += nl + 1 // start at a line start so ^ anchors behave
		}
		hi := min(len(text), end+p.longest+window)
		if !p.mayMatchIn(text[lo:hi], h.room[:]) {
			continue
		}
		for lo < hi {
			loc := p.re.FindIndex(text[lo:hi])
			if loc == nil {
				break
			}
			off := lo + loc[0]
			if best >= 0 && off >= best {
				break
			}
			if p.valid != nil && !p.valid(text[off:lo+loc[1]]) {
				lo += max(1, loc[1])
				continue
			}
			if next, commented := c.skip(off); commented {
				lo = max(off+1, next)
				continue
			}
			best = off
			break
		}
	}
	return best
}
