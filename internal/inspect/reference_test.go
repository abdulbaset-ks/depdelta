package inspect

// Simple versions of the code that was made faster. The tests compare both.

import (
	"bytes"
	"maps"
	"slices"
)

// refFind is a plain search, one pass per keyword and region. It returns the
// offset of the first match that is code in text, or -1. The
// expression only runs on a window around each keyword hit, which keeps
// large and minified files fast. Every pattern matches within a few hundred
// bytes, so the window loses nothing.
func (p pattern) refFind(text, lower []byte, style commentStyle, from, to int) int {
	near := map[int]bool{} // places of keywords
	for _, n := range p.needles {
		for i := from; i < min(to, len(text)); {
			if !bytes.HasPrefix(lower[i:], n) {
				i++
				continue
			}
			near[i] = true
			i += len(n)
		}
	}
	at := slices.Sorted(maps.Keys(near))
	best := -1
	for len(at) > 0 {
		// Take places that are near each other together.
		n := 1
		for n < len(at) && at[n]-at[n-1] <= 1024 && at[n]-at[0] <= 4096 {
			n++
		}
		start := max(0, at[0]-512, 1+bytes.LastIndexByte(text[:at[0]], '\n'))
		end := min(len(text), at[n-1]+p.longest+512)
		at = at[n:]
		for start < end {
			loc := p.re.FindIndex(text[start:end])
			if loc == nil {
				break
			}
			m := text[start+loc[0] : start+loc[1]]
			off := start + loc[0]
			next, commented := newComments(text, style).skip(off)
			if p.valid != nil && !p.valid(m) {
				start += loc[1]
			} else if commented {
				start = max(next, off+1)
			} else {
				if best < 0 || off < best {
					best = off
				}
				break
			}
		}
	}
	return best
}

// lowerASCII lower-cases A to Z only. Unlike bytes.ToLower it never changes
// the length (U+212A, the Kelvin sign, is three bytes and its lower case
// one), so offsets into the result are offsets into the text.
func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// refMoneroAddress is findMoneroAddress, one byte after the other.
func refMoneroAddress(b []byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] != '"' && b[i] != '\'' && b[i] != '`' {
			continue
		}
		j := i + 1
		for j < len(b) && isBase58(b[j]) {
			j++
		}
		n := j - i - 1
		if j < len(b) && b[j] == b[i] && (n == 95 || n == 106) && (b[i+1] == '4' || b[i+1] == '8') &&
			(b[i+2] >= '0' && b[i+2] <= '9' || b[i+2] == 'A' || b[i+2] == 'B') && mixedBase58(b[i+1:j]) {
			return i + 1
		}
		i = j - 1
	}
	return -1
}

// refEncodedBlob is findEncodedBlob, one byte after the other.
func refEncodedBlob(b []byte) int {
	run, start := 0, 0
	allHex := true
	for i := 0; i <= len(b); i++ {
		var c byte
		if i < len(b) {
			c = b[i]
		}
		if i < len(b) && (isAlnum(c) || c == '+' || c == '/' || c == '=') {
			if run == 0 {
				start, allHex = i, true
			}
			allHex = allHex && isHex(c)
			run++
			continue
		}
		if (run >= 300 && !allHex) || (run >= 400 && allHex) {
			quoted := start > 0 && (b[start-1] == '"' || b[start-1] == '\'' || b[start-1] == '`')
			dataURL := start >= 7 && bytes.HasSuffix(b[:start], []byte("base64,"))
			if quoted && !dataURL {
				return start
			}
		}
		run = 0
	}
	return -1
}
