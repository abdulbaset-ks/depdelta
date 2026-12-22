package inspect

// Simple versions of the code that was made faster. The tests compare both.

import "bytes"

// refFind is the original search, one pass per keyword and region. It returns the offset of the first match in text, or -1. The
// expression only runs on a window around each keyword hit, which keeps
// large and minified files fast. Every pattern matches within a few hundred
// bytes, so the window loses nothing.
func (p pattern) refFind(text, lower []byte, from, to int) int {
	const window = 512
	best := -1
	to = min(to, len(lower))
	for _, n := range p.needles {
		for i, hits := from, 0; i < to && hits < 200; hits++ {
			j := bytes.Index(lower[i:min(len(lower), to+len(n)-1)], n)
			if j < 0 {
				break
			}
			at := i + j
			if best >= 0 && at > best {
				break
			}
			lo := max(0, at-window)
			if nl := bytes.LastIndexByte(text[lo:at], '\n'); nl >= 0 {
				lo += nl + 1 // start at a line start so ^ anchors behave
			}
			hi := min(len(text), at+len(n)+window)
			if loc := p.re.FindIndex(text[lo:hi]); loc != nil && (p.valid == nil || p.valid(text[lo+loc[0]:lo+loc[1]])) && !inComment(text, lo+loc[0]) {
				if best < 0 || lo+loc[0] < best {
					best = lo + loc[0]
				}
				break
			}
			i = at + len(n)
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
