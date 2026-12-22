package lockfile

import (
	"encoding/binary"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// How pip reads a requirements file (pip/_internal/req/req_file.py): how it
// decodes the bytes, where lines end, and which lines continue. A line that
// pip reads and depdelta does not would install a package unseen.

// pipDecode decodes a requirements file. Like pip it honors a byte order
// mark (Windows PowerShell writes UTF-16) and otherwise reads UTF-8.
func pipDecode(data []byte) string {
	units := func(order binary.ByteOrder, size int, b []byte) string {
		var out strings.Builder
		var u16 []uint16
		for ; len(b) >= size; b = b[size:] {
			if size == 2 {
				u16 = append(u16, order.Uint16(b))
			} else {
				out.WriteRune(rune(order.Uint32(b)))
			}
		}
		out.WriteString(string(utf16.Decode(u16)))
		if len(b) > 0 {
			out.WriteRune(utf8.RuneError) // cut short
		}
		return out.String()
	}
	s := string(data)
	switch {
	case strings.HasPrefix(s, "\xef\xbb\xbf"):
		return s[3:]
	case strings.HasPrefix(s, "\xff\xfe\x00\x00"):
		return units(binary.LittleEndian, 4, data[4:])
	case strings.HasPrefix(s, "\x00\x00\xfe\xff"):
		return units(binary.BigEndian, 4, data[4:])
	case strings.HasPrefix(s, "\xff\xfe"):
		return units(binary.LittleEndian, 2, data[2:])
	case strings.HasPrefix(s, "\xfe\xff"):
		return units(binary.BigEndian, 2, data[2:])
	}
	return s
}

// pipCoding finds an encoding declared in a comment on the first two lines,
// which pip honors ("# -*- coding: latin-1 -*-").
var pipCoding = regexp.MustCompile(`^(?:[^\n]*\n)?[^\n]*#[^\n]*coding[:=][ \t]*([-\w.]+)`)

// pipLines splits text where Python's str.splitlines does: also at form
// feeds, vertical tabs, lone carriage returns and Unicode line separators.
func pipLines(s string) []string {
	var out []string
	for s != "" {
		end := strings.IndexFunc(s, func(r rune) bool {
			switch r {
			case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
				return true
			}
			return false
		})
		if end < 0 {
			return append(out, s)
		}
		out = append(out, s[:end])
		if strings.HasPrefix(s[end:], "\r\n") {
			end++
		}
		_, size := utf8.DecodeRuneInString(s[end:])
		s = s[end+size:]
	}
	return out
}

// pySpace reports whether Python's \s and str.strip match r.
func pySpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

// pipLogicalLines joins the lines that end in a backslash with the next
// one, and drops comments and blank lines. A comment line never continues,
// even when it ends in a backslash, and it ends the line before it.
func pipLogicalLines(s string) []string {
	var out []string
	var cur strings.Builder // a line continued so far
	add := func(l string) {
		if l = strings.TrimFunc(stripComment(l), pySpace); l != "" {
			out = append(out, l)
		}
	}
	for _, l := range pipLines(s) {
		comment := strings.HasPrefix(strings.TrimLeftFunc(l, pySpace), "#")
		if strings.HasSuffix(l, `\`) && !comment {
			cur.WriteString(strings.Trim(l, `\`))
			continue
		}
		if comment {
			cur.WriteString(" ") // so that the comment is seen as one
		}
		cur.WriteString(l)
		add(cur.String())
		cur.Reset()
	}
	add(cur.String())
	return out
}

// stripComment removes a "#" comment that starts a line or follows whitespace.
func stripComment(l string) string {
	space := true
	for i, r := range l {
		if r == '#' && space {
			return l[:i]
		}
		space = pySpace(r)
	}
	return l
}

// pipOption is one option of a requirements file, by its long name.
type pipOption struct{ name, value string }

// pipOptions are the options pip accepts on a line of their own, and
// whether each takes a value.
var pipOptions = map[string]bool{
	"--index-url": true, "--pypi-url": true, "--extra-index-url": true, "--find-links": true, "--no-index": false,
	"--requirement": true, "--constraint": true, "--editable": true,
	"--no-binary": true, "--only-binary": true, "--prefer-binary": false, "--require-hashes": false, "--pre": false,
	"--trusted-host": true, "--use-feature": true, "--all-releases": true, "--only-final": true,
}

var pipShortOptions = map[byte]string{
	'i': "--index-url", 'f': "--find-links", 'r': "--requirement", 'c': "--constraint", 'e': "--editable",
}

// parsePipOptions reads an option line as pip's optparse does: "--name
// value", "--name=value", "-x value" or "-xvalue", with long names cut
// short as long as they stay unambiguous.
func parsePipOptions(l string) []pipOption {
	var out []pipOption
	words := shellWords(l)
	for i := 0; i < len(words); i++ {
		w := words[i]
		var o pipOption
		hasValue := false
		switch {
		case strings.HasPrefix(w, "--"):
			var name string
			name, o.value, hasValue = strings.Cut(w, "=")
			o.name = pipLongOption(name)
		case strings.HasPrefix(w, "-") && len(w) > 1:
			o.name, o.value = pipShortOptions[w[1]], w[2:]
			hasValue = o.value != ""
		}
		if o.name == "" {
			continue
		}
		if pipOptions[o.name] && !hasValue && i+1 < len(words) {
			i++
			o.value = words[i]
		}
		out = append(out, o)
	}
	return out
}

func pipLongOption(name string) string {
	if _, ok := pipOptions[name]; ok {
		return name
	}
	match := ""
	for o := range pipOptions {
		if strings.HasPrefix(o, name) {
			if match != "" {
				return "" // ambiguous: pip refuses the file
			}
			match = o
		}
	}
	return match
}

// shellWords splits a line into words like Python's shlex.split: quotes
// group, and a backslash escapes outside single quotes.
func shellWords(l string) []string {
	var out []string
	var cur strings.Builder
	in, quote := false, rune(0)
	escaped := false
	for _, r := range l {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			in, escaped = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			in, quote = true, r
		case r == ' ' || r == '\t':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			in = true
			cur.WriteRune(r)
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}
