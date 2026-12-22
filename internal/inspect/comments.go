package inspect

import (
	"bytes"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

// A match on a line that starts as a comment is not reported: comments
// mention APIs all the time, and code in them does not run. The start of the
// line alone does not prove it: the line may be in the middle of a string,
// or the comment may end before the match. So the text is read as its
// language is, and a match only counts as commented out when both agree.

// commentStyle is how comments of a language look.
type commentStyle int

const (
	jsComments commentStyle = iota
	pyComments
	rustComments
	shellComments
	hashComments  // "#" at the start of a line, as in PowerShell
	batchComments // "REM" or "::"
)

func commentsIn(p string, l lang) commentStyle {
	switch l {
	case langJS:
		return jsComments
	case langPy:
		return pyComments
	case langRust:
		return rustComments
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".bat", ".cmd":
		return batchComments
	case ".ps1":
		return hashComments
	}
	return shellComments
}

// comments finds out whether a place in a text is commented out.
type comments struct {
	text  []byte
	style commentStyle
	spans []span // what is not code, in order
	known int    // how far spans goes; -1 before the text is read
}

// span is a comment, or text in a string that goes over several lines.
type span struct {
	from, to int32
	comment  bool
}

func newComments(text []byte, style commentStyle) *comments {
	return &comments{text: text, style: style, known: -1}
}

// skip reports whether the code at off is commented out, and where to look
// on when it is.
func (c *comments) skip(off int) (next int, commented bool) {
	// Only look back as far as the answer needs, or every match on one long
	// line would search the line again.
	const longLine = 400
	from := max(0, off-longLine-1)
	start := from + bytes.LastIndexByte(c.text[from:off], '\n') + 1
	if off-start > longLine {
		return 0, false // a long (minified) line: the start says little
	}
	line := bytes.TrimLeft(c.text[start:min(len(c.text), off+8)], " \t")
	has := func(marks ...string) bool {
		for _, m := range marks {
			if len(line) >= len(m) && string(line[:len(m)]) == m {
				return true
			}
		}
		return false
	}
	eol := len(c.text)
	if i := bytes.IndexByte(c.text[off:], '\n'); i >= 0 {
		eol = off + i
	}
	star := false // only in a comment that started before the line
	switch c.style {
	case jsComments, rustComments:
		star = has("*")
		if !star && !has("//", "/*") {
			return 0, false
		}
	case pyComments:
		if !has("#", "*") || has("#!") { // "*" in a docstring
			return 0, false
		}
	case shellComments:
		if !has("#") || has("#!") {
			return 0, false
		}
	case hashComments:
		return eol, has("#") && !has("#!")
	case batchComments:
		return eol, has("REM ", "rem ", "@REM ", "@rem ", "::")
	}
	if c.known < 0 {
		c.read()
	}
	i := sort.Search(len(c.spans), func(i int) bool { return int(c.spans[i].to) > off })
	if off >= c.known || i == len(c.spans) || int(c.spans[i].from) > off || star && !c.spans[i].comment {
		return 0, false
	}
	return min(eol, int(c.spans[i].to)), true
}

func (c *comments) read() {
	l := lexer{b: c.text, unsure: len(c.text)}
	switch c.style {
	case jsComments:
		l.js()
	case pyComments:
		l.py()
	case rustComments:
		l.rust()
	case shellComments:
		l.shell()
	}
	c.spans, c.known = l.spans, l.unsure
}

// lexer splits a text into code and the rest. Where the language allows two
// readings that it cannot tell apart, it stops, and all that follows counts
// as code.
type lexer struct {
	b      []byte
	i      int
	spans  []span
	unsure int // where it stopped, else the length of the text
	looked int // bytes searched for the end of regular expressions
}

func (l *lexer) mark(from, to int, comment bool) {
	if to > from {
		l.spans = append(l.spans, span{int32(from), int32(to), comment})
	}
}

func (l *lexer) at(s string) bool {
	return len(l.b)-l.i >= len(s) && string(l.b[l.i:l.i+len(s)]) == s
}

// find returns where s next is, or the end of the text.
func (l *lexer) find(from int, s string) int {
	if from < len(l.b) {
		if i := bytes.Index(l.b[from:], []byte(s)); i >= 0 {
			return from + i
		}
	}
	return len(l.b)
}

// lineEnd returns the end of the line that i is on. In JavaScript, two
// characters other than ASCII end a line too.
func (l *lexer) lineEnd(i int, js bool) int {
	for ; i < len(l.b); i++ {
		switch c := l.b[i]; {
		case c == '\n' || c == '\r':
			return i
		case js && c == 0xe2 && i+2 < len(l.b) && l.b[i+1] == 0x80 && (l.b[i+2] == 0xa8 || l.b[i+2] == 0xa9):
			return i
		}
	}
	return i
}

// quoted goes past a string on one line that ends with q, from the
// character after the first quote.
func (l *lexer) quoted(q byte) {
	for l.i < len(l.b) {
		switch c := l.b[l.i]; {
		case c == q:
			l.i++
			return
		case c == '\\':
			l.i++
			if l.at("\r\n") {
				l.i++
			}
		case c == '\n' || c == '\r':
			return // not valid
		}
		l.i++
	}
}

func isNameByte(c byte) bool { return isWord(c) || c >= 0x80 || c == '\\' }

// js reads JavaScript or TypeScript.
func (l *lexer) js() {
	// What a "/" means depends on what is before it.
	const (
		operator = iota // a regular expression follows
		value           // a division
		either
	)
	before := operator
	var open []byte    // open brackets; '$' is "${" in a template
	var control []bool // for each "(": it belongs to an if, for, while or with
	word := ""         // the last word, when nothing came after it
	dot := false       // a "." or "#" came last: a name follows, whatever it says
	fresh := true      // nothing came before on the line
	if l.at("#!") {
		l.i = l.lineEnd(0, true)
	}
	template := func() {
		start := l.i
		for l.i < len(l.b) && l.b[l.i] != '`' && !l.at("${") {
			if l.b[l.i] == '\\' {
				l.i++
			}
			l.i++
		}
		l.i = min(l.i, len(l.b))
		l.mark(start, l.i, false)
		before = value
		if l.at("${") {
			l.i++
			open = append(open, '$')
			before = operator
		}
		l.i++
	}
	for l.i < len(l.b) {
		c := l.b[l.i]
		if c <= ' ' {
			fresh = fresh || c == '\n' || c == '\r'
			l.i++
			continue
		}
		last, property, first := word, dot, fresh
		if !l.at("//") && !l.at("/*") {
			word, dot, fresh = "", false, false
		}
		switch {
		case l.at("//"):
			start := l.i
			l.i = l.lineEnd(l.i, true)
			l.mark(start, l.i, true)
		case l.at("/*"):
			start := l.i
			l.i = min(len(l.b), l.find(l.i+2, "*/")+2)
			l.mark(start, l.i, true)
			fresh = fresh || bytes.IndexByte(l.b[start:l.i], '\n') >= 0
		case l.at("<!--") || first && l.at("-->"):
			// A comment to the end of the line in scripts, but not in modules.
			if end := l.lineEnd(l.i, true); bytes.ContainsAny(l.b[l.i:end], "`'\"/{}()") {
				l.unsure = l.i
				return
			}
			l.i = l.lineEnd(l.i, true)
		case c == '"' || c == '\'':
			l.i++
			l.quoted(c)
			before = value
		case c == '`':
			l.i++
			template()
		case c == '/':
			if before == value {
				l.i++
				before = operator
				continue
			}
			end := l.regexEnd()
			if l.looked > 10*len(l.b)+10000 {
				l.unsure = l.i
				return
			}
			if before == either {
				// Go on only when both readings lead to the same place.
				if end < 0 {
					l.i++
					before = operator
					continue
				}
				if bytes.ContainsAny(l.b[l.i+1:end], "`'\"") || bytes.Contains(l.b[l.i:min(len(l.b), end+1)], []byte("/*")) ||
					bytes.Contains(l.b[l.i:min(len(l.b), end+1)], []byte("//")) {
					l.unsure = l.i
					return
				}
			}
			if end < 0 {
				end = l.i + 1 // not valid
			}
			l.i = end
			before = value
		case c == '(':
			l.i++
			open = append(open, c)
			control = append(control, last == "if" || last == "for" || last == "while" || last == "with")
			before = operator
		case c == ')':
			l.i++
			before = value
			if n := len(open); n > 0 && open[n-1] == '(' {
				if control[len(control)-1] {
					before = operator
				}
				open, control = open[:n-1], control[:len(control)-1]
			}
		case c == '[' || c == '{':
			l.i++
			open = append(open, c)
			before = operator
		case c == ']' || c == '}':
			l.i++
			if n := len(open); n > 0 && open[n-1] != '(' {
				o := open[n-1]
				open = open[:n-1]
				if o == '$' {
					template()
					continue
				}
			}
			before = value
			if c == '}' {
				before = either
			}
		case l.at("++") || l.at("--"):
			l.i += 2
			before = either
		case isNameByte(c) || c == '.' && l.i+1 < len(l.b) && l.b[l.i+1] >= '0' && l.b[l.i+1] <= '9':
			start := l.i
			number := c >= '0' && c <= '9' || c == '.'
			for l.i < len(l.b) && (isNameByte(l.b[l.i]) || number && l.b[l.i] == '.') {
				l.i++
			}
			before = value
			if !property && l.i-start <= 10 {
				switch word = string(l.b[start:l.i]); word {
				case "return", "typeof", "case", "in", "do", "else", "void", "delete", "throw", "new", "instanceof", "extends", "default":
					before = operator
				case "of", "await", "yield", "async":
					before = either // also names
					if word == "await" && last == "for" {
						word = last
					}
				}
			}
		case c == '!' && before != operator && !l.at("!="):
			l.i++
			before = either // in TypeScript, it can come after a value
		case l.at("..."):
			l.i += 3
			before = operator
		default:
			l.i++
			before = operator
			dot = c == '.' || c == '#'
		}
	}
}

// regexEnd returns the end of a regular expression that starts here, or -1
// when none can.
func (l *lexer) regexEnd() int {
	class := false
	for i := l.i + 1; i < len(l.b); i++ {
		l.looked++
		switch c := l.b[i]; {
		case c == '\n' || c == '\r':
			return -1
		case c == '\\':
			i++
			if i < len(l.b) && (l.b[i] == '\n' || l.b[i] == '\r') {
				return -1
			}
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			return i + 1
		}
	}
	return -1
}

// py reads Python.
func (l *lexer) py() {
	for l.i < len(l.b) {
		c := l.b[l.i]
		switch {
		case c == '#':
			start := l.i
			l.i = l.lineEnd(l.i, false)
			l.mark(start, l.i, true)
		case c == '"' || c == '\'':
			format := false
			for k := l.i - 1; k >= 0 && l.i-k <= 3 && isNameByte(l.b[k]); k-- {
				format = format || l.b[k]|0x20 == 'f' || l.b[k]|0x20 == 't'
			}
			start := l.i
			if three := strings.Repeat(string(c), 3); l.at(three) {
				l.i += 3
				for l.i < len(l.b) && !l.at(three) {
					if l.b[l.i] == '\\' {
						l.i++
					}
					l.i++
				}
				l.i = min(len(l.b), l.i+3)
				l.mark(start, l.i, false)
			} else {
				l.i++
				l.quoted(c)
			}
			// Since Python 3.12 the expressions in an f-string can hold any
			// string, also one with the same quotes.
			if end := l.i; format && l.i < len(l.b) && bytes.LastIndexByte(l.b[start:end], '{') > bytes.LastIndexByte(l.b[start:end], '}') {
				l.unsure = start
				return
			}
		case c == '\\':
			l.i += 2
		default:
			l.i++
		}
	}
}

// rust reads Rust.
func (l *lexer) rust() {
	for l.i < len(l.b) {
		c := l.b[l.i]
		switch {
		case l.at("//"):
			start := l.i
			l.i = l.find(l.i, "\n")
			l.mark(start, l.i, true)
		case l.at("/*"):
			start, depth := l.i, 0
			for l.i < len(l.b) {
				if l.at("/*") {
					depth++
					l.i += 2
				} else if l.at("*/") {
					depth--
					l.i += 2
					if depth == 0 {
						break
					}
				} else {
					l.i++
				}
			}
			l.mark(start, l.i, true)
		case c == '"':
			start := l.i
			hashes := 0
			for start-hashes-1 >= 0 && l.b[start-hashes-1] == '#' {
				hashes++
			}
			if k := start - hashes - 1; k >= 0 && l.b[k] == 'r' && (k == 0 || !isNameByte(l.b[k-1]) || l.b[k-1] == 'b' || l.b[k-1] == 'c') {
				end := "\"" + strings.Repeat("#", hashes)
				l.i = min(len(l.b), l.find(l.i+1, end)+len(end))
			} else {
				for l.i++; l.i < len(l.b) && l.b[l.i] != '"'; l.i++ {
					if l.b[l.i] == '\\' {
						l.i++
					}
				}
				l.i++
			}
			l.i = min(l.i, len(l.b))
			l.mark(start, l.i, false)
		case c == '\'':
			// A character, or the name of a lifetime.
			if l.i+1 < len(l.b) && l.b[l.i+1] == '\\' {
				l.i += 3
				for l.i < len(l.b) && l.b[l.i] != '\'' && l.b[l.i] != '\n' {
					l.i++
				}
				l.i++
			} else {
				l.i++
				if _, n := utf8.DecodeRune(l.b[l.i:]); l.i+n < len(l.b) && l.b[l.i+n] == '\'' {
					l.i += n + 1
				}
			}
		default:
			l.i++
		}
	}
}

// shell reads a script for sh or bash.
func (l *lexer) shell() {
	// What is open: '"' a string, '(' a bracket, '`' a command.
	var open []byte
	top := func() byte {
		if len(open) == 0 {
			return 0
		}
		return open[len(open)-1]
	}
	for l.i < len(l.b) {
		c := l.b[l.i]
		if c == '\\' {
			l.i += 2
			continue
		}
		if top() == '"' {
			switch {
			case c == '"':
				open = open[:len(open)-1]
			case l.at("$("):
				l.i++
				open = append(open, '(')
			case c == '`':
				l.unsure = l.i
				return
			}
			l.i++
			continue
		}
		switch {
		case c == '"' || c == '(':
			open = append(open, c)
		case c == ')' && top() == '(':
			open = open[:len(open)-1]
		case c == '\'':
			start := l.i
			if start > 0 && l.b[start-1] == '$' {
				l.i++
				for l.i < len(l.b) && l.b[l.i] != '\'' {
					if l.b[l.i] == '\\' {
						l.i++
					}
					l.i++
				}
			} else {
				l.i = l.find(l.i+1, "'")
			}
			l.i = min(l.i, len(l.b))
			l.mark(start, l.i, false)
		case c == '#' && (l.i == 0 || bytes.IndexByte([]byte(" \t\n;&|("), l.b[l.i-1]) >= 0):
			start := l.i
			l.i = l.find(l.i, "\n")
			l.mark(start, l.i, true)
			continue
		case l.at("<<<"):
			l.i += 2
		case l.at("<<"):
			l.unsure = l.i // the text that follows ends with a word of its own
			return
		}
		l.i++
	}
}
