package lockfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The parser of Yarn 1 lockfiles, after Yarn's own (src/lockfile/parse.js).
// The format looks like YAML, but keys and values may or may not be quoted,
// a colon after a key is optional before a value, several properties may
// share a line, and of equal keys the last one counts. A stricter reader
// would miss what Yarn installs.

type yarnTokenKind int

const (
	yarnEOF yarnTokenKind = iota
	yarnNewline
	yarnIndent
	yarnString
	yarnOther // a number or a boolean
	yarnColon
	yarnComma
	yarnInvalid
)

type yarnToken struct {
	kind   yarnTokenKind
	text   string
	indent int
}

// yarnClassicEntry is one block of a Yarn 1 lockfile.
type yarnClassicEntry struct {
	patterns                                 []string // "name@range", one or more
	version, resolved, integrity, resolution string
}

type yarnParser struct {
	s         string
	pos, line int
	lineStart bool // the last token was a line break
	tok       yarnToken
	keys      []string
	entry     *yarnClassicEntry
	entries   []yarnClassicEntry
}

// parseYarnEntries reads the blocks of a Yarn 1 lockfile.
func parseYarnEntries(data string) ([]yarnClassicEntry, error) {
	p := &yarnParser{s: data, line: 1}
	p.next()
	err := p.object(0)
	if err == nil && p.tok.kind != yarnEOF {
		err = errors.New("unexpected content")
	}
	if err != nil {
		return nil, fmt.Errorf("line %d: %w", p.line, err)
	}
	return p.entries, nil
}

// next reads one token, skipping comments.
func (p *yarnParser) next() {
	for p.pos < len(p.s) {
		start, c := p.pos, p.s[p.pos]
		lineStart := p.lineStart
		p.lineStart = false
		switch {
		case c == '\n' || c == '\r':
			p.pos++
			if p.pos < len(p.s) && p.s[p.pos] == '\n' {
				p.pos++
				p.lineStart = true
			}
			p.lineStart = p.lineStart || c == '\n'
			p.line++
			p.tok = yarnToken{kind: yarnNewline}
		case c == '#':
			n := strings.IndexByte(p.s[p.pos:], '\n')
			if n < 0 {
				n = len(p.s) - p.pos
			}
			p.pos += n
			continue
		case c == ' ':
			for p.pos < len(p.s) && p.s[p.pos] == ' ' {
				p.pos++
			}
			if !lineStart {
				continue
			}
			n := p.pos - start
			p.tok = yarnToken{kind: yarnIndent, indent: n / 2}
			if n%2 != 0 {
				p.tok = yarnToken{kind: yarnInvalid}
			}
		case c == '"':
			p.tok = p.quoted()
		case c >= '0' && c <= '9':
			for p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
				p.pos++
			}
			p.tok = yarnToken{kind: yarnOther, text: p.s[start:p.pos]}
		case strings.HasPrefix(p.s[p.pos:], "true"), strings.HasPrefix(p.s[p.pos:], "false"):
			p.pos += 4
			if c == 'f' {
				p.pos++
			}
			p.tok = yarnToken{kind: yarnOther, text: p.s[start:p.pos]}
		case c == ':':
			p.pos++
			p.tok = yarnToken{kind: yarnColon}
		case c == ',':
			p.pos++
			p.tok = yarnToken{kind: yarnComma}
		case isLetter(c) || c == '/' || c == '.' || c == '-':
			n := strings.IndexAny(p.s[p.pos:], ": \n\r,")
			if n < 0 {
				n = len(p.s) - p.pos
			}
			p.pos += n
			p.tok = yarnToken{kind: yarnString, text: p.s[start:p.pos]}
		default:
			p.tok = yarnToken{kind: yarnInvalid}
		}
		return
	}
	p.tok = yarnToken{kind: yarnEOF}
}

// quoted reads a string in double quotes, which holds JSON escapes.
func (p *yarnParser) quoted() yarnToken {
	start, i, plain := p.pos, p.pos+1, true
	for ; i < len(p.s); i++ {
		switch c := p.s[i]; {
		case c == '\\' || c < ' ':
			plain = false
		case c == '"' && (p.s[i-1] != '\\' || (i-2 >= start && p.s[i-2] == '\\')):
			p.pos = i + 1
			if plain {
				return yarnToken{kind: yarnString, text: p.s[start+1 : i]}
			}
			var text string
			if json.Unmarshal([]byte(p.s[start:p.pos]), &text) != nil {
				return yarnToken{kind: yarnInvalid}
			}
			return yarnToken{kind: yarnString, text: text}
		}
	}
	p.pos = len(p.s)
	return yarnToken{kind: yarnInvalid}
}

// maxYarnDepth is how deep blocks may nest. Yarn writes two levels.
const maxYarnDepth = 100

// object reads the properties at one level of indentation: the entries at
// level 0, and what an entry says at level 1. Deeper ones, the dependencies
// of an entry, are read past.
func (p *yarnParser) object(indent int) error {
	if indent > maxYarnDepth {
		return errors.New("too deeply nested")
	}
	for {
		switch p.tok.kind {
		case yarnNewline:
			p.next()
			if indent == 0 {
				continue
			}
			if p.tok.kind != yarnIndent || p.tok.indent != indent {
				return nil
			}
			p.next()
		case yarnIndent:
			if p.tok.indent != indent {
				return nil
			}
			p.next()
		case yarnEOF:
			return nil
		case yarnString:
			first := len(p.keys)
			for {
				if p.tok.kind != yarnString || p.tok.text == "" {
					return errors.New("a key is missing")
				}
				p.keys = append(p.keys, p.tok.text)
				p.next()
				if p.tok.kind != yarnComma {
					break
				}
				p.next()
			}
			colon := p.tok.kind == yarnColon
			if colon {
				p.next()
			}
			switch {
			case p.tok.kind == yarnString || p.tok.kind == yarnOther:
				if indent == 0 {
					return errors.New("an entry has no properties")
				}
				if indent == 1 {
					p.entry.set(p.keys[first:], p.tok.text)
				}
				p.keys = p.keys[:first]
				p.next()
			case colon:
				if indent == 0 {
					p.entries = append(p.entries, yarnClassicEntry{patterns: append([]string(nil), p.keys[first:]...)})
					p.entry = &p.entries[len(p.entries)-1]
				} else if indent == 1 {
					p.entry.set(p.keys[first:], "")
				}
				p.keys = p.keys[:first]
				if err := p.object(indent + 1); err != nil {
					return err
				}
				if indent > 0 && p.tok.kind != yarnIndent {
					return nil
				}
			default:
				return errors.New("a value is missing")
			}
		default:
			return errors.New("unexpected content")
		}
	}
}

func (e *yarnClassicEntry) set(keys []string, value string) {
	for _, k := range keys {
		switch k {
		case "version":
			e.version = value
		case "resolved":
			e.resolved = value
		case "integrity":
			e.integrity = value
		case "resolution":
			e.resolution = value
		}
	}
}
