package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
)

// unmarshalExact is json.Unmarshal with object keys matched to struct fields
// by exact case, as npm, Bun, Composer and the other package managers read
// their lockfiles. encoding/json also accepts "Resolved" for a field named
// "resolved" and lets the last one win, so a lockfile could show depdelta
// something else than what gets installed.
//
// Lockfiles that tools write have no such keys. A quick scan makes sure of
// that, and only when it finds one is the document decoded the slow way.
func unmarshalExact(data []byte, v any) error {
	t := reflect.TypeOf(v).Elem()
	if !hasLooseKey(data, fieldNamesOf(t, "json")) || !json.Valid(data) {
		return json.Unmarshal(data, v)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return err
	}
	dropLooseKeys(tree, t, "json")
	clean, err := json.Marshal(tree)
	if err != nil {
		return err
	}
	if json.Unmarshal(clean, v) != nil {
		// The decoder's offset is not one into data.
		return errors.New("a value has the wrong type")
	}
	return nil
}

// maxTOMLDepth is how deep brackets may nest. The TOML decoder calls itself
// for each level, and millions of them end the program.
const maxTOMLDepth = 1000

// decodeTOMLExact is unmarshalExact for TOML, whose decoder matches names
// just as loosely. Poetry, uv and Cargo do not.
func decodeTOMLExact(data []byte, v any) error {
	if tomlDepth(data) > maxTOMLDepth {
		return errTooDeep
	}
	md, err := toml.Decode(string(data), v)
	if err != nil {
		return err
	}
	t := reflect.TypeOf(v).Elem()
	names := fieldNamesOf(t, "toml")
	if slices.ContainsFunc(md.Keys(), func(k toml.Key) bool { return len(k) > maxTOMLDepth }) {
		return errTooDeep // a.a.a.a...
	}
	loose := slices.ContainsFunc(md.Keys(), func(k toml.Key) bool { return names.differs([]byte(k[len(k)-1])) })
	if !loose {
		return nil
	}
	var tree map[string]any
	if _, err := toml.Decode(string(data), &tree); err != nil {
		return err
	}
	dropLooseKeys(tree, t, "toml")
	var clean bytes.Buffer
	if err := toml.NewEncoder(&clean).Encode(tree); err != nil {
		return err
	}
	// Start from an empty value: what the first pass set must not stay.
	reflect.ValueOf(v).Elem().SetZero()
	if _, err := toml.Decode(clean.String(), v); err != nil {
		return errors.New("a value has the wrong type") // the position is not one in data
	}
	return nil
}

var errTooDeep = errors.New("too deeply nested")

// tomlDepth returns how deep brackets nest outside strings and comments.
func tomlDepth(data []byte) int {
	depth, deepest := 0, 0
	for i := 0; i < len(data); i++ {
		switch c := data[i]; c {
		case '[', '{':
			depth++
			deepest = max(deepest, depth)
		case ']', '}':
			depth--
		case '#':
			n := bytes.IndexByte(data[i:], '\n')
			if n < 0 {
				return deepest
			}
			i += n
		case '"', '\'':
			end := []byte{c}
			if bytes.HasPrefix(data[i:], []byte{c, c, c}) {
				end = []byte{c, c, c}
			}
			for i += len(end); ; {
				n := bytes.Index(data[i:], end)
				if n < 0 {
					return deepest
				}
				slashes := 0
				for c == '"' && slashes < n && data[i+n-slashes-1] == '\\' {
					slashes++
				}
				i += n + 1
				if slashes%2 == 0 {
					break
				}
			}
			i += len(end) - 2
			for n := 0; n < 2 && len(end) == 3 && i+1 < len(data) && data[i+1] == c; n++ {
				i++ // one or two more quotes belong to the string
			}
		}
	}
	return deepest
}

// fieldNames are the names of every struct field below a type, as its tags
// ("json" or "toml") give them.
type fieldNames struct {
	exact map[string]bool
	list  [][]byte
}

var fieldNamesCache sync.Map // reflect.Type to *fieldNames

func fieldNamesOf(t reflect.Type, tag string) *fieldNames {
	if n, ok := fieldNamesCache.Load(t); ok {
		return n.(*fieldNames)
	}
	names := &fieldNames{exact: map[string]bool{}}
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(t reflect.Type) {
		if seen[t] {
			return
		}
		seen[t] = true
		if opaqueJSON(t) {
			return
		}
		switch t.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(t.Elem())
		case reflect.Struct:
			for name, field := range taggedFields(t, tag) {
				if !names.exact[name] {
					names.exact[name] = true
					names.list = append(names.list, []byte(name))
				}
				walk(field)
			}
		}
	}
	walk(t)
	fieldNamesCache.Store(t, names)
	return names
}

// taggedFields maps the names a struct's tags give its fields to their types.
// The structs in this package tag every field and embed none.
func taggedFields(t reflect.Type, tag string) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		if name, _, _ := strings.Cut(f.Tag.Get(tag), ","); name != "" && name != "-" {
			out[name] = f.Type
		}
	}
	return out
}

var unmarshalerType = reflect.TypeFor[json.Unmarshaler]()

// opaqueJSON reports whether a type decodes itself, such as json.RawMessage.
func opaqueJSON(t reflect.Type) bool {
	return t.Implements(unmarshalerType) || reflect.PointerTo(t).Implements(unmarshalerType)
}

// dropLooseKeys deletes the keys of tree that a decoder would match to a
// field of t although their case differs. Keys of maps are left alone.
func dropLooseKeys(tree any, t reflect.Type, tag string) {
	if opaqueJSON(t) {
		return
	}
	switch t.Kind() {
	case reflect.Pointer:
		dropLooseKeys(tree, t.Elem(), tag)
	case reflect.Slice, reflect.Array:
		switch list := tree.(type) {
		case []any:
			for _, x := range list {
				dropLooseKeys(x, t.Elem(), tag)
			}
		case []map[string]any: // [[tables]] in TOML
			for _, x := range list {
				dropLooseKeys(x, t.Elem(), tag)
			}
		}
	case reflect.Map:
		if m, ok := tree.(map[string]any); ok {
			for _, x := range m {
				dropLooseKeys(x, t.Elem(), tag)
			}
		}
	case reflect.Struct:
		if m, ok := tree.(map[string]any); ok {
			fields := taggedFields(t, tag)
			for k, x := range m {
				if ft, ok := fields[k]; ok {
					dropLooseKeys(x, ft, tag)
				} else {
					delete(m, k)
				}
			}
		}
	}
}

// hasLooseKey reports whether some object key in data may match one of names
// without being equal to it. It may say yes too often (a package can have a
// name like "Version"), never too rarely.
func hasLooseKey(data []byte, names *fieldNames) bool {
	for i := 0; i < len(data); {
		q := bytes.IndexByte(data[i:], '"')
		if q < 0 {
			return false
		}
		start := i + q + 1
		end := start
		for {
			n := bytes.IndexByte(data[end:], '"')
			if n < 0 {
				return false // not valid JSON
			}
			end += n
			slashes := 0
			for end-slashes > start && data[end-slashes-1] == '\\' {
				slashes++
			}
			if slashes%2 == 0 {
				break
			}
			end++ // an escaped quote
		}
		key := data[start:end]
		for i = end + 1; i < len(data) && isJSONSpace(data[i]); i++ {
		}
		if i < len(data) && data[i] == ':' && names.loose(key) {
			return true
		}
	}
	return false
}

// loose reports whether key, as written, may name a field in another case.
func (n *fieldNames) loose(key []byte) bool {
	if bytes.IndexByte(key, '\\') >= 0 {
		// Of the escapes only \u can stand for a letter or a dash.
		return bytes.Contains(key, []byte(`\u`))
	}
	return n.differs(key)
}

// differs reports whether key is a field's name but for its case.
func (n *fieldNames) differs(key []byte) bool {
	if n.exact[string(key)] {
		return false
	}
	for _, name := range n.list {
		// Two letters outside ASCII, of two and three bytes, fold to "s"
		// and "k", so a matching key can be longer than the name.
		if len(key) >= len(name) && len(key) <= 3*len(name) && bytes.EqualFold(key, name) {
			return true
		}
	}
	return false
}
