package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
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
	if !hasLooseKey(data, jsonFieldNames(t)) || !json.Valid(data) {
		return json.Unmarshal(data, v)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return err
	}
	dropLooseKeys(tree, t)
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

// fieldNames are the JSON names of every struct field below a type.
type fieldNames struct {
	exact map[string]bool
	list  [][]byte
}

var fieldNamesCache sync.Map // reflect.Type to *fieldNames

func jsonFieldNames(t reflect.Type) *fieldNames {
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
			for name, field := range jsonFields(t) {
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

// jsonFields maps the JSON names of a struct's fields to their types. The
// structs in this package tag every field and embed none.
func jsonFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" && name != "-" {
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

// dropLooseKeys deletes the keys of tree that encoding/json would match to a
// field of t although their case differs. Keys of maps are left alone.
func dropLooseKeys(tree any, t reflect.Type) {
	if opaqueJSON(t) {
		return
	}
	switch t.Kind() {
	case reflect.Pointer:
		dropLooseKeys(tree, t.Elem())
	case reflect.Slice, reflect.Array:
		if list, ok := tree.([]any); ok {
			for _, x := range list {
				dropLooseKeys(x, t.Elem())
			}
		}
	case reflect.Map:
		if m, ok := tree.(map[string]any); ok {
			for _, x := range m {
				dropLooseKeys(x, t.Elem())
			}
		}
	case reflect.Struct:
		if m, ok := tree.(map[string]any); ok {
			fields := jsonFields(t)
			for k, x := range m {
				if ft, ok := fields[k]; ok {
					dropLooseKeys(x, ft)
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
