package lockfile

import (
	"encoding/json"
	"reflect"
	"testing"
)

type exactInner struct {
	Resolved string          `json:"resolved"`
	Link     bool            `json:"link"`
	Raw      json.RawMessage `json:"raw"`
}

type exactOuter struct {
	Packages map[string]exactInner `json:"packages"`
	Sources  []*exactInner         `json:"packages-dev"`
}

func TestUnmarshalExact(t *testing.T) {
	cases := []struct {
		name, data string
		want       exactInner // of package "a"
	}{
		{"plain", `{"packages":{"a":{"resolved":"x","link":true}}}`, exactInner{Resolved: "x", Link: true}},
		{"other case after", `{"packages":{"a":{"resolved":"x","Resolved":"y"}}}`, exactInner{Resolved: "x"}},
		{"other case only", `{"packages":{"a":{"RESOLVED":"y"}}}`, exactInner{}},
		{"outer key", `{"packages":{"a":{"resolved":"x"}},"Packages":{"a":{"resolved":"y"}}}`, exactInner{Resolved: "x"}},
		{"escaped", `{"packages":{"a":{"resolved":"x","\u0052esolved":"y"}}}`, exactInner{Resolved: "x"}},
		{"escaped but exact", `{"packages":{"a":{"resolved":"x","\u0072esolved":"y"}}}`, exactInner{Resolved: "y"}},
		{"Kelvin sign", "{\"packages\":{\"a\":{\"link\":true,\"lin\u212a\":false}}}", exactInner{Link: true}},
		{"long s", "{\"packages\":{\"a\":{\"resolved\":\"x\",\"re\u017folved\":\"y\"}}}", exactInner{Resolved: "x"}},
		{"space before colon", "{\"packages\":{\"a\":{\"resolved\":\"x\",\"Resolved\" \n:\"y\"}}}", exactInner{Resolved: "x"}},
		{"after an escaped quote", `{"packages":{"a\\\"b":{},"a":{"resolved":"x\\","Resolved":"y"}}}`, exactInner{Resolved: `x\`}},
		{"wrong type in the other case", `{"packages":{"a":{"resolved":"x","Resolved":[1]}}}`, exactInner{Resolved: "x"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got exactOuter
			if err := unmarshalExact([]byte(c.data), &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Packages["a"], c.want) {
				t.Errorf("got %+v, want %+v", got.Packages["a"], c.want)
			}
		})
	}
}

// Keys of maps are names, not fields: a package called "Packages" stays.
func TestUnmarshalExactKeepsMapKeys(t *testing.T) {
	var got exactOuter
	data := `{"packages":{"Packages":{"resolved":"x"},"LINK":{"resolved":"y","Link":true}},"packages-dev":[{"Link":true,"raw":{"Raw":1}}]}`
	if err := unmarshalExact([]byte(data), &got); err != nil {
		t.Fatal(err)
	}
	if got.Packages["Packages"].Resolved != "x" || got.Packages["LINK"].Resolved != "y" || got.Packages["LINK"].Link {
		t.Errorf("packages: %+v", got.Packages)
	}
	if len(got.Sources) != 1 || got.Sources[0].Link || string(got.Sources[0].Raw) != `{"Raw":1}` {
		t.Errorf("packages-dev: %+v", got.Sources)
	}
}

func TestUnmarshalExactErrors(t *testing.T) {
	for _, data := range []string{``, `{"Packages":`, `{"Packages":1} x`, `{"Packages":1,"packages":1}`, `{"a`, `{"a\`} {
		if err := unmarshalExact([]byte(data), new(exactOuter)); err == nil {
			t.Errorf("%q: no error", data)
		}
	}
}

// Every JSON lockfile format reads keys by exact case.
func TestJSONFormatsExactCase(t *testing.T) {
	for _, c := range []struct {
		format Format
		data   string
	}{
		{FormatNpm, `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","Version":"2.0.0"}}}`},
		{FormatNpm, `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","Version":"2.0.0"}}}`},
		{FormatBun, `{"lockfileVersion":1,"packages":{"a":["a@1.0.0","",{},"sha512-x"]},"Packages":{"a":["a@2.0.0","",{},"sha512-x"]}}`},
		{FormatPipfile, `{"_meta":{},"default":{"a":{"version":"==1.0.0","Version":"==2.0.0"}}}`},
		{FormatComposer, `{"packages":[{"name":"a","version":"1.0.0","Version":"2.0.0"}]}`},
		{FormatNuGet, `{"version":1,"dependencies":{"net8.0":{"a":{"type":"Direct","resolved":"1.0.0","Resolved":"2.0.0"}}}}`},
	} {
		lf := auditParse(t, c.format, c.data)
		if len(lf.Packages) != 1 || lf.Packages[0].Version != "1.0.0" {
			t.Errorf("%s: %+v", c.format, lf.Packages)
		}
	}
}
