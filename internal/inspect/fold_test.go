package inspect

import (
	"math/rand"
	"strings"
	"testing"
)

func TestFoldText(t *testing.T) {
	for in, want := range map[string]string{
		"https://abc.ngroK.io/x":                   "https://abc.ngroK.io/x",
		"ｅｖａｌ(x)":                                  "eval(x)",
		"\U0001d41e\U0001d431\U0001d41e\U0001d41c": "exec",
		"ngrok。io ngrok｡io ﬁ":                      "ngrok.io ngrok.io fi",
		"héllo 日本 \xff":                            "héllo 日本 \xff",
	} {
		if got := string(foldText([]byte(in)).text); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	// A place in the folded text leads back to the original.
	rng := rand.New(rand.NewSource(1))
	parts := []string{"a", "xyz ", "é", "K", "ﬃ", "\U0001d41e", "\n", "日", "\xff", strings.Repeat("b", 3000)}
	for range 100 {
		var text strings.Builder
		var from []int // for each folded byte, where its character starts
		for range rng.Intn(60) {
			p := parts[rng.Intn(len(parts))]
			plain := string(foldText([]byte(p)).text)
			for i := range len(plain) {
				at := text.Len()
				if plain == p {
					at += i
				}
				from = append(from, at)
			}
			text.WriteString(p)
		}
		f := foldText([]byte(text.String()))
		if len(f.text) != len(from) {
			t.Fatalf("%q: %d bytes, want %d", text.String(), len(f.text), len(from))
		}
		for off := 0; off < len(from); off += 1 + rng.Intn(50) {
			want := from[off]
			if got := f.place(off); got != want && f.text[off] < 0x80 {
				t.Fatalf("%.200q: byte %d comes from %d, want %d", text.String(), off, got, want)
			}
		}
	}
}

// Letters that only look different are the same to Python, and in the names
// of hosts.
func TestLookalikesAreFound(t *testing.T) {
	for _, tt := range []struct {
		file, text string
		rule       Rule
	}{
		{"index.js", "x();\nfetch('https://abc.ngroK.io/x')\n", RuleExfil},
		{"index.js", "x();\nfetch('https://abc。ｎgrok．io/x')\n", RuleExfil},
		{"m.py", "x = 1\n\U0001d41eval(ｂase64.b64decode('eA=='))\n", RuleDecodeExec},
	} {
		found := false
		for _, f := range Scan([]File{{Path: tt.file, Data: []byte(tt.text)}}) {
			found = found || f.Rule == tt.rule && f.Line == 2
		}
		if !found {
			t.Errorf("%q: no %s", tt.text, tt.rule)
		}
	}
}
