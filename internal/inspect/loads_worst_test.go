package inspect

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// Following imports must stay fast on text made to be slow.
func TestLoadsStayFast(t *testing.T) {
	for name, unit := range map[string]string{
		"import": "import ", "open parenthesis": "from x import (\n", "open call": "import_module(", "backslashes": "import \\\n", "dots": "from " + strings.Repeat(".", 200) + " import a\n",
		"long name": strings.Repeat("a", 4000) + " import ", "commas": "import a,a,a,a,a,a,a\n", "strings": "'./a','./a',", "deep": "import " + strings.Repeat("a.", 1500) + "\n",
		"mod": "mod a;\n", "comments": "from x import (a #\n", "comments with imports": "# from x import (\n", "one line": ":from a import b,", "list of long names": "from " + strings.Repeat("a.", 2000) + "a import " + strings.Repeat("b,", 200000) + "\n",
		"escapes": `".\`, "attributes": "#[a] mod a {", "spaces": strings.Repeat(" ", 4000) + "import\n",
	} {
		data := []byte(strings.Repeat(unit, 2<<20/len(unit)))
		for file, eco := range map[string]lockfile.Ecosystem{"x/a.py": lockfile.PyPI, "a.js": lockfile.Npm, "src/lib.rs": lockfile.CratesIO} {
			c := &Contents{Ecosystem: eco, Files: []File{{Path: file, Data: data, Size: int64(len(data))}}}
			for _, p := range []string{"x/test/a.py", "test/a.js", "src/test/mod.rs"} {
				c.Files = append(c.Files, File{Path: p})
			}
			start := time.Now()
			Inspect(context.Background(), c)
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("%s in %s: %v", name, file, d)
			} else if d > 2*time.Second {
				t.Logf("%s in %s: %v", name, file, d)
			}
		}
	}
}

// The time limit holds inside the loops, not only between files.
func TestLoadsKeepTheTimeLimit(t *testing.T) {
	var exports strings.Builder
	files := []File{{Path: "d/package.json", Data: []byte(`{"main":"x"` + strings.Repeat(" ", 2<<20) + `}`)}}
	for i := range 90000 {
		files = append(files, File{Path: fmt.Sprintf("test/%d.js", i)})
	}
	for i := range 5000 {
		fmt.Fprintf(&exports, `"./%d":"./test/%d*.js","./a%d":"./d",`, i, i, i)
	}
	files = append(files, File{Path: "package.json", Data: []byte(`{"exports":{` + exports.String() + `"./z":"./z"}}`)})
	list := []byte("from " + strings.Repeat("a.", 2000) + "a import " + strings.Repeat("b,", 1<<20))
	for name, c := range map[string]*Contents{
		"exports": {Ecosystem: lockfile.Npm, Files: files},
		"list":    {Ecosystem: lockfile.PyPI, Files: []File{{Path: "x/a.py", Data: list}, {Path: "x/tests/a.py"}}},
	} {
		for i := range c.Files {
			c.Files[i].Size = int64(len(c.Files[i].Data))
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		start := time.Now()
		_, missed := Inspect(ctx, c)
		cancel()
		if d := time.Since(start); d > 4*time.Second {
			t.Errorf("%s: %v, missed %q", name, d, missed)
		}
	}
}
