package inspect

import (
	"context"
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
		"mod": "mod a;\n", "spaces": strings.Repeat(" ", 4000) + "import\n",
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
