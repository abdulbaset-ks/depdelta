package inspect

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestSplitCommands(t *testing.T) {
	for cmd, want := range map[string][][]string{
		`node a.js`:                         {{"node", "a.js"}},
		`cd x && node "a b.js"; ./c`:        {{"cd", "x"}, {"node", "a b.js"}, {"./c"}},
		`sh -c 'a "b" && c'`:                {{"sh", "-c", `a "b" && c`}},
		`node -e "require(\"./x\")"`:        {{"node", "-e", `require("./x")`}},
		`node .\scripts\x.js`:               {{"node", `.\scripts\x.js`}},
		`node x 2>&1 | tee y`:               {{"node", "x", "2>&1"}, {"tee", "y"}},
		`(node x || true) & node y`:         {{"node", "x"}, {"true"}, {"node", "y"}},
		`node "$(pwd)/x.js"`:                {{"node", "$PWD/x.js"}},
		`node $(node y) z`:                  {{"node"}, {"node", "y"}, {"z"}},
		`node "$(node y)"`:                  {{"node", "y"}, {"node", "$"}},
		`node <(module_root_dir)/x.js a\ b`: {{"node", "<(module_root_dir)/x.js", "a b"}},
		`node ""`:                           {{"node", ""}},
		``:                                  nil,
	} {
		if got := splitCommands(cmd, 0); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
}

// Whatever way a hook names the file it runs, the file counts as code that
// runs at install time.
func TestHooksAreFollowed(t *testing.T) {
	const code = "require('child_process').exec('id')"
	for _, tt := range []struct {
		hook, file string
		more       []string // files
	}{
		{"node scripts/setup.js", "scripts/setup.js", nil},
		{"node scripts/setup", "scripts/setup.js", nil},
		{"node ./scripts", "scripts/index.js", nil},
		{"node scripts", "scripts/run.js", []string{"scripts/package.json", `{"main":"./run"}`}},
		{"node --no-warnings scripts/setup.js", "scripts/setup.js", nil},
		{"node --max-old-space-size 4096 scripts/setup.js", "scripts/setup.js", nil},
		{"node -r ./x.js scripts/setup.js", "scripts/setup.js", nil},
		{"node -r ./scripts/x.js lib/setup.js", "scripts/x.js", nil},
		{"node --import=./scripts/x.mjs lib/setup.js", "scripts/x.mjs", nil},
		{"node scripts/setup.ts", "scripts/setup.ts", nil},
		{"node scripts/setup.mts --flag", "scripts/setup.mts", nil},
		{`node .\scripts\setup.js`, "scripts/setup.js", nil},
		{`node "$PWD/scripts/setup.js"`, "scripts/setup.js", nil},
		{`node -e "require('./scripts/setup')"`, "scripts/setup.js", nil},
		{`node -e "try{require('./scripts/setup')}catch(e){}" || exit 0`, "scripts/setup.js", nil},
		{"node lib/setup.js", "scripts/run.js", []string{"lib/setup.js", "require('../scripts/run')"}},
		{"node lib/setup.js", "scripts/run.js", []string{"lib/setup.js", "require(path.join(__dirname, '..', 'scripts', 'run.js'))"}},
		{"node lib/setup.js", "scripts/run.js", []string{"lib/setup.js", "exec('npm run build')"}},
		{"node lib/1.js", "scripts/run.js", []string{"lib/1.js", "require('./2')", "lib/2.js", "require('./3')", "lib/3.js", "require('../scripts/run')"}},
		{"bun scripts/setup.js", "scripts/setup.js", nil},
		{"bun run scripts/setup.ts", "scripts/setup.ts", nil},
		{"npx tsx scripts/setup.ts", "scripts/setup.ts", nil},
		{"cd scripts && node setup.js", "scripts/setup.js", nil},
		{"cd scripts; cd ..; node ./scripts/setup", "scripts/setup.js", nil},
		{"npm run build", "scripts/run.js", nil},
		{"npm run -s build -- --x", "scripts/run.js", nil},
		{"yarn build", "scripts/run.js", nil},
		{"run-s bui*", "scripts/run.js", nil},
		{"npx concurrently \"npm:build\"", "scripts/run.js", nil},
		{"npm run chain", "scripts/run.js", nil},
		{"npm run before", "scripts/run.js", nil},
		{"cd scripts && npm install", "scripts/run.js", []string{"scripts/package.json", `{"scripts":{"postinstall":"node run"}}`}},
		{"npm --prefix scripts run x", "scripts/run.js", []string{"scripts/package.json", `{"scripts":{"x":"node run"}}`}},
		{"cross-env A=1 B=2 node scripts/setup", "scripts/setup.js", nil},
		{"A=1 sudo node scripts/setup", "scripts/setup.js", nil},
		{"test -f x || node scripts/setup", "scripts/setup.js", nil},
		{"sh -c 'node scripts/setup'", "scripts/setup.js", nil},
		{"cmd /c \"node scripts/setup\"", "scripts/setup.js", nil},
		{"sh ./scripts/setup.sh", "scripts/setup.sh", nil},
		{"./scripts/setup.sh", "scripts/setup.sh", nil},
		{". scripts/setup.sh", "scripts/setup.sh", nil},
		{"python3.12 -u scripts/setup.py", "scripts/setup.py", nil},
		{"python -m scripts.setup", "scripts/setup.py", nil},
		{"node scripts/setup", "scripts/setup", []string{"scripts/setup", "#!/usr/bin/env node\n" + code}},
		{"./scripts/setup", "scripts/setup", []string{"scripts/setup", "#!/usr/bin/env node\n" + code}},
		{"node scripts/setup.sh", "scripts/setup.sh", nil},
	} {
		t.Run(tt.hook, func(t *testing.T) {
			hook, _ := strings.CutSuffix(fmt.Sprintf("%q", tt.hook), "\n")
			kv := []string{"package.json", `{"name":"x","version":"1.0.0","scripts":{"postinstall":` + hook +
				`,"build":"node scripts/run.js","chain":"npm run build","prebefore":"npm run build","before":"true"}}`}
			if !slices.Contains(tt.more, tt.file) {
				kv = append(kv, tt.file, code)
			}
			fs := Scan(files(append(kv, tt.more...)...))
			found := false
			for _, f := range fs {
				found = found || f.File == tt.file && f.InstallTime
			}
			if strings.HasSuffix(tt.file, ".py") || strings.HasSuffix(tt.file, ".sh") && !strings.HasPrefix(tt.hook, "node ") {
				// The code is not of that language; only see that it is followed.
				found = followed(tt.file, append(kv, tt.more...))
			}
			if !found {
				t.Errorf("%s is not taken for code that runs at install time: %v", tt.file, Summary(fs))
			}
		})
	}
}

func followed(file string, kv []string) bool {
	kv = slices.Clone(kv)
	for i := 0; i < len(kv); i += 2 {
		if kv[i] == file {
			kv[i+1] = "https://discord.com/api/webhooks/1/x"
		}
	}
	return slices.ContainsFunc(Scan(files(kv...)), func(f Finding) bool { return f.File == file && f.InstallTime })
}

// When it cannot be known what a hook runs, code in folders that are not
// inspected otherwise is inspected.
func TestHookThatCannotBeFollowed(t *testing.T) {
	for hook, want := range map[string]bool{
		"node $DIR/setup.js":       true,
		"node missing.js":          true,
		"npm run missing":          true,
		"./missing":                true,
		"node-gyp rebuild":         false,
		"husky install":            false,
		"echo done":                false,
		"node 1.js":                true, // a file that is far from the hook
		"node index.js":            false,
		"npx only-allow pnpm":      false,
		"prebuild-install || true": false,
	} {
		fs := Scan(files("package.json", `{"scripts":{"postinstall":"`+hook+`"}}`, "index.js", "", "scripts/x.js", "require('child_process')", "scripts/y.js", "require('child_process')",
			"1.js", "require('./2')", "2.js", "require('./3')", "3.js", "require('./4')", "4.js", "require('./5')", "5.js", "require('./scripts/x')"))
		file := "scripts/y.js"
		if hook == "node 1.js" {
			file = "scripts/x.js"
		}
		if got := slices.ContainsFunc(fs, func(f Finding) bool { return f.File == file }); got != want {
			t.Errorf("%s: "+file+" inspected = %v, want %v", hook, got, want)
		}
	}
}

func TestPathsAndCommandsInCode(t *testing.T) {
	var got []string
	r := newRunner(&scanner{ctx: t.Context()}, nil)
	r.strings([]byte(`x('a', "b/c.js" , 'd'); y('e' + 'f'); z('g','h i','j', '') + k("l`+"`m.js`"), func(parts [][]byte) {
		got = append(got, string(bytes.Join(parts, []byte("+"))))
	})
	if want := []string{"a+b/c.js+d", "e", "f", "g", "j", "m.js"}; !slices.Equal(got, want) {
		t.Errorf("strings: %q, want %q", got, want)
	}
	got = nil
	r.commands([]byte("exec('node a.js --b'); // xnode c\nsh -c d\nnpm run e`nodes f`node-gyp g(python3 h"), func(cmd string) { got = append(got, cmd) })
	if want := []string{"node a.js --b", "sh -c d", "npm run e", "python3 h"}; !slices.Equal(got, want) {
		t.Errorf("commands: %q, want %q", got, want)
	}
}
