package inspect

// The evaluation harness measures detection against real malware and
// popular legitimate packages. It needs a prepared data folder (see
// docs/detection.md) and runs only when DEPDELTA_EVAL points at it:
//
//	DEPDELTA_EVAL=/path/to/eval DEPDELTA_EVAL_SPLIT=dev go test ./internal/inspect -run TestEvaluate -v
//
// DEPDELTA_EVAL_SHOW=1 logs the samples judged wrongly; DEPDELTA_EVAL_LIST=1
// logs every sample's verdict, to compare two versions of the rules.

import (
	"fmt"
	"hash/fnv"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func split(key string) string {
	h := fnv.New32a()
	h.Write([]byte(key))
	if h.Sum32()%2 == 0 {
		return "dev"
	}
	return "test"
}

// loadDir reads an unpacked sample, rooted at the package folder.
func loadDir(t *testing.T, dir string) []File {
	root := dir
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.Contains(filepath.ToSlash(p), "/sources/") {
			return nil // the dataset's copy of the clean upstream source, for reference
		}
		switch d.Name() {
		case "package.json", "setup.py", "pyproject.toml", "PKG-INFO", "setup.cfg", "METADATA":
			rel, _ := filepath.Rel(dir, p)
			parent := filepath.Join(dir, filepath.Dir(datasetPath(filepath.ToSlash(rel))))
			if d.Name() == "METADATA" {
				parent = filepath.Dir(parent) // the folder holding the .dist-info
			}
			if root == dir || len(parent) < len(root) {
				root = parent
			}
		}
		return nil
	})
	var files []File
	var total int64
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if d != nil && d.IsDir() && d.Name() == "sources" && p != root {
			return filepath.SkipDir
		}
		if err != nil || d.IsDir() || !d.Type().IsRegular() || strings.HasPrefix(d.Name(), "package_info-") || d.Name() == ".source" {
			return nil
		}
		info, _ := d.Info()
		if total > DefaultLimits.MaxTotal || len(files) >= DefaultLimits.MaxFiles {
			return filepath.SkipAll
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		buf := make([]byte, min(info.Size(), DefaultLimits.MaxFile))
		n, _ := f.Read(buf)
		total += int64(n)
		rel, _ := filepath.Rel(dir, p)
		norm := filepath.Join(dir, datasetPath(filepath.ToSlash(rel)))
		rel, err = filepath.Rel(root, norm)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		files = append(files, File{Path: filepath.ToSlash(rel), Size: info.Size(), Data: buf[:n]})
		return nil
	})
	return files
}

// datasetPath undoes an artifact of some dataset samples, where each file
// sits in a folder named after its own path: "pkg/__init__.py/pkg/__init__.py".
func datasetPath(p string) string {
	for i := 1; i < len(p); i++ {
		if p[i] != '/' {
			continue
		}
		head, tail := p[:i], p[i+1:]
		if tail != "" && (head == tail || strings.HasSuffix(head, "/"+tail)) {
			return head
		}
	}
	return p
}

func loadArchive(t *testing.T, p string) []File {
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var files []File
	if strings.HasSuffix(p, ".zip") {
		files, err = ReadZip(data, DefaultLimits)
	} else {
		files, err = ReadTarGz(data, DefaultLimits)
	}
	if err != nil && err != ErrTooLarge {
		t.Logf("%s: %v", filepath.Base(p), err)
	}
	return files
}

// hasCode reports whether a sample ships any non-empty source or script
// file, so that empty placeholder packages can be counted apart.
var installScript = regexp.MustCompile(`"(?:pre|post)?install"\s*:\s*"[^"]`)

func hasCode(fs []File) bool {
	for _, f := range fs {
		if path.Base(f.Path) == "package.json" && installScript.Match(f.Data) {
			return true
		}
		switch strings.ToLower(path.Ext(f.Path)) {
		case ".js", ".cjs", ".mjs", ".ts", ".py", ".pyw", ".pth", ".sh", ".bat", ".cmd", ".ps1", ".rs", ".node", ".exe", ".dll", ".so":
			if len(strings.TrimSpace(string(f.Data))) > 0 {
				return true
			}
		}
	}
	return false
}

type tally struct {
	name             string
	total, susp, mal int
	examples         []string
}

// listAll makes every verdict visible in the log (DEPDELTA_EVAL_LIST).
var listAll = os.Getenv("DEPDELTA_EVAL_LIST") != ""

func (c *tally) add(level Level, label string, v Verdict, keepExamples bool, wantClean bool) {
	c.total++
	if listAll {
		fmt.Printf("VERDICT\t%s\t%s\t%s\t%v\n", c.name, label, level, v.Reasons)
	}
	switch level {
	case Malicious:
		c.mal++
		c.susp++
	case Suspicious:
		c.susp++
	}
	bad := (wantClean && level != Clean) || (!wantClean && level == Clean)
	if bad && keepExamples && len(c.examples) < 400 {
		c.examples = append(c.examples, fmt.Sprintf("%s [%s] %v %s", label, level, v.Reasons, Summary(v.Findings)))
	}
}

func (c *tally) String() string {
	pct := func(n int) float64 { return 100 * float64(n) / float64(max(c.total, 1)) }
	return fmt.Sprintf("%-42s n=%4d  flagged=%5.1f%%  malicious=%5.1f%%", c.name, c.total, pct(c.susp), pct(c.mal))
}

func TestEvaluate(t *testing.T) {
	base := os.Getenv("DEPDELTA_EVAL")
	if base == "" {
		t.Skip("set DEPDELTA_EVAL to the evaluation data folder")
	}
	want := os.Getenv("DEPDELTA_EVAL_SPLIT")
	if want == "" {
		want = "dev"
	}
	show := os.Getenv("DEPDELTA_EVAL_SHOW") != ""
	in := func(key string) bool { return want == "all" || split(key) == want }
	var tallies []*tally

	// Malware judged as a newly added package. Samples that ship no code at
	// all (empty placeholders, often name squats waiting for a later release)
	// are counted in their own row: there is nothing in them to detect.
	noCode := map[string]*tally{}
	for _, eco := range []string{"npm", "pypi"} {
		noCode[eco] = &tally{name: "malware samples with no code at all: " + eco}
	}
	for _, grp := range []string{"npm/malicious_intent", "npm/compromised_lib", "pypi/malicious_intent", "pypi/compromised_lib"} {
		c := &tally{name: "malware, new package: " + grp}
		dirs, _ := filepath.Glob(filepath.Join(base, "mal", grp, "*"))
		sort.Strings(dirs)
		for _, d := range dirs {
			src, _ := os.ReadFile(filepath.Join(d, ".source"))
			if !in(string(src)) {
				continue
			}
			fs := loadDir(t, d)
			v := Assess(Scan(fs))
			target := c
			if !hasCode(fs) {
				target = noCode[strings.Split(grp, "/")[0]]
			}
			target.add(v.Level, strings.TrimSpace(string(src)), v, show, false)
		}
		tallies = append(tallies, c)
	}
	tallies = append(tallies, noCode["npm"], noCode["pypi"])
	// Hijacked versions judged against the last good version.
	for _, eco := range []string{"npm", "pypi"} {
		c := &tally{name: "malware, upgrade from good version: " + eco}
		prevs, _ := filepath.Glob(filepath.Join(base, "prev", eco, "*"))
		sort.Strings(prevs)
		for _, p := range prevs {
			if strings.HasSuffix(p, ".txt") {
				continue
			}
			idx := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(p), ".tgz"), ".zip")
			d := filepath.Join(base, "mal", eco, "compromised_lib", idx)
			src, _ := os.ReadFile(filepath.Join(d, ".source"))
			if !in(string(src)) {
				continue
			}
			v := Compare(Scan(loadArchive(t, p)), Scan(loadDir(t, d)))
			c.add(v.Level, strings.TrimSpace(string(src)), v, show, false)
		}
		tallies = append(tallies, c)
	}
	// Popular legitimate packages: new package, and upgrade.
	for _, eco := range []string{"npm", "pypi"} {
		cNew := &tally{name: "legitimate, new package: " + eco}
		cUp := &tally{name: "legitimate, upgrade: " + eco}
		files, _ := filepath.Glob(filepath.Join(base, "ben", eco, "*"))
		sort.Strings(files)
		prevByName := map[string]string{}
		prevs, _ := filepath.Glob(filepath.Join(base, "benprev", eco, "*"))
		for _, p := range prevs {
			name := filepath.Base(p)
			prevByName[name[:strings.LastIndex(name, "@")]] = p
		}
		for _, p := range files {
			fname := filepath.Base(p)
			name := fname[:strings.LastIndex(fname, "@")]
			if !in(name) {
				continue
			}
			nf := Scan(loadArchive(t, p))
			v := Assess(nf)
			cNew.add(v.Level, fname, v, show, true)
			if pp, ok := prevByName[name]; ok {
				v := Compare(Scan(loadArchive(t, pp)), nf)
				cUp.add(v.Level, fname, v, show, true)
			}
		}
		tallies = append(tallies, cNew, cUp)
	}
	// Less popular legitimate packages (the long tail), as new packages.
	for _, eco := range []string{"npm", "pypi"} {
		c := &tally{name: "legitimate long tail, new package: " + eco}
		files, _ := filepath.Glob(filepath.Join(base, "ben2", eco, "*"))
		sort.Strings(files)
		for _, p := range files {
			fname := filepath.Base(p)
			if !in(fname) {
				continue
			}
			v := Assess(Scan(loadArchive(t, p)))
			c.add(v.Level, fname, v, show, true)
		}
		tallies = append(tallies, c)
	}
	t.Logf("split=%s", want)
	for _, c := range tallies {
		t.Log(c.String())
	}
	if show {
		for _, c := range tallies {
			for _, e := range c.examples {
				t.Logf("  %s | %s", c.name, e)
			}
		}
	}
}
