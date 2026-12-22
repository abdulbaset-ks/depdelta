package inspect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// When an archive passes a limit, the files read so far kept their
// "package/" root, so package.json was not recognized and its install hook
// was never looked at.
func TestAuditLimitKeepsRootFolder(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(data)
	}
	add("package/package.json", []byte(`{"name":"x","version":"1.0.0","scripts":{"postinstall":"node setup.js"}}`))
	add("package/setup.js", []byte("console.log(1)\n"))
	add("package/filler.bin", make([]byte, 4096))
	tw.Close()
	gz.Close()
	for name, change := range map[string]func(*Limits){
		"unpacked size": func(l *Limits) { l.MaxRead = 4096 },
		"files":         func(l *Limits) { l.MaxFiles = 2 },
	} {
		lim := DefaultLimits
		change(&lim)
		c := ReadTar(bytes.NewReader(buf.Bytes()), lockfile.Npm, lim)
		if len(c.Missed) == 0 {
			t.Fatalf("%s: the limit was not hit", name)
		}
		if len(c.Files) == 0 || c.Files[0].Path != "package.json" {
			t.Errorf("%s: files %+v, want package.json first", name, c.Files)
		}
		hook := false
		for _, f := range Scan(c.Files) {
			hook = hook || f.Rule == RuleInstallHook
		}
		if !hook {
			t.Errorf("%s: the postinstall hook in the part that was read is not reported", name)
		}
	}
}
