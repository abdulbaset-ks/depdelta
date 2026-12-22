package inspect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"testing"
)

// When an archive passes a limit, the files read so far keep their
// "package/" root, so package.json is not recognized and its install hook is
// never looked at.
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
	files, err := ReadTarGz(buf.Bytes(), Limits{MaxFile: 4096, MaxTotal: 1024, MaxFiles: 100})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if len(files) == 0 || files[0].Path != "package.json" {
		t.Errorf("first file is %q, want package.json", files[0].Path)
	}
	hook := false
	for _, f := range Scan(files) {
		hook = hook || f.Rule == RuleInstallHook
	}
	if !hook {
		t.Error("the postinstall hook in the part that was read is not reported")
	}
}
