// Package inspect looks inside package archives for behavior that malicious
// packages rely on: install-time hooks, network access, reading secrets,
// running commands, hidden payloads. It never runs package code.
package inspect

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// File is one file from a package archive.
type File struct {
	// Path is relative to the package root, with forward slashes.
	Path string
	// Size is the file's full size; Data may be cut short at Limits.MaxFile.
	Size int64
	Data []byte
}

// Limits bound how much of an archive is read, so a hostile archive (a zip
// bomb, millions of files) cannot exhaust memory or time.
type Limits struct {
	MaxFile  int64 // bytes kept per file
	MaxTotal int64 // bytes read in total
	MaxFiles int
}

// DefaultLimits are generous for real packages.
var DefaultLimits = Limits{MaxFile: 2 << 20, MaxTotal: 64 << 20, MaxFiles: 20000}

// ErrTooLarge reports an archive that hit a limit; the files read so far
// are still returned.
var ErrTooLarge = errors.New("archive exceeds inspection limits")

// ReadTarGz reads a .tgz / .tar.gz / .crate archive.
func ReadTarGz(data []byte, lim Limits) ([]File, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("not a gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var files []File
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return files, fmt.Errorf("reading tar: %w", err)
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			continue
		}
		if len(files) >= lim.MaxFiles {
			return files, ErrTooLarge
		}
		keep := min(h.Size, lim.MaxFile)
		if total+keep > lim.MaxTotal {
			return files, ErrTooLarge
		}
		buf, err := io.ReadAll(io.LimitReader(tr, keep))
		if err != nil {
			return files, fmt.Errorf("reading tar: %w", err)
		}
		total += int64(len(buf))
		files = append(files, File{Path: h.Name, Size: h.Size, Data: buf})
	}
	return stripRoot(files), nil
}

// ReadZip reads a .zip / .whl archive.
func ReadZip(data []byte, lim Limits) ([]File, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("not a zip archive: %w", err)
	}
	var files []File
	var total int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !f.Mode().IsRegular() {
			continue
		}
		if len(files) >= lim.MaxFiles {
			return files, ErrTooLarge
		}
		size := int64(f.UncompressedSize64)
		keep := min(size, lim.MaxFile)
		if total+keep > lim.MaxTotal {
			return files, ErrTooLarge
		}
		rc, err := f.Open()
		if err != nil {
			continue // encrypted or unsupported method
		}
		buf, err := io.ReadAll(io.LimitReader(rc, keep))
		rc.Close()
		if err != nil {
			continue
		}
		total += int64(len(buf))
		files = append(files, File{Path: f.Name, Size: size, Data: buf})
	}
	return stripRoot(files), nil
}

// stripRoot cleans paths and removes a single top-level folder shared by
// every file ("package/" in npm tarballs, "name-1.0/" in sdists).
func stripRoot(files []File) []File {
	root := ""
	for i := range files {
		p := strings.ReplaceAll(files[i].Path, `\`, "/")
		p = path.Clean("/" + p)[1:] // no "..", no leading slash
		files[i].Path = p
		top, _, nested := strings.Cut(p, "/")
		switch {
		case !nested:
			root = "\x00" // a file at the top: nothing to strip
		case root == "":
			root = top
		case root != top:
			root = "\x00"
		}
	}
	if root == "" || root == "\x00" {
		return files
	}
	for i := range files {
		files[i].Path = strings.TrimPrefix(files[i].Path, root+"/")
	}
	return files
}
