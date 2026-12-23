package registry

import (
	"sort"
	"strconv"
	"strings"
)

// wheel is what a wheel's file name says about where it runs:
// name-version[-build]-python-abi-platform.whl.
type wheel struct {
	system string // "any", "linux", "macos", "windows" or "other"
	common bool   // the system's most common processor
	python int    // the newest Python version it names: 3013 for cp313
	normal bool   // not a free-threaded build
}

func parseWheel(name string) wheel {
	parts := strings.Split(strings.ToLower(strings.TrimSuffix(name, ".whl")), "-")
	if len(parts) < 5 {
		return wheel{system: "other"}
	}
	python, abi, platform := parts[len(parts)-3], parts[len(parts)-2], parts[len(parts)-1]
	w := wheel{system: "other", normal: !strings.HasSuffix(abi, "t")}
	switch {
	case platform == "any":
		w.system, w.common = "any", true
	case strings.Contains(platform, "linux"):
		w.system, w.common = "linux", strings.Contains(platform, "manylinux") && strings.Contains(platform, "x86_64")
	case strings.HasPrefix(platform, "macosx"):
		w.system, w.common = "macos", strings.Contains(platform, "arm64") || strings.Contains(platform, "universal2")
	case strings.HasPrefix(platform, "win"):
		w.system, w.common = "windows", platform == "win_amd64"
	}
	for _, tag := range strings.Split(python, ".") {
		digits := strings.TrimLeft(tag, "abcdefghijklmnopqrstuvwxyz")
		if digits == "" {
			continue
		}
		major, _ := strconv.Atoi(digits[:1])
		minor, _ := strconv.Atoi(digits[1:])
		w.python = max(w.python, major*1000+min(minor, 999))
	}
	return w
}

// pickWheels returns the wheels to read first: every one of a small release,
// and otherwise one for each system: the wheel for its most common processor and newest Python.
// Room that is left goes to further pure Python wheels.
func pickWheels(files []pypiFile) []pypiFile {
	if len(files) <= maxWheels {
		return files
	}
	order := []string{"any", "linux", "windows", "macos", "other"}
	best := map[string]int{}
	better := func(a, b wheel) bool {
		if a.common != b.common {
			return a.common
		}
		if a.normal != b.normal {
			return a.normal
		}
		return a.python > b.python
	}
	for i, f := range files {
		w := parseWheel(f.Filename)
		if j, ok := best[w.system]; !ok || better(w, parseWheel(files[j].Filename)) {
			best[w.system] = i
		}
	}
	var picked []int
	for _, system := range order {
		if i, ok := best[system]; ok && len(picked) < maxWheels {
			picked = append(picked, i)
		}
	}
	// Pure Python wheels for other Python versions can hold different code.
	for i, f := range files {
		if len(picked) < maxWheels && parseWheel(f.Filename).system == "any" && i != best["any"] {
			picked = append(picked, i)
		}
	}
	sort.Ints(picked)
	out := make([]pypiFile, len(picked))
	for i, j := range picked {
		out[i] = files[j]
	}
	return out
}
