//go:build bench

package bench

// End-to-end benchmark: runs depdelta through cli.Run, as cmd/depdelta does,
// with --base on each scenario repository. Every run is a fresh process.
//
//	mkscenarios.sh $BENCH_DIR/scenarios          # once: scenario repositories, archives
//	BENCH_DIR=... BENCH_MODE=record go test -tags bench ./internal/bench -run TestRecord -v
//	BENCH_DIR=... go test -tags bench ./internal/bench -run TestEndToEnd -v -timeout 60m
//	BENCH_DIR=... go test -tags bench ./internal/bench -run '^$' -bench . -benchmem
//
// Settings (environment):
//
//	BENCH_DIR        data folder: scenarios/, cassettes/, results/ (required)
//	BENCH_SCENARIOS  comma-separated scenario names (default: all four)
//	BENCH_VARIANTS   comma-separated: full, noinspect (default: both)
//	BENCH_RUNS       measured rounds (default 5; one warm-up round is extra)
//	BENCH_LATENCY    latency of every request (default 60ms)
//	BENCH_BANDWIDTH  shared bandwidth in MB/s, 0 for unlimited (default 20)
//	BENCH_ONLY       folder of an older recording's index files: archives that
//	                 it does not hold are not read, for a like-for-like comparison
//	BENCH_EXES       comma-separated name=path of other builds of this test
//	                 binary, run in turn with each other on the same recording
//	BENCH_OUT        JSON results (default BENCH_DIR/results/e2e.json)
//	BENCH_PROFILE    folder for pprof profiles of every run. Profiling slows
//	                 runs down: do not mix such results with others.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/cli"
)

var allScenarios = []string{"npm-large", "pnpm-large", "python", "multi"}

var variants = map[string][]string{
	"full":      {"--base", "base"},
	"json":      {"--base", "base", "--format", "json"},
	"noinspect": {"--base", "base", "--no-inspect"},
}

func benchDir(tb testing.TB) string {
	d := os.Getenv("BENCH_DIR")
	if d == "" {
		tb.Skip("BENCH_DIR is not set")
	}
	return d
}

func listEnv(name string, def []string) []string {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	return strings.Split(v, ",")
}

func netFromEnv(tb testing.TB) netModel {
	n := netModel{Latency: 60 * time.Millisecond, Bandwidth: 20e6}
	if s := os.Getenv("BENCH_LATENCY"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			tb.Fatalf("BENCH_LATENCY: %v", err)
		}
		n.Latency = d
	}
	if s := os.Getenv("BENCH_BANDWIDTH"); s != "" {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			tb.Fatalf("BENCH_BANDWIDTH: %v", err)
		}
		n.Bandwidth = f * 1e6
	}
	return n
}

// runCLI runs depdelta once like cmd/depdelta does and returns its exit
// code and output.
func runCLI(dir string, args []string, now time.Time) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), args, cli.Env{
		Stdout: &stdout,
		Stderr: &stderr,
		Dir:    dir,
		Getenv: func(string) string { return "" },
		Now:    func() time.Time { return now },
	})
	return code, stdout.String(), stderr.String()
}

// TestRecord records every request each scenario makes into its cassette.
// Entries already recorded are kept, so it only adds what is missing.
func TestRecord(t *testing.T) {
	dir := benchDir(t)
	if os.Getenv("BENCH_MODE") != "record" {
		t.Skip("set BENCH_MODE=record to record cassettes from the live network")
	}
	bodies := filepath.Join(dir, "cassettes", "bodies")
	if err := os.MkdirAll(bodies, 0o755); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(bodies)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if fi, err := f.Info(); err == nil {
			bodiesUsed.n += fi.Size()
		}
	}
	realT := http.DefaultTransport.(*http.Transport).Clone()
	realT.DisableCompression = true
	orig := http.DefaultTransport
	defer func() { http.DefaultTransport = orig }()
	for _, sc := range listEnv("BENCH_SCENARIOS", allScenarios) {
		c, err := loadCassette(dir, sc)
		if os.IsNotExist(err) {
			c.Now = time.Now().UTC().Truncate(time.Second)
		} else if err != nil {
			t.Fatal(err)
		}
		http.DefaultTransport = &recorder{real: realT, c: c}
		for _, v := range listEnv("BENCH_VARIANTS", []string{"full", "noinspect"}) {
			start := time.Now()
			code, out, errOut := runCLI(filepath.Join(dir, "scenarios", sc), variants[v], c.Now)
			t.Logf("%s/%s: exit %d in %v, %d entries", sc, v, code, time.Since(start).Round(time.Millisecond), len(c.Entries))
			if code == cli.ExitError {
				t.Errorf("%s/%s failed: %s", sc, v, errOut)
			}
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, "note:") {
					t.Logf("%s/%s:%s", sc, v, l)
				}
			}
		}
		if c.dirty {
			if err := c.save(); err != nil {
				t.Fatal(err)
			}
		}
		for k, e := range c.Entries {
			if e.Status != http.StatusOK || e.Omitted {
				t.Logf("  status %d, %d bytes, body omitted=%v: %s", e.Status, e.ContentLength, e.Omitted, k)
			}
		}
	}
	t.Logf("bodies on disk: %.0f MB", float64(bodiesUsed.n)/1e6)
}

// runMetrics is what one run costs.
type runMetrics struct {
	WallMs       float64 `json:"wall_ms"`
	CPUMs        float64 `json:"cpu_ms"`         // depdelta process, user+sys
	GitCPUMs     float64 `json:"git_cpu_ms"`     // git subprocesses, user+sys
	TotalAllocMB float64 `json:"total_alloc_mb"` // MemStats.TotalAlloc growth
	Mallocs      float64 `json:"mallocs"`
	PeakHeapMB   float64 `json:"peak_heap_mb"` // most heap objects (live and not yet swept), sampled every 5ms
	PeakRSSMB    float64 `json:"peak_rss_mb"`  // VmHWM of the process
	StartRSSMB   float64 `json:"start_rss_mb"` // VmHWM before depdelta starts: the harness's own share
	NumGC        float64 `json:"num_gc"`
}

var metricNames = []string{"wall_ms", "cpu_ms", "git_cpu_ms", "total_alloc_mb", "mallocs", "peak_heap_mb", "peak_rss_mb", "start_rss_mb", "num_gc"}

func (m runMetrics) values() []float64 {
	return []float64{m.WallMs, m.CPUMs, m.GitCPUMs, m.TotalAllocMB, m.Mallocs, m.PeakHeapMB, m.PeakRSSMB, m.StartRSSMB, m.NumGC}
}

// childResult is what a run's process reports back.
type childResult struct {
	Metrics  runMetrics   `json:"metrics"`
	Traffic  trafficStats `json:"traffic"`
	ExitCode int          `json:"exit_code"`
	Output   string       `json:"output"`
}

type spread struct {
	Median float64 `json:"median"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
}

type summary struct {
	Build    string            `json:"build,omitempty"` // see BENCH_EXES
	Scenario string            `json:"scenario"`
	Variant  string            `json:"variant"`
	Stats    map[string]spread `json:"stats"`
	Traffic  trafficStats      `json:"traffic"`
	ExitCode int               `json:"exit_code"`
	// Every run printed the same report, and made the same requests.
	OutputStable  bool         `json:"output_stable"`
	TrafficStable bool         `json:"traffic_stable"`
	Runs          []runMetrics `json:"runs"`
}

func cpuMs(who int) float64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(who, &ru)
	return float64(ru.Utime.Nano()+ru.Stime.Nano()) / 1e6
}

// peakRSS reads VmHWM. Unlike getrusage's maxrss it is not inherited from
// the parent process across exec.
func peakRSS() float64 {
	b, _ := os.ReadFile("/proc/self/status")
	_, rest, _ := strings.Cut(string(b), "VmHWM:")
	f := strings.Fields(rest)
	if len(f) == 0 {
		return 0
	}
	kb, _ := strconv.ParseFloat(f[0], 64)
	return kb * 1024 / 1e6
}

// sampleHeap records the largest heap seen until stop is called. With
// profile set, it also keeps a heap profile taken near the peak.
func sampleHeap(profile bool) (stop func() (float64, []byte)) {
	done, finished := make(chan struct{}), make(chan struct{})
	var peak, profiled uint64
	var prof bytes.Buffer
	go func() {
		defer close(finished)
		s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		tk := time.NewTicker(5 * time.Millisecond)
		defer tk.Stop()
		for {
			metrics.Read(s)
			v := s[0].Value.Uint64()
			peak = max(peak, v)
			if profile && v > profiled+profiled/20 {
				profiled = v
				prof.Reset()
				_ = pprof.Lookup("heap").WriteTo(&prof, 0)
			}
			select {
			case <-done:
				return
			case <-tk.C:
			}
		}
	}()
	return func() (float64, []byte) { close(done); <-finished; return float64(peak) / 1e6, prof.Bytes() }
}

// TestChild is one run in its own process; TestEndToEnd starts it.
func TestChild(t *testing.T) {
	out := os.Getenv("BENCH_CHILD_OUT")
	if out == "" {
		t.Skip("started by TestEndToEnd")
	}
	dir, sc, variant := benchDir(t), os.Getenv("BENCH_CHILD_SCENARIO"), os.Getenv("BENCH_CHILD_VARIANT")
	c, err := loadCassette(dir, sc)
	if err != nil {
		t.Fatalf("%v (record first)", err)
	}
	rp := newReplayer(c, netFromEnv(t))
	http.DefaultTransport = rp
	if only := os.Getenv("BENCH_ONLY"); only != "" {
		b, err := os.ReadFile(filepath.Join(only, sc+".json"))
		if err != nil {
			t.Fatal(err)
		}
		rp.only = &cassette{}
		if err := json.Unmarshal(b, rp.only); err != nil {
			t.Fatal(err)
		}
	}
	prof := os.Getenv("BENCH_PROFILE")
	if prof != "" {
		prof = filepath.Join(prof, sc+"-"+variant)
		runtime.MemProfileRate = 64 << 10
		f, err := os.Create(prof + ".cpu.pprof")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := pprof.StartCPUProfile(f); err != nil {
			t.Fatal(err)
		}
	}
	var r childResult
	runtime.GC()
	r.Metrics.StartRSSMB = peakRSS()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	cpu, git := cpuMs(syscall.RUSAGE_SELF), cpuMs(syscall.RUSAGE_CHILDREN)
	stop := sampleHeap(prof != "")
	start := time.Now()
	code, stdout, stderr := runCLI(filepath.Join(dir, "scenarios", sc), variants[variant], c.Now)
	m := &r.Metrics
	m.WallMs = float64(time.Since(start).Microseconds()) / 1000
	m.CPUMs, m.GitCPUMs = cpuMs(syscall.RUSAGE_SELF)-cpu, cpuMs(syscall.RUSAGE_CHILDREN)-git
	peak, heapProf := stop()
	runtime.ReadMemStats(&after)
	m.PeakHeapMB, m.PeakRSSMB = peak, peakRSS()
	m.TotalAllocMB = float64(after.TotalAlloc-before.TotalAlloc) / 1e6
	m.Mallocs = float64(after.Mallocs - before.Mallocs)
	m.NumGC = float64(after.NumGC - before.NumGC)
	if prof != "" {
		pprof.StopCPUProfile()
		if err := os.WriteFile(prof+".heap-peak.pprof", heapProf, 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(prof + ".allocs.pprof")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_ = pprof.Lookup("allocs").WriteTo(f, 0)
	}
	r.Traffic, r.ExitCode, r.Output = rp.stats(), code, stdout
	if len(rp.problems) > 0 {
		t.Fatalf("%d requests could not be replayed (re-record with BENCH_MODE=record):\n%s",
			len(rp.problems), strings.Join(rp.problems[:min(len(rp.problems), 20)], "\n"))
	}
	if code == cli.ExitError {
		t.Fatalf("depdelta failed: %s", stderr)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func runChild(t *testing.T, exe, sc, variant string) childResult {
	out := filepath.Join(t.TempDir(), "result.json")
	cmd := exec.Command(exe, "-test.run=^TestChild$", "-test.timeout=20m")
	cmd.Env = append(os.Environ(), "BENCH_CHILD_OUT="+out, "BENCH_CHILD_SCENARIO="+sc, "BENCH_CHILD_VARIANT="+variant)
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s/%s: %v\n%s", sc, variant, err, msg)
	}
	var r childResult
	b, err := os.ReadFile(out)
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func median(vals []float64) float64 {
	s := slices.Sorted(slices.Values(vals))
	n := len(s)
	return (s[(n-1)/2] + s[n/2]) / 2
}

// TestEndToEnd replays each scenario and variant BENCH_RUNS times. Runs are
// interleaved (every scenario once per round), so a slow spell on the
// machine does not fall on one scenario only.
func TestEndToEnd(t *testing.T) {
	dir := benchDir(t)
	nm := netFromEnv(t)
	rounds := 5
	if s := os.Getenv("BENCH_RUNS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			t.Fatalf("BENCH_RUNS: %q", s)
		}
		rounds = n
	}
	results := filepath.Join(dir, "results")
	if err := os.MkdirAll(results, 0o755); err != nil {
		t.Fatal(err)
	}
	type job struct {
		s     *summary
		exe   string
		first string
	}
	type build struct{ name, path string }
	var exes []build
	for _, s := range listEnv("BENCH_EXES", nil) {
		name, path, _ := strings.Cut(s, "=")
		exes = append(exes, build{name, path})
	}
	if exes == nil {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		exes = []build{{"", exe}}
	}
	var jobs []*job
	for _, sc := range listEnv("BENCH_SCENARIOS", allScenarios) {
		for _, v := range listEnv("BENCH_VARIANTS", []string{"full", "noinspect"}) {
			if variants[v] == nil {
				t.Fatalf("unknown variant %q", v)
			}
			for _, e := range exes {
				jobs = append(jobs, &job{exe: e.path, s: &summary{Build: e.name, Scenario: sc, Variant: v, OutputStable: true, TrafficStable: true}})
			}
		}
	}
	load := loadavg()
	for round := 0; round <= rounds; round++ { // round 0 warms the page cache
		for _, j := range jobs {
			r := runChild(t, j.exe, j.s.Scenario, j.s.Variant)
			if round == 0 {
				j.first, j.s.Traffic, j.s.ExitCode = r.Output, r.Traffic, r.ExitCode
				f := filepath.Join(results, strings.TrimSuffix("out-"+j.s.Scenario+"-"+j.s.Variant+"-"+j.s.Build, "-")+".txt")
				if err := os.WriteFile(f, []byte(r.Output), 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if r.Output != j.first || r.ExitCode != j.s.ExitCode {
				j.s.OutputStable = false
				t.Errorf("%s/%s: output differs between runs", j.s.Scenario, j.s.Variant)
			}
			if fmt.Sprint(r.Traffic) != fmt.Sprint(j.s.Traffic) {
				j.s.TrafficStable = false
				t.Logf("%s/%s: traffic differs between runs: %v, was %v", j.s.Scenario, j.s.Variant, r.Traffic, j.s.Traffic)
			}
			j.s.Runs = append(j.s.Runs, r.Metrics)
		}
	}
	var all []*summary
	for _, j := range jobs {
		s := j.s
		s.Stats = map[string]spread{}
		for i, name := range metricNames {
			var v []float64
			for _, r := range s.Runs {
				v = append(v, r.values()[i])
			}
			s.Stats[name] = spread{median(v), slices.Min(v), slices.Max(v)}
		}
		all = append(all, s)
		f := func(n string) string {
			v := s.Stats[n]
			return fmt.Sprintf("%.0f [%.0f-%.0f]", v.Median, v.Min, v.Max)
		}
		t.Logf("%s %s/%s: wall ms %s, cpu ms %s, git cpu ms %s, alloc MB %s, peak heap MB %s, peak RSS MB %s (harness %s), GCs %s; %d requests (%d duplicate), %.1f MB, by host %v; output stable %v, traffic stable %v",
			s.Build, s.Scenario, s.Variant, f("wall_ms"), f("cpu_ms"), f("git_cpu_ms"), f("total_alloc_mb"), f("peak_heap_mb"), f("peak_rss_mb"), f("start_rss_mb"), f("num_gc"),
			s.Traffic.Requests, s.Traffic.Duplicates, float64(s.Traffic.Bytes)/1e6, s.Traffic.ByHost, s.OutputStable, s.TrafficStable)
	}
	path := os.Getenv("BENCH_OUT")
	if path == "" {
		path = filepath.Join(results, "e2e.json")
	}
	b, err := json.MarshalIndent(map[string]any{
		"go": runtime.Version(), "arch": runtime.GOARCH, "gomaxprocs": runtime.GOMAXPROCS(0), "rounds": rounds,
		"latency_ms": nm.Latency.Milliseconds(), "bandwidth_mb_s": nm.Bandwidth / 1e6,
		"loadavg_before": load, "loadavg_after": loadavg(), "profiled": os.Getenv("BENCH_PROFILE") != "",
		"results": all,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func loadavg() string {
	b, _ := os.ReadFile("/proc/loadavg")
	return strings.TrimSpace(string(b))
}
