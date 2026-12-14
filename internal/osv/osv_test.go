package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

func TestCVSS3(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N": 5.4,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": 3.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N": 4.8,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:L/A:N": 5.5,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.6,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for vec, want := range cases {
		got, ok := cvss3Score(vec)
		if !ok || got != want {
			t.Errorf("cvss3Score(%s) = %v, %v; want %v", vec, got, ok, want)
		}
	}
	for _, bad := range []string{"", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N/AC:L/Au:N/C:P/I:P/A:P"} {
		if _, ok := cvss3Score(bad); ok {
			t.Errorf("cvss3Score(%q) should fail", bad)
		}
	}
}

func TestParseSeverity(t *testing.T) {
	for in, want := range map[string]Severity{"LOW": Low, "Moderate": Moderate, "medium": Moderate, "HIGH": High, "critical": Critical} {
		if got, ok := ParseSeverity(in); !ok || got != want {
			t.Errorf("ParseSeverity(%q) = %v", in, got)
		}
	}
	if _, ok := ParseSeverity("severe"); ok {
		t.Error("unexpected ok")
	}
}

// fakeOSV serves canned records. Page 1 of lodash's results points at page 2.
func fakeOSV(t *testing.T, failFirst int32) (*httptest.Server, *int32) {
	t.Helper()
	records := map[string]string{
		"GHSA-aaaa": `{"id":"GHSA-aaaa","aliases":["CVE-2021-1"],"summary":"Prototype pollution","database_specific":{"severity":"HIGH"},
			"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]},
				{"package":{"name":"lodash-es","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"9.9.9"}]}]}]}`,
		"PYSEC-x": `{"id":"PYSEC-x","aliases":["CVE-2021-1"],"details":"Same flaw, other database.\nMore text.",
			"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"0123abcd"}]},{"events":[{"introduced":"0"},{"fixed":"4.17.22"}]}]}]}`,
		"GHSA-page2": `{"id":"GHSA-page2","summary":"Only on page two","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"}],"affected":[]}`,
		"GHSA-gone":  `{"id":"GHSA-gone","withdrawn":"2024-01-01T00:00:00Z","affected":[]}`,
		"MAL-2024-1": `{"id":"MAL-2024-1","summary":"Malicious code in evil","affected":[]}`,
		"RUSTSEC-info": `{"id":"RUSTSEC-info","summary":"oldcrate - no longer maintained",
			"affected":[{"package":{"name":"oldcrate","ecosystem":"npm"},"database_specific":{"informational":"unmaintained"}}]}`,
	}
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) <= failFirst {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch {
		case r.URL.Path == "/v1/querybatch":
			var body struct {
				Queries []query `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("bad request body: %v", err)
			}
			type v struct {
				ID string `json:"id"`
			}
			var results []map[string]any
			for _, q := range body.Queries {
				res := map[string]any{}
				switch {
				case q.Package.Name == "lodash" && q.PageToken == "":
					res["vulns"] = []v{{"GHSA-aaaa"}, {"PYSEC-x"}, {"GHSA-gone"}, {"GHSA-missing"}}
					res["next_page_token"] = "p2"
				case q.Package.Name == "lodash" && q.PageToken == "p2":
					res["vulns"] = []v{{"GHSA-page2"}}
				case q.Package.Name == "evil":
					res["vulns"] = []v{{"MAL-2024-1"}}
				case q.Package.Name == "oldcrate":
					res["vulns"] = []v{{"RUSTSEC-info"}}
				}
				results = append(results, res)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			rec, ok := records[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(rec))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestQuery(t *testing.T) {
	srv, calls := fakeOSV(t, 2)
	c := NewClient(srv.URL)
	c.HTTP.Backoff = time.Millisecond
	lodash := lockfile.Package{Name: "lodash", Version: "4.17.20", Ecosystem: lockfile.Npm}
	evil := lockfile.Package{Name: "evil", Version: "1.0.0", Ecosystem: lockfile.Npm}
	clean := lockfile.Package{Name: "clean", Version: "1.0.0", Ecosystem: lockfile.Npm}
	old := lockfile.Package{Name: "oldcrate", Version: "1.0.0", Ecosystem: lockfile.Npm}
	res, err := c.Query(context.Background(), []lockfile.Package{lodash, evil, clean, old})
	if err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(calls) < 3 {
		t.Error("expected the client to retry after HTTP 503")
	}
	if _, ok := res[Key(clean)]; ok {
		t.Error("clean package should have no vulns")
	}
	lv := res[Key(lodash)]
	if len(lv) != 2 {
		t.Fatalf("lodash vulns = %+v, want 2 (aliases merged, withdrawn and missing dropped, page 2 included)", lv)
	}
	m := lv[0]
	if m.ID != "GHSA-aaaa" || m.Severity != High || m.Score != 9.8 || m.Summary != "Prototype pollution" {
		t.Errorf("merged vuln = %+v", m)
	}
	if strings.Join(m.Aliases, ",") != "CVE-2021-1,PYSEC-x" || strings.Join(m.Fixed, ",") != "4.17.21,4.17.22" {
		t.Errorf("aliases/fixed = %v / %v", m.Aliases, m.Fixed)
	}
	// Ranges keep every record's events for this package only, for picking
	// a fix, and stay out of JSON.
	wantRanges := []Range{
		{Type: "SEMVER", Events: []Event{{"introduced", "0"}, {"fixed", "4.17.21"}}},
		{Type: "GIT", Events: []Event{{"introduced", "0"}, {"fixed", "0123abcd"}}},
		{Events: []Event{{"introduced", "0"}, {"fixed", "4.17.22"}}},
	}
	if !reflect.DeepEqual(m.Ranges, wantRanges) {
		t.Errorf("ranges = %+v, want %+v", m.Ranges, wantRanges)
	}
	if js, _ := json.Marshal(m); strings.Contains(string(js), "introduced") {
		t.Errorf("ranges leaked into JSON: %s", js)
	}
	if lv[1].ID != "GHSA-page2" || lv[1].Severity != Low {
		t.Errorf("page 2 vuln = %+v", lv[1])
	}
	if ov := res[Key(old)]; len(ov) != 1 || ov[0].Severity != Low || ov[0].Informational != "unmaintained" {
		t.Errorf("informational notice = %+v, want low and unmaintained", ov)
	}
	if lv[0].Informational != "" {
		t.Error("a real advisory must not be marked informational")
	}
	if ev := res[Key(evil)]; len(ev) != 1 || ev[0].Severity != Critical || !ev[0].Malware {
		t.Errorf("malicious package = %+v, want critical", ev)
	}
}

func TestQueryError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad request", http.StatusBadRequest)
	}))
	defer srv.Close()
	c := NewClient(srv.URL)
	_, err := c.Query(context.Background(), []lockfile.Package{{Name: "x", Version: "1", Ecosystem: lockfile.Npm}})
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Errorf("err = %v", err)
	}
}
