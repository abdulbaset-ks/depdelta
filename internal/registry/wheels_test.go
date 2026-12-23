package registry

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// Every wheel of a release is read, the most common ones first, until time
// is up.
func TestEveryWheelIsRead(t *testing.T) {
	const n = 30
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".whl") {
			return
		}
		var files []string
		for i := range n {
			name := fmt.Sprintf("x-1-cp3%d-cp3%d-musllinux_1_2_aarch64.whl", i, i)
			if i == 20 {
				name = "x-1-cp313-cp313-win_amd64.whl"
			}
			files = append(files, fmt.Sprintf(`{"packagetype":"bdist_wheel","filename":"%s","url":"http://%s/%s"}`, name, r.Host, name))
		}
		fmt.Fprintf(w, `{"urls":[%s]}`, strings.Join(files, ","))
	}))
	defer srv.Close()
	defer func(d time.Duration) { moreWheels = d }(moreWheels)
	c := &Client{PyPIURL: srv.URL, HTTP: httpx.New()}
	for limit, want := range map[time.Duration]int{time.Minute: n, -1: 2} {
		moreWheels = limit
		var read []string
		r, err := c.Fetch(context.Background(), lockfile.Package{Name: "x", Version: "1", Ecosystem: lockfile.PyPI}, func(a Archive, _ io.Reader) {
			read = append(read, a.Name)
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(read) != want || len(r.Archives) != want || r.WheelsRead != want || r.Wheels != n {
			t.Errorf("limit %v: read %d wheels, reported %d of %d, want %d of %d", limit, len(read), r.WheelsRead, r.Wheels, want, n)
		}
		if !strings.Contains(strings.Join(read[:2], " "), "win_amd64") {
			t.Errorf("limit %v: the Windows wheel is not among the first: %q", limit, read[:2])
		}
	}
}
