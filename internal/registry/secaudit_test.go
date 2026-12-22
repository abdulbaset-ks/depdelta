package registry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// Security audit proof: when a release has a source distribution, the wheels
// are never downloaded, though pip installs a wheel by default. A release
// with a clean sdist and a malicious wheel looks clean.
func TestAuditWheelIsNotInspected(t *testing.T) {
	wheel := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		switch r.URL.Path {
		case "/pypi/evil/1.0/json":
			_, _ = w.Write([]byte(`{"urls":[{"packagetype":"bdist_wheel","filename":"evil-1.0-py3-none-any.whl","url":"` + base + `/w"},` +
				`{"packagetype":"sdist","filename":"evil-1.0.tar.gz","url":"` + base + `/s"}]}`))
		case "/w":
			wheel = true
			_, _ = w.Write([]byte("wheel"))
		case "/s":
			_, _ = w.Write([]byte("sdist"))
		}
	}))
	defer srv.Close()
	c := &Client{PyPIURL: srv.URL, HTTP: httpx.New()}
	if _, err := c.Fetch(context.Background(), lockfile.Package{Name: "evil", Version: "1.0", Ecosystem: lockfile.PyPI}); err != nil {
		t.Fatal(err)
	}
	if !wheel {
		t.Error("the wheel, which pip installs by default, was never fetched")
	}
}
