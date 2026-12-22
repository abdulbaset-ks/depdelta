package cli

import (
	"strings"
	"testing"
)

// The inspector reads the public copy of a package. A lockfile that installs
// another copy must not pass a check for bad code on the strength of it.
func TestCodeGateFailsForAnotherSource(t *testing.T) {
	lock := func(version, host, digest string) []byte {
		return []byte(`{"lockfileVersion":3,"packages":{"node_modules/left-lib":{"version":"` + version +
			`","resolved":"https://` + host + `/left-lib/-/left-lib-` + version + `.tgz","integrity":"sha512-` + digest + `"}}}`)
	}
	api := auditServer(t, nil, map[string][]byte{"1.0.0": leftLibTgz(t, "1.0.0", false, 0), "1.0.1": leftLibTgz(t, "1.0.1", false, 0)})
	const npm = "registry.npmjs.org"
	for name, tc := range map[string]struct {
		head []byte
		code int
	}{
		"same version, other host":    {lock("1.0.0", "evil.example", "AAAA"), ExitFailed},
		"same version, other digest":  {lock("1.0.0", npm, "BBBB"), ExitFailed},
		"upgrade from other host":     {lock("1.0.1", "evil.example", "BBBB"), ExitFailed},
		"made-up version, other host": {lock("9.9.9", "evil.example", "BBBB"), ExitFailed},
		"plain upgrade":               {lock("1.0.1", npm, "BBBB"), ExitOK},
	} {
		for _, gate := range []string{"malicious-code", "suspicious-code"} {
			r := auditPair(t, api, lock("1.0.0", npm, "AAAA"), tc.head, "--fail-on", gate)
			if r.code != tc.code || (tc.code == ExitFailed) != strings.Contains(r.stdout, "does not install the public registry's copy") {
				t.Errorf("%s, %s: exit %d\n%s%s", name, gate, r.code, r.stdout, r.stderr)
			}
		}
	}
}
