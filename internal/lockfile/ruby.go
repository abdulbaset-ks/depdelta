package lockfile

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// ---- Gemfile.lock (Bundler) ----

// gemfileSections are the top-level headings Bundler writes. A file with
// none of them is not a Gemfile.lock.
var gemfileSections = map[string]bool{
	"GEM": true, "GIT": true, "PATH": true, "PLUGIN SOURCE": true, "PLATFORMS": true,
	"DEPENDENCIES": true, "RUBY VERSION": true, "BUNDLED WITH": true, "CHECKSUMS": true,
}

func parseGemfile(data []byte) ([]Package, []string, error) {
	var pkgs []Package
	section := ""
	inSpecs := false
	known := false
	revision := "" // of a GIT or PLUGIN SOURCE section
	noRemote := 0
	private := map[string]int{} // gems from other gem servers, by host
	var remotes []string        // Bundler 1.x lists several in one GEM section
	mixed := 0
	checksums := map[[2]string][]Digest{} // by gem name and version
	for i, raw := range lines(data) {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if !strings.HasPrefix(raw, " ") {
			section = strings.TrimSpace(raw)
			known = known || gemfileSections[section]
			inSpecs = false
			remotes = nil
			revision = ""
			continue
		}
		if section == "CHECKSUMS" {
			// "  nokogiri (1.16.0-x86_64-linux) sha256=<hex>", one per platform
			spec, sums, _ := strings.Cut(strings.TrimSpace(raw), ") ")
			if name, version, ok := parseGemSpec(spec + ")"); ok {
				for _, sum := range strings.Split(sums, ",") {
					if algo, value, ok := strings.Cut(sum, "="); ok {
						k := [2]string{name, version}
						checksums[k] = append(checksums[k], Digest{Algo: algo, Value: value, File: spec})
					}
				}
			}
			continue
		}
		if section != "GEM" && section != "GIT" && section != "PATH" && section != "PLUGIN SOURCE" {
			continue
		}
		if r, ok := strings.CutPrefix(raw, "  remote: "); ok {
			remotes = append(remotes, strings.TrimSpace(r))
			continue
		}
		if r, ok := strings.CutPrefix(raw, "  revision: "); ok {
			revision = strings.TrimSpace(r)
			continue
		}
		if raw == "  specs:" {
			inSpecs = true
			continue
		}
		// Gems are indented four spaces; their own dependencies six.
		if !inSpecs || !strings.HasPrefix(raw, "    ") || strings.HasPrefix(raw, "     ") {
			continue
		}
		name, version, ok := parseGemSpec(strings.TrimSpace(raw))
		if !ok {
			return nil, nil, fmt.Errorf("line %d: cannot read gem name and version", i+1)
		}
		if section != "GEM" {
			// From a git repository, a local path or a plugin source.
			if len(remotes) == 0 {
				noRemote++
				continue
			}
			p := Package{Name: name}
			switch remote := remotes[0]; {
			case section == "PATH":
				p.Source, p.Version = "path:"+remote, "path:"+remote
			case revision != "" || isGitRef(remote):
				p.Source, p.Version = gitSource(remote, revision)
			default:
				// A plugin source on a gem server: the version tells
				// one release from another.
				p.Source, _ = sourceFor(remote)
				p.Version = version
			}
			pkgs = append(pkgs, p)
			continue
		}
		public, host := false, ""
		for _, r := range remotes {
			h, ok := rubygemsRemote(r)
			public = public || ok
			if !ok && host == "" {
				host = h
			}
		}
		if len(remotes) == 0 {
			public = true
		}
		if !public {
			// A private gem server: the same name on rubygems.org may be a
			// different gem, so its advisories do not apply.
			private[host]++
			continue
		}
		if host != "" {
			// One section lists rubygems.org and another server, so the
			// lockfile does not say which one each gem comes from. Check it
			// against rubygems.org, and say so.
			mixed++
		}
		pkgs = append(pkgs, Package{Name: name, Version: version})
	}
	if !known {
		return nil, nil, fmt.Errorf("not a Gemfile.lock: no GEM, DEPENDENCIES or other Bundler section")
	}
	for i, p := range pkgs {
		if p.Source == "" {
			pkgs[i].Digests = checksums[[2]string{p.Name, p.Version}]
		}
	}
	var warnings []string
	if noRemote > 0 {
		warnings = append(warnings, fmt.Sprintf("skipped %s from a GIT, PATH or PLUGIN SOURCE section without a remote", plural(noRemote, "gem")))
	}
	if mixed > 0 {
		warnings = append(warnings, fmt.Sprintf("%s come from a section that lists rubygems.org and other gem servers; they were checked as rubygems.org gems, which may be wrong for private ones", plural(mixed, "gem")))
	}
	hosts := make([]string, 0, len(private))
	for h := range private {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		warnings = append(warnings, fmt.Sprintf("skipped %s from the gem server %s, which is not rubygems.org", plural(private[h], "gem"), h))
	}
	return pkgs, warnings, nil
}

// rubygemsRemote reports whether a GEM section's remote is rubygems.org, and
// otherwise names its host. A section without a remote counts as
// rubygems.org.
func rubygemsRemote(remote string) (host string, public bool) {
	if remote == "" {
		return "", true
	}
	u, err := url.Parse(remote)
	if err != nil || u.Host == "" {
		return strconv.QuoteToASCII(remote), false
	}
	switch strings.ToLower(u.Hostname()) {
	case "rubygems.org", "www.rubygems.org", "index.rubygems.org":
		return "", true
	}
	return strconv.QuoteToASCII(u.Hostname()), false
}

// parseGemSpec reads "name (version)". Gems built for one platform carry it
// after the version, "nokogiri (1.16.0-x86_64-linux)"; RubyGems versions
// never contain a dash, so the version is the part before it.
func parseGemSpec(s string) (name, version string, ok bool) {
	name, rest, found := strings.Cut(s, " (")
	if !found || name == "" || strings.ContainsAny(name, " ()") || !strings.HasSuffix(rest, ")") {
		return "", "", false
	}
	version, _, _ = strings.Cut(strings.TrimSuffix(rest, ")"), "-")
	if version == "" || strings.ContainsAny(version, " ()") {
		return "", "", false
	}
	return name, version, true
}
