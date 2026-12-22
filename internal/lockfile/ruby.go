package lockfile

import (
	"fmt"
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
	revision := ""       // of a GIT or PLUGIN SOURCE section
	var remotes []string // Bundler 1.x lists several in one GEM section
	private := 0         // gems that come, or may come, from other gem servers
	registries := registryCache{}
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
				pkgs = append(pkgs, unreadable(name, version, "a "+section+" section without a remote", ""))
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
				p.Version = version + " (" + p.Source + ")" // not the gem of that version
			}
			pkgs = append(pkgs, p)
			continue
		}
		p := Package{Name: name, Version: version}
		other := false
		for _, r := range remotes {
			p.Registries = union(p.Registries, registries.get(r))
			other = other || !rubygemsHosts[SourceHost(p.Registries[len(p.Registries)-1])]
		}
		if other {
			private++
		}
		pkgs = append(pkgs, p)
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
	if private > 0 {
		// The same name on rubygems.org may be a different gem.
		warnings = append(warnings, fmt.Sprintf("%s from sections that list gem servers other than rubygems.org; checked as rubygems.org gems, which may be wrong for private ones", plural(private, "gem")))
	}
	return pkgs, warnings, nil
}

// rubygemsHosts serve the public gems.
var rubygemsHosts = map[string]bool{"rubygems.org": true, "www.rubygems.org": true, "index.rubygems.org": true}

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
