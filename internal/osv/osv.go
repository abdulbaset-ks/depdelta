// Package osv queries the OSV vulnerability database (https://osv.dev).
package osv

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/abdulbaset-ks/depdelta/internal/httpx"
	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// DefaultURL is the public OSV API.
const DefaultURL = "https://api.osv.dev"

// Severity levels, ordered.
type Severity int

const (
	Unknown Severity = iota
	Low
	Moderate
	High
	Critical
)

func (s Severity) String() string {
	return [...]string{"unknown", "low", "moderate", "high", "critical"}[s]
}

// ParseSeverity reads a severity name. "medium" is accepted for moderate.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(s) {
	case "unknown":
		return Unknown, true
	case "low":
		return Low, true
	case "moderate", "medium":
		return Moderate, true
	case "high":
		return High, true
	case "critical":
		return Critical, true
	}
	return Unknown, false
}

// MarshalText makes severities appear as words in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Vuln is a vulnerability as it affects one package.
type Vuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity Severity `json:"severity"`
	// Score is the CVSS v3 base score when one is known.
	Score float64 `json:"cvss_score,omitempty"`
	// Fixed lists versions that fix the vulnerability for this package.
	Fixed []string `json:"fixed_in,omitempty"`
	// Informational is set for advisories that are notices rather than
	// vulnerabilities, such as RustSec's "unmaintained" or "unsound".
	Informational string `json:"informational,omitempty"`
	// Malware is set for advisories that report a malicious package (OSV
	// MAL- records) rather than a flaw.
	Malware bool   `json:"malware,omitempty"`
	URL     string `json:"url"`
	// Ranges are the affected version ranges for this package, used to pick
	// the right fix. They are left out of JSON reports.
	Ranges []Range `json:"-"`
}

// Range is one affected range as OSV records it: events such as
// {"introduced": "1.0.0"} and {"fixed": "1.2.3"}, in their listed order.
type Range struct {
	// Type is SEMVER, ECOSYSTEM or GIT.
	Type   string
	Events []Event
}

// Event is one range event. Kind is introduced, fixed, last_affected or limit.
type Event struct {
	Kind    string
	Version string
}

// Client talks to the OSV API.
type Client struct {
	BaseURL string
	HTTP    *httpx.Client
	// Concurrency limits parallel vulnerability detail requests.
	Concurrency int

	mu    sync.Mutex
	cache map[string]*record
}

// NewClient returns a client for the given API base URL.
func NewClient(baseURL string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), HTTP: httpx.New(), Concurrency: 8, cache: map[string]*record{}}
}

// record is the subset of the OSV schema depdelta reads.
type record struct {
	ID               string   `json:"id"`
	Aliases          []string `json:"aliases"`
	Summary          string   `json:"summary"`
	Details          string   `json:"details"`
	Withdrawn        string   `json:"withdrawn"`
	Severity         []score  `json:"severity"`
	DatabaseSpecific struct {
		Severity any `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Severity []score `json:"severity"`
		Ranges   []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Severity any `json:"severity"`
		} `json:"ecosystem_specific"`
		DatabaseSpecific struct {
			Severity      any    `json:"severity"`
			Informational string `json:"informational"`
		} `json:"database_specific"`
	} `json:"affected"`
}

type score struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type query struct {
	Package   queryPackage `json:"package"`
	Version   string       `json:"version"`
	PageToken string       `json:"page_token,omitempty"`
}

type queryPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type batchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

const batchSize = 1000

// Query returns, for each package, the vulnerabilities affecting it. Results
// are keyed by Key(pkg). Aliased records (for example a GHSA and a GO-
// advisory for the same flaw) are merged into one entry.
func (c *Client) Query(ctx context.Context, pkgs []lockfile.Package) (map[string][]Vuln, error) {
	ids, err := c.queryIDs(ctx, pkgs)
	if err != nil {
		return nil, err
	}
	var all []string
	seen := map[string]bool{}
	for _, list := range ids {
		for _, id := range list {
			if !seen[id] {
				seen[id] = true
				all = append(all, id)
			}
		}
	}
	if err := c.fetchAll(ctx, all); err != nil {
		return nil, err
	}
	out := make(map[string][]Vuln, len(pkgs))
	for i, p := range pkgs {
		var recs []*record
		for _, id := range ids[i] {
			if r := c.cached(id); r != nil && r.Withdrawn == "" {
				recs = append(recs, r)
			}
		}
		if len(recs) > 0 {
			out[Key(p)] = merge(recs, p)
		}
	}
	return out, nil
}

// Key identifies a package version in Query results.
func Key(p lockfile.Package) string {
	return string(p.Ecosystem) + "|" + p.Name + "|" + p.Version
}

func (c *Client) queryIDs(ctx context.Context, pkgs []lockfile.Package) ([][]string, error) {
	ids := make([][]string, len(pkgs))
	type pending struct {
		index int
		q     query
	}
	var todo []pending
	for i, p := range pkgs {
		todo = append(todo, pending{i, query{Package: queryPackage{Name: p.Name, Ecosystem: string(p.Ecosystem)}, Version: p.Version}})
	}
	for len(todo) > 0 {
		n := min(batchSize, len(todo))
		chunk := todo[:n]
		todo = todo[n:]
		body := struct {
			Queries []query `json:"queries"`
		}{}
		for _, p := range chunk {
			body.Queries = append(body.Queries, p.q)
		}
		var resp batchResponse
		if err := c.HTTP.Do(ctx, "POST", c.BaseURL+"/v1/querybatch", body, &resp); err != nil {
			return nil, fmt.Errorf("querying OSV: %w", err)
		}
		if len(resp.Results) != len(chunk) {
			return nil, fmt.Errorf("querying OSV: got %d results for %d queries", len(resp.Results), len(chunk))
		}
		for j, r := range resp.Results {
			p := chunk[j]
			for _, v := range r.Vulns {
				ids[p.index] = append(ids[p.index], v.ID)
			}
			if r.NextPageToken != "" {
				p.q.PageToken = r.NextPageToken
				todo = append(todo, p)
			}
		}
	}
	return ids, nil
}

func (c *Client) cached(id string) *record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cache[id]
}

func (c *Client) fetchAll(ctx context.Context, ids []string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sem := make(chan struct{}, max(1, c.Concurrency))
	var wg sync.WaitGroup
	var once sync.Once
	var firstErr error
	for _, id := range ids {
		if c.cached(id) != nil {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			var r record
			err := c.HTTP.Do(ctx, "GET", c.BaseURL+"/v1/vulns/"+url.PathEscape(id), nil, &r)
			if errors.Is(err, httpx.ErrNotFound) {
				return // withdrawn between the query and the lookup
			}
			if err != nil {
				once.Do(func() { firstErr = fmt.Errorf("fetching %s from OSV: %w", id, err); cancel() })
				return
			}
			c.mu.Lock()
			c.cache[id] = &r
			c.mu.Unlock()
		}(id)
	}
	wg.Wait()
	return firstErr
}

// merge groups records that alias each other and builds one Vuln per group.
func merge(recs []*record, p lockfile.Package) []Vuln {
	// Union-find over IDs and aliases.
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if parent[x] == "" || parent[x] == x {
			parent[x] = x
			return x
		}
		parent[x] = find(parent[x])
		return parent[x]
	}
	union := func(a, b string) { parent[find(a)] = find(b) }
	for _, r := range recs {
		for _, a := range r.Aliases {
			union(a, r.ID)
		}
		find(r.ID)
	}
	groups := map[string][]*record{}
	for _, r := range recs {
		root := find(r.ID)
		groups[root] = append(groups[root], r)
	}
	var out []Vuln
	for _, g := range groups {
		out = append(out, build(g, p))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// preferred orders ID prefixes for display: GitHub advisories have the best
// summaries and severities, then ecosystem databases, then CVEs.
func idRank(id string) int {
	for i, prefix := range []string{"GHSA-", "GO-", "PYSEC-", "RUSTSEC-", "MAL-", "CVE-"} {
		if strings.HasPrefix(id, prefix) {
			return i
		}
	}
	return 99
}

func build(group []*record, p lockfile.Package) Vuln {
	sort.Slice(group, func(i, j int) bool {
		if a, b := idRank(group[i].ID), idRank(group[j].ID); a != b {
			return a < b
		}
		return group[i].ID < group[j].ID
	})
	v := Vuln{ID: group[0].ID}
	var label Severity
	malicious := false
	informational := ""
	advisory := false // at least one record is a real vulnerability
	aliases := map[string]bool{}
	fixed := map[string]bool{}
	for _, r := range group {
		if v.Summary == "" {
			v.Summary = strings.TrimSpace(r.Summary)
		}
		aliases[r.ID] = true
		for _, a := range r.Aliases {
			aliases[a] = true
		}
		lbl, sc := severityOf(r, p)
		if lbl > label {
			label = lbl
		}
		if sc > v.Score {
			v.Score = sc
		}
		if strings.HasPrefix(r.ID, "MAL-") {
			malicious = true
		}
		recInfo := ""
		for _, a := range r.Affected {
			if !lockfile.SameName(p.Ecosystem, a.Package.Name, p.Name) || !sameEcosystem(a.Package.Ecosystem, p.Ecosystem) {
				continue
			}
			if a.DatabaseSpecific.Informational != "" {
				recInfo = a.DatabaseSpecific.Informational
			}
			for _, rg := range a.Ranges {
				out := Range{Type: rg.Type}
				for _, e := range rg.Events {
					// GIT ranges fix in a commit, not a version.
					if f := e["fixed"]; f != "" && rg.Type != "GIT" {
						fixed[f] = true
					}
					for _, kind := range []string{"introduced", "fixed", "last_affected", "limit"} {
						if ver, ok := e[kind]; ok {
							out.Events = append(out.Events, Event{Kind: kind, Version: ver})
						}
					}
				}
				v.Ranges = append(v.Ranges, out)
			}
		}
		if recInfo != "" {
			informational = recInfo
		} else {
			advisory = true
		}
	}
	if v.Summary == "" {
		for _, r := range group {
			if d := firstLine(r.Details); d != "" {
				v.Summary = d
				break
			}
		}
	}
	// A label curated by an advisory database wins over a computed score.
	v.Severity = label
	if v.Severity == Unknown {
		v.Severity = fromScore(v.Score)
	}
	// A notice (unmaintained, unsound) with no real advisory behind it is
	// shown, but ranked low so that it does not trip severity gates.
	if !advisory && informational != "" {
		v.Informational = informational
		if label == Unknown {
			v.Severity = Low
		}
	}
	if malicious {
		v.Severity = Critical
		v.Malware = true
	}
	delete(aliases, v.ID)
	for a := range aliases {
		v.Aliases = append(v.Aliases, a)
	}
	sort.Strings(v.Aliases)
	for f := range fixed {
		v.Fixed = append(v.Fixed, f)
	}
	sort.Strings(v.Fixed)
	v.URL = "https://osv.dev/vulnerability/" + v.ID
	return v
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if len(s) > 160 {
		s = strings.TrimSpace(s[:157]) + "..."
	}
	return s
}

// sameEcosystem matches "PyPI" against "PyPI" and also tolerates suffixed
// ecosystems such as "npm:..." that some databases use.
func sameEcosystem(recEco string, eco lockfile.Ecosystem) bool {
	base, _, _ := strings.Cut(recEco, ":")
	return base == string(eco)
}

// severityOf returns the highest severity label and CVSS v3 score a record
// gives for the package.
func severityOf(r *record, p lockfile.Package) (Severity, float64) {
	var best Severity
	var bestScore float64
	consider := func(raw any) {
		if s, ok := raw.(string); ok {
			if sev, ok := ParseSeverity(s); ok && sev > best {
				best = sev
			}
		}
	}
	scores := func(list []score) {
		for _, s := range list {
			if !strings.HasPrefix(s.Type, "CVSS_V3") {
				continue
			}
			if sc, ok := cvss3Score(s.Score); ok && sc > bestScore {
				bestScore = sc
			}
		}
	}
	consider(r.DatabaseSpecific.Severity)
	scores(r.Severity)
	for _, a := range r.Affected {
		if lockfile.SameName(p.Ecosystem, a.Package.Name, p.Name) && sameEcosystem(a.Package.Ecosystem, p.Ecosystem) {
			consider(a.EcosystemSpecific.Severity)
			consider(a.DatabaseSpecific.Severity)
			scores(a.Severity)
		}
	}
	return best, bestScore
}

func fromScore(s float64) Severity {
	switch {
	case s >= 9:
		return Critical
	case s >= 7:
		return High
	case s >= 4:
		return Moderate
	case s > 0:
		return Low
	}
	return Unknown
}
