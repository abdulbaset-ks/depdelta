# Build progress (temporary, removed before release)

- [x] Lockfile parsers + tests (npm v1/v3, yarn classic/berry, pnpm v5/v6/v9, requirements, Pipfile.lock, poetry, uv, go.mod, Cargo.lock)
- [x] diff engine + version ordering
- [x] OSV client (querybatch + vuln details, severity incl. CVSS v3 calc)
- [x] deps.dev client (license, publishedAt, deprecated)
- [x] analyze (introduced / resolved / remaining vulns, flags)
- [x] reports: text, markdown, json
- [x] CLI + git integration (--base/--head autodiscovery)
- [x] GitHub Action (action.yml), tested locally with stub gh
- [~] CI + release workflow written; verify CI run on GitHub
- [ ] README, LICENSE, CONTRIBUTING, SECURITY
- [ ] end-to-end verification against live APIs
- [ ] make repo public
