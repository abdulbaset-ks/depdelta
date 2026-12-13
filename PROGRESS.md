# Build progress (temporary, removed before release)

- [x] Lockfile parsers + tests (incl. pnpm 11+ multi-document, requirements/ dirs)
- [x] diff engine, OSV client (CVSS cross-checked vs python cvss on 2000 vectors), deps.dev client
- [x] analyze (introduced/resolved/remaining, flags, informational advisories), fail-on policy
- [x] reports: text, markdown (escaping, size cap), json
- [x] CLI + git (--base/--head merge-base, REV:PATH, lockfile migration pairing)
- [x] GitHub Action (tested locally with stub gh; CI self-test passes on GitHub)
- [x] CI green on linux/mac/windows; release workflow (tag-triggered, NOT run)
- [x] README, LICENSE, CONTRIBUTING, SECURITY, CHANGELOG, dependabot
- [x] fuzzing (no crashes; earlier "stall" was fuzzer minimization)
- [x] real-world runs: cli/cli, ripgrep, flask, poetry, ruff, vite, excalidraw
- [ ] final CI run, remove PROGRESS.md, set repo topics, make repo public
