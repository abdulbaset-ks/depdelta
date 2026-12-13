# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## 0.1.0 - 2026-12-13

First version.

- Lockfile parsers for npm (`package-lock.json` v1–v3, `npm-shrinkwrap.json`),
  Yarn 1 and 2+, pnpm (v5, v6, v9 and pnpm 11+), `requirements*.txt`, `Pipfile.lock`,
  `poetry.lock`, `uv.lock`, `go.mod` and `Cargo.lock`.
- Introduced, resolved and remaining vulnerabilities from OSV.dev, with alias
  merging and CVSS v3 scoring.
- Flags for install scripts, recent releases, license changes, deprecated
  versions and major bumps (deps.dev).
- Text, Markdown and JSON reports; `--fail-on` policies.
- git integration: `--base`/`--head` with merge-base comparison, `REV:PATH`,
  and lockfile migrations (for example `yarn.lock` to `pnpm-lock.yaml`).
- GitHub Action that comments on pull requests.
