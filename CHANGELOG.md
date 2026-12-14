# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## Unreleased

- An upgrade that adds a dependency that nothing in the package imports or
  mentions is suspicious, and malicious when the release changes no code
  besides the manifest or the dependency's name imitates a popular package
  (the technique of the 2026 axios and arrayref hijacks). Reports name the
  dependency. Type packages, plugins, presets, peer dependencies and
  well-known packages are left out; Python and code that loads modules by
  computed name never go beyond suspicious.
- `binding.gyp` is treated as install-time code: npm builds it with node-gyp
  even when the package has no install script. Command expansions (`<!(...)`)
  that run a script, a shell or a network command are install hooks, and the
  scripts they run are inspected as install-time code. On an upgrade, a new
  `binding.gyp` or a new such command is suspicious; lookups like
  `node -p "require('node-addon-api').include"` are not.
- Code that writes VS Code tasks or settings, Claude Code settings or hooks
  (`.claude/`), Cursor rules or GitHub Actions workflows into a project is
  reported as persistence, as the 2026 npm worms did. Mentions without a write
  are not.
- crates.io `[build-dependencies]` and per-target dependencies count as
  dependencies.
- The evaluation harness can list every verdict (`DEPDELTA_EVAL_LIST=1`), to
  compare two versions of the rules.

## 0.3.0 - 2026-12-14

- Upgrades are judged file by file, so code injected into a trusted package
  is reported even when the package already had the same behavior elsewhere.
- A patch release that adds a dependency that is not a well-known package is
  suspicious.
- New detections: reverse shells, code fetched from the network and run,
  payloads loaded with `Module._compile`, droppers, XOR-decrypted payloads,
  strings hidden as number lists, recon commands, aliased `subprocess`
  imports, files started by install scripts, cryptocurrency miners, and
  Python processes detached with `preexec_fn=os.setsid`.
- The Python code that runs on import is found from `top_level.txt` or the
  package name.
- More test folder names are skipped (`system_test`, `e2e`, `fuzz`, ...).
- Repository config file `.depdelta.yml` (or `--config FILE`) with `fail-on`,
  `fail-on-flags`, license `allow`/`deny` lists (new `license-denied` flag) and
  `ignore` entries for vulnerabilities or packages. Every entry needs a reason
  and may expire. Ignored findings stay listed in every report, and
  command-line flags override the file. See [docs/config.md](docs/config.md).
- **Action:** the `fail-on` input now defaults to empty so the config file
  applies; with no config file the action still never fails, as before.
- Fix suggestions: one upgrade per vulnerable package, the smallest version
  that removes the most of its vulnerabilities, and the command that applies
  it with the lockfile's tool (npm, Yarn, pnpm, Bun, pip,
  Pipenv, Poetry, uv, Go, Cargo, Bundler, Composer, dotnet, Gradle), with
  hints for transitive dependencies. JSON gains `remedy` fields on each
  vulnerability and on each package.
  "no fix available" now reads "no fixed version yet".
- SARIF 2.1.0 output for GitHub Code Scanning: `--format sarif`, or
  `--sarif FILE` next to another report, and a `sarif` input and output on the
  action. See [docs/sarif.md](docs/sarif.md).
- New lockfiles: `Gemfile.lock`/`gems.locked` (RubyGems), `composer.lock`
  (Packagist), `packages.lock.json` (NuGet), `bun.lock` (npm, inspected like
  npm) and `gradle.lockfile` (Maven).
- Releases come with signed build provenance attestations for every archive
  and for `checksums.txt`; workflow actions are pinned to commit SHAs. See [docs/verify.md](docs/verify.md).
- Fixed versions from OSV `GIT` ranges (commit hashes) are no longer shown.
- Reports put a "policy changed" warning first when the change edits
  `.depdelta.yml`; JSON has it as `config_changes`.
- `--fail-on license-denied` without a `licenses` section is an error
  instead of a gate that can never fail.
- Go pseudo-versions sort before the release they precede.
- pnpm and Yarn Berry mark a package direct only in the version (and real
  name, for aliases) the project depends on.

## 0.2.0 - 2026-12-13

- Code inspection: new npm, PyPI and crates.io versions are downloaded,
  verified against the registry digest and scanned in memory for malware
  behavior. Only behavior the previous version did not have is reported.
  New flags `malicious-code` and `suspicious-code`, with file and line evidence.
- `typosquat` flag for new packages whose names imitate popular packages
  (embedded lists of the top npm, PyPI and crates.io packages).
- `provenance-lost` and `new-publisher` flags from npm publishing metadata.
- `--no-inspect`, and `--npm-registry`, `--pypi-registry`, `--crates-registry`
  for mirrors.
- Lockfiles found automatically that fail to parse (for example broken test
  fixtures) are skipped with a note instead of stopping the run.
- Text from packages is cleaned of control characters before display.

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
