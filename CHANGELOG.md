# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## Unreleased

- New flag `source-changed`: a package kept its version, but the lockfile now
  downloads it from another registry or expects another digest. Such packages
  were not listed at all before. JSON has the details in `source_changes`.
- `non-registry` now also flags packages from a registry that is neither the
  ecosystem's public one, nor used in the old lockfile, nor in
  `sources: allow:`. This covers npm, Yarn, pnpm and Bun tarball URLs, uv
  indexes and archive URLs, Poetry and Pipenv sources, Cargo registries,
  Composer download hosts and index options in `requirements.txt`. **A new
  lockfile that uses a private registry is flagged once per registry**; add
  the host to `sources: allow:`. See "Registries and digests" in the README.
- JSON lockfiles: keys are matched by exact case, as the package managers do.
  A key such as `"Resolved"` could override `"resolved"`.
- `requirements.txt` is read by pip's rules: a comment line never continues,
  joined lines get no extra space, form feeds and other Unicode line breaks
  end a line, and long options may be abbreviated. Files with a byte order
  mark (UTF-8, UTF-16, UTF-32) are decoded. A declared encoding other than
  UTF-8 gives a warning.
- Yarn 2+ entries with `::__archiveUrl=` keep their version, and the URL is
  checked like any other.
- npm lockfiles (v1) with `"resolved": false` are read instead of rejected.
- Company registries that repeat the scope in the tarball name
  (`/@scope/name/-/@scope/name-1.0.0.tgz`) and the `/download/` layout of
  npmmirror count as registry URLs.
- `bun.lock`: the tarball URL of an entry is checked.
- `Pipfile.lock`: packages in custom categories are read.
- `pnpm-lock.yaml` (v9): an alias of a `file:` dependency no longer turns off
  the dev marker for the whole lockfile.

## 0.4.0 - 2026-12-14

- Dev dependencies: changes whose new versions are needed only for
  development are tagged `(dev)` in text and Markdown reports, `"dev": true`
  in JSON, and "dev dependency" in SARIF messages. The marker is read from
  npm (`"dev"`), pnpm (`dev`, or the v9 dependency graph), Pipfile.lock
  (`develop`), poetry.lock (category or groups), uv.lock (dev groups, through
  the dependency graph), Composer (`packages-dev`) and Bun (direct
  `devDependencies` no other package shares). When a lockfile does not say,
  the package counts as runtime.
- `--vulnerability-scope runtime` (config key `vulnerability-scope`, Action
  input `vulnerability-scope`) leaves vulnerabilities in dev-only changes out
  of the `fail-on` severity. They stay listed, marked "not counted toward the
  policy". Flags such as `malicious-code` and `install-script` still fail
  for dev dependencies. The default, `all`, is unchanged. Known-malware
  advisories (OSV `MAL-` records) always count, and JSON marks them with
  `"malware": true`.
- The JSON summary counts introduced vulnerabilities in dev dependencies as
  `dev_introduced_vulns`.
- Packages installed from a git repository, a download URL, a local archive
  or a folder outside the repository are now listed instead of skipped, in
  every lockfile format, with their source as the version (the commit, or
  else the URL or path). A change that adds or changes one gets the new flag
  `non-registry`, which `--fail-on`, `fail-on-flags` and SARIF (rule
  `non-registry`, level warning) understand. Such packages are never looked
  up by name in OSV, deps.dev, the registries or the typosquat list.
- npm, Yarn 1 and pnpm entries whose `resolved` URL is not a registry
  tarball of that package and version are reported as URL dependencies,
  even when the lockfile also records a version.
- Folders inside the repository (workspace members, local packages, `go.mod`
  replacements with a local folder, Composer path repositories) are the
  project's own code and are not reported.
- New `sources: allow:` section in `.depdelta.yml` for trusted hosts, paths
  under a host, and local paths. Allowed sources are still listed but not
  flagged.
- Credentials in source URLs (user names, passwords, token parameters) are
  removed before they reach a report. A URL that cannot be parsed loses its
  user name, password and query, or is shown as `<unparsable URL>` when its
  host cannot be found.
- A source whose path has `.` or `..` segments or an encoded slash (`%2F`,
  `%5C`) never matches a `sources: allow:` entry, and relative `file:` and
  `path:` entries do not match absolute paths.
- pnpm v5 and v6: a tarball URL dependency is reported as a URL dependency
  even when its URL has the registry layout on another host.
- Yarn 2+: `link:`, `portal:` and `file:` paths of nested workspaces are read
  relative to that workspace, so a folder elsewhere in the repository is no
  longer reported as outside it.
- Composer: a tagged package without a Packagist-style `notification-url`
  (from a `vcs`, `package` or `artifact` repository, such as a fork) is
  reported as non-registry. In lockfiles that record no `notification-url`
  at all, only downloads from hosts Packagist packages do not use count.
- A name added both from the registry and from elsewhere is still checked
  against the typosquat list.
- When a registry version is replaced by a git, URL or path source, its
  advisories are no longer reported as resolved.
- Composer plugins (`"type": "composer-plugin"`), which run code during
  `composer install`, get the `install-script` flag when added or when a
  package becomes one.
- An upgrade that adds a dependency that nothing in the package imports or
  mentions is suspicious, and malicious when the release changes no code
  besides the manifest or the dependency's name imitates a popular package
  (the technique of the 2026 axios and arrayref hijacks). Reports name the
  dependency. Type packages, plugins, presets, peer dependencies and
  well-known packages are left out. Naming the dependency in a descriptive
  `package.json` field (description, keywords, author, homepage and the
  like) does not count as a use. Python, and packages that load modules by
  computed name (`require(name)`, ``require(`x-${platform}`)``,
  `require('x-' + platform)`), never go beyond suspicious.
- `binding.gyp` is treated as install-time code: npm builds it with node-gyp
  even when the package has no install script. Command expansions (`<!(...)`,
  `<!@(...)`, and named forms such as `<!pymod_do_main(...)`) in it and in
  the package's other `.gyp` and `.gypi` files that run a script, a shell or
  a network command are install hooks, and the scripts they run are
  inspected as install-time code. On an upgrade, a new `binding.gyp` or a
  new such command is suspicious; lookups like
  `node -p "require('node-addon-api').include"` or
  `pkg-config --cflags-only-I x | sed s/-I//g` are not. Dependencies used
  only from GYP files count as used.
- Code that writes VS Code tasks or settings, Claude Code settings or hooks
  (`.claude/`), Cursor rules or GitHub Actions workflows into a project is
  reported as persistence, as the 2026 npm worms did. Mentions without a write
  are not.
- crates.io `[build-dependencies]` and per-target dependencies count as
  dependencies.
- If the code inspector fails on a package, that package is left
  uninspected and the report says so; the run goes on.
- The evaluation harness can list every verdict (`DEPDELTA_EVAL_LIST=1`), to
  compare two versions of the rules.
- Markdown reports shorten long versions, sources, names and paths in table
  cells to 200 characters, so a package installed from a very long URL no
  longer makes the pull request comment too long to post. If a report is
  still too long with the fewest rows, it is cut short with a note to run
  depdelta with `--format json` or `--format text` for the full report.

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
