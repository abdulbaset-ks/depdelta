# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## 0.5.0 - 2026-12-23

Security:

- **A pull request can no longer excuse itself through `.depdelta.yml`.** With
  `--base`, as in the action, `ignore`, `sources` and other settings that
  loosen the check come from the config at the base revision, so new ones
  count only after they are merged. Stricter settings still count at once. The
  report lists what is not in effect yet. **This can fail pull requests that
  passed before**, namely those that add an exception together with the
  dependency it is for. Runs without `--base`, and a `--config` file outside
  the repository, are unchanged. See
  [docs/config.md](docs/config.md#pull-requests-that-change-the-config).
- Errors about a config that is a symbolic link no longer quote it.
- A script with a NUL byte near its start was taken for a binary file and not
  inspected, although Node.js, Bun, dash and Python (`.pth` files) run some of
  those. Code in UTF-16 is inspected too.
- New flag `not-inspected`: a new version whose code could not be inspected,
  or not all of it, no longer looks like a clean one. Every report names the
  package and the reason: an archive that is too large, damaged, missing or
  failed its digest check, a `package.json` that does not parse, code over
  the size limits, a package that takes over three minutes, a failure of the
  inspector, or more than 200 new versions in one change. `--fail-on
  malicious-code` and `suspicious-code` fail on it. **This can fail builds
  that passed before**, for example when the registry refuses a download.
  The one exception is a version the registry does not know (HTTP 404),
  which is normal for a private package: it is named in the report, but only
  `--fail-on not-inspected` fails on it. Large files that are not code do not
  count.
- Archives are inspected while they download instead of being held in memory,
  up to 256 MB (was 64 MB), which covers npm packages that ship a program for
  one platform. Findings are only used after the digest check. A zip archive
  over 32 MB goes to a temporary file, which is deleted after reading.
- Code files are inspected up to 16 MB (was 2 MB), and up to 128 MB of code
  per package.
- Every new version a change adds is inspected, not only the newest, each
  against the closest version it replaces. The same goes for the publish
  date, license and deprecation checks. With several new versions, JSON lists
  each under `versions`, and notes name the version they are about.
- PyPI wheels are inspected next to the source archive, all of them. A
  release for which that takes over two minutes is `not-inspected`. Of a large wheel only the code is downloaded.
- Code in folders named like tests, examples or scripts is inspected when the
  package uses it: when ordinary code imports it, or when it is the main file,
  an export or a command. Commands without a file extension are inspected too.
- A Rust build script counts as code that runs at install time whatever
  `Cargo.toml` calls it.
- Payloads can no longer hide from the inspection behind a second top-level
  folder in an npm archive, tar entries of an unusual type, zip entries with
  unsupported compression or marked as links, a byte order mark or an
  unexpected field type in `package.json`, or characters whose lower case has
  another length.
- Crafted archives that npm or pip unpack to other files than depdelta read are
  now read the same way or reported as `not-inspected`. File names in an
  archive can no longer use up the memory.
- Install hooks are followed in more spellings (`node scripts/setup`,
  `npm run setup`, `cd scripts && node setup.js`), and so are the `action`
  lists of a `binding.gyp`. Code behind a closed comment, a harmless match
  before the real one, or lookalike letters is found.
- Lockfiles that are symbolic links or not regular files are refused, in the
  work tree, in commits and on the command line. A pipe or standard input given
  as one of two files is still read. Errors about a lockfile no longer quote
  its content.
- Control characters from lockfiles and packages are replaced in text and
  Markdown reports and in log lines, along with text GitHub Actions would
  read as a command.
- The GitHub Action only updates a comment written by its own account, and
  rejects revisions that start with `-` or hold control characters.
- Several scans took time that grew with the square of the file size.

Speed:

- Three of our four test projects finish 1.2 to 2.5 times faster than with
  0.4.0, downloads included, although more is inspected. Decompression and the
  search for keywords are faster, the version a new one replaces is only
  downloaded when it can make a difference, and of a large wheel only the code
  is downloaded.
- **Some runs take longer than before**, since files are inspected that 0.4.0
  left out: 24 instead of 16 seconds for a change with 22 programs of 60 to
  170 MB from npm, and 42 instead of 29 for 200 new PyPI packages, of which
  every wheel is read.

Checks that did not happen no longer pass (**this can fail builds that passed
before**):

- A changed lockfile that cannot be parsed fails any `--fail-on` policy. The
  report names it instead of saying "No lockfile changes found", so the action
  comments, and JSON lists it under `unread_lockfiles`.
- `recent`: a public version that deps.dev does not know yet is flagged, since
  it is most likely brand new. For PyPI the upload date is used when deps.dev
  has none. Any other version without a date is named in a note. When deps.dev
  answers with an error, `--fail-on recent` fails.
- `--fail-on` with `recent`, `deprecated` or `license-changed` is an error with
  `--no-metadata` or `--offline`, as is `recent` with `--min-age 0`: they could
  never fail.
- A lockfile named on the command line, or in the action's `paths`, that exists
  neither in the base revision nor in the work tree is an error.
- An interrupted run exits with status 2 instead of printing a report.
- Lockfile entries that depdelta cannot make sense of were skipped with a
  warning, or without one. They are now listed, and flagged `not-inspected`
  when they are new or changed, or `non-registry` when it is clear that they
  lead out of the registry. The most common ones are `requirements.txt` lines
  without an exact `==` pin; others are `Pipfile.lock` packages without a
  version, included requirements files depdelta would not find itself, unknown
  kinds of sources, Yarn `exec:` packages, npm versions that are ranges, and
  names with invisible characters. An unchanged entry never fails a run.
- Gems from servers other than rubygems.org are checked like packages from
  other private registries instead of being skipped, and Yarn 2+ packages with
  a patch (`patch:`) are checked as the package they patch.
- URLs are read the way package managers read them. One with its scheme in
  upper case, without slashes after `https:` or with a line break in it was
  taken for a folder in the repository and left out, and so was a GitHub
  shorthand (`user/repo`) in `package-lock.json`. A URL with an unknown scheme
  is `non-registry`.
- The action also comments on a pull request that changes no lockfile when it
  edits `.depdelta.yml` in a way the report warns about.

Fixed:

- A lockfile that was moved or renamed is compared with its old version, so
  packages and vulnerabilities that were already there are not reported as new.
- A change that repairs a broken lockfile shows its packages as added instead
  of skipping the file, or failing when it was named.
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
- `--fail-on malicious-code` and `suspicious-code` fail on a package flagged
  `non-registry` or `source-changed`, since depdelta inspects the public
  registry's copy and not the one that would be installed. **This can fail
  builds that passed before**, for example with a new git dependency; add
  sources you trust to `sources: allow:`.
- JSON and TOML lockfiles: keys are matched by exact case, as the package
  managers do. A key such as `"Resolved"` could override `"resolved"`.
- Yarn 1 lockfiles are read by Yarn's own rules: quoted property names,
  optional colons, several properties on a line, and the last of equal keys.
  A file that mixes entries of Yarn 1 and Yarn 2+ is an error.
- `composer.lock`: a mirror of a package counts as a place it downloads from,
  and a package that moves to another repository is flagged `source-changed`,
  whether or not its version changes.
- `uv.lock`: of several kinds of source in one entry, the one uv uses counts. A
  wheel named after another project is `non-registry`, and so is an archive of
  another owner on a host many share.
- `pnpm-lock.yaml`: the downloads of a runtime (`node@runtime:`) are listed, a
  tarball path without a scheme is resolved against the registry, the key
  decides which package an entry is, and all documents of the file are read.
- More hosts count as shared by many owners, where registries are compared by
  their whole URL: Codeberg, Gemfury, packagecloud, MyGet, Anaconda, Private
  Packagist, GitHub's RubyGems registry, and S3 and Google Cloud buckets.
- One `ignore` entry could silence a new registry for every package that moved
  to it. It covers its own package only.
- An `ignore` entry with a `version` also covers `source-changed` for that
  version.
- A report is not written through a linked folder that leads out of the
  directory depdelta runs in.
- A deeply nested TOML lockfile no longer ends the program.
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
