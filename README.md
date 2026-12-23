# depdelta

[![CI](https://github.com/abdulbaset-ks/depdelta/actions/workflows/ci.yml/badge.svg)](https://github.com/abdulbaset-ks/depdelta/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/abdulbaset-ks/depdelta.svg)](https://pkg.go.dev/github.com/abdulbaset-ks/depdelta)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**See what a dependency change really brings in.**

A one-line version bump in `package.json` can rewrite hundreds of lines of
`package-lock.json`. Nobody reads that diff. depdelta reads it for you and
answers the questions a reviewer should ask:

- **Does this add a known vulnerability?** And does it fix any?
- **Does the new code act like malware?** depdelta downloads each new version
  and inspects its code: install scripts that send out secrets, hidden or
  encoded payloads, background processes. On real malware it flags about 8 in
  10 samples, while flagging under 1 in 100 popular npm packages
  ([how this was measured](docs/detection.md)).
- **Is the name a lookalike** of a popular package (`yarsg` for `yargs`)?
- **Was it published differently?** For example without the build provenance
  the previous version had, a common sign of a stolen publishing token.
- **Does a new package run code at install time?** (npm install scripts,
  Composer plugins)
- **Does it come from outside the registry?** A git repository, a download
  URL or a folder outside the repository skips every registry check, so
  depdelta lists it, with its source and host.
- **Was this version published a few hours ago?** Most malicious releases are caught within days.
- **Did the license change?** Is the version deprecated? Is it a major bump?

It works on your machine, in CI, and as a GitHub Action that comments on pull requests.

<p align="center">
  <img src="docs/images/pr-comment.png" width="720" alt="depdelta's pull request comment: a new package adds a high-severity vulnerability, with the upgrade command that fixes it, and a package installed from git instead of the registry">
</p>

```console
$ depdelta --base main
web/yarn.lock (npm): 3 added, 2 upgraded, 1 removed
  ↑ @babel/code-frame 7.12.13 → 7.22.13  MIT
  ↑ lodash 4.17.20 → 4.17.21             MIT
      still affected by 2 known vulnerabilities already present before (use --verbose)
      resolves GHSA-35jh-r3h4-6jhm, GHSA-29mw-wpgm-hmr9
  + lru-cache 6.0.0                      ISC
  - minimist 1.2.5
      resolves GHSA-xvch-5gv4-984h
  + semver 7.5.1                         ISC
      HIGH GHSA-c2qf-rxjj-qqgw semver vulnerable to Regular Expression Denial of Service (fixed in 7.5.2)
  + yallist 4.0.0                        ISC

Summary: 6 changes in 1 file (3 added, 2 upgraded, 1 removed)
  vulnerabilities: 1 introduced (1 high), 3 resolved
```

## Supported lockfiles

| Ecosystem | Files |
|---|---|
| npm | `package-lock.json` (v1, v2, v3), `npm-shrinkwrap.json`, `yarn.lock` (Yarn 1 and Yarn 2+), `pnpm-lock.yaml` (v5, v6, v9, and pnpm 11+ files with two documents) |
| Python | `requirements*.txt` and `requirements/*.txt` (exact `==` pins), `Pipfile.lock`, `poetry.lock`, `uv.lock` |
| Go | `go.mod` (with `replace` directives) |
| Rust | `Cargo.lock` |
| Ruby | `Gemfile.lock`, `gems.locked` |
| PHP | `composer.lock` |
| .NET | `packages.lock.json` (NuGet) |
| Java | `gradle.lockfile`, `buildscript-gradle.lockfile` (Gradle) |
| JavaScript | `bun.lock` (Bun's text lockfile; packages are npm packages) |

## Install

With Go 1.26 or newer:

```sh
go install github.com/abdulbaset-ks/depdelta/cmd/depdelta@latest
```

Or download a prebuilt binary for Linux, macOS or Windows from the
[releases page](https://github.com/abdulbaset-ks/depdelta/releases), or build
from a clone with `go build ./cmd/depdelta`.

Each release has a `checksums.txt` with the SHA-256 of every archive. From
v0.3.0, each archive and `checksums.txt` also has a signed build provenance
attestation. To check a download:

```sh
sha256sum --ignore-missing -c checksums.txt
gh attestation verify depdelta_<version>_linux_amd64.tar.gz --repo abdulbaset-ks/depdelta
```

See [docs/verify.md](docs/verify.md) for macOS, Windows and stricter checks.

## Usage

```sh
# What did my uncommitted changes do? (compares with HEAD)
depdelta

# Everything a branch changes, compared with where it split from main
depdelta --base main

# Only one lockfile
depdelta --base origin/main services/api/poetry.lock

# Two files, or a file at any git revision
depdelta old/package-lock.json package-lock.json
depdelta HEAD~3:Cargo.lock Cargo.lock

# Fail CI on high or critical vulnerabilities, or new install scripts
depdelta --base origin/main --fail-on high,malicious-code

# Markdown for a pull request, JSON for scripts
depdelta --base main --format markdown --output report.md
depdelta --base main --format json | jq '.summary'
```

With `--base`, depdelta compares against the **merge base**, like
`git diff main...`, so changes that landed on `main` after your branch split
off are not shown in reverse. Lockfiles under `node_modules/`, `vendor/` and
`.venv/` are ignored. When a change switches package managers in a folder (for
example deletes `yarn.lock` and adds `pnpm-lock.yaml`, or replaces
`requirements.txt` with `uv.lock`), depdelta compares the old lockfile with the
new one, so you see what really changed instead of everything removed and
re-added. The same goes for a lockfile that was moved or renamed: a new one is
compared with a deleted one of the same type when at least half of their
packages are the same at the same version. The report names the old file, and
every package that was not in it still counts as new.

Two files can also come from a pipe:
`depdelta <(git show main:package-lock.json) package-lock.json`.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `--base REF` | `HEAD` | Revision to compare against. |
| `--head REF` | work tree | Revision with the changes. |
| `-f`, `--format` | `text` | `text`, `markdown`, `json` or `sarif`. |
| `-o`, `--output FILE` | stdout | Write the report to a file. |
| `--sarif FILE` | | Also write a SARIF report for GitHub Code Scanning. |
| `--fail-on LIST` | `none` | Exit with status 1 on a severity and/or flags (see below). Overrides the config file. |
| `--vulnerability-scope SCOPE` | `all` | `runtime` leaves vulnerabilities in dev-only dependencies out of the `--fail-on` severity; flags still count for them. Overrides the config file. See [dev dependencies](#dev-dependencies). |
| `--config FILE` | `.depdelta.yml` | Read the config from this file (default: `.depdelta.yml` in the repository root, if present). |
| `--min-age AGE` | `7d` | Flag versions published more recently than this (`72h`, `14d`; `0` disables). |
| `--offline` | | No network: list changes only. |
| `--no-metadata` | | Skip license, age and deprecation checks (deps.dev). |
| `--no-inspect` | | Skip downloading and inspecting the code of new versions. |
| `--verbose` | | Also list vulnerabilities that were already present. |
| `--type NAME` | | Lockfile type when the file name does not say (e.g. `--type requirements.txt`). |
| `--color` | `auto` | `auto`, `always` or `never`. `NO_COLOR` is respected. |

### Failing a build

`--fail-on` takes a comma-separated list of **at most one severity** and any
number of **flags**:

- `any`, `low`, `moderate`, `high`, `critical`: fail on a vulnerability this
  change *introduces* at or above that severity. Vulnerabilities whose severity
  is unknown also fail, because unknown is not the same as harmless.
- `malicious-code`: the new code combines behaviors seen in malware and
  rarely in real packages. Recommended in CI.
- `suspicious-code`: the new code does something risky worth a human look
  (about 3% of legitimate new packages, more for PyPI).
- `not-inspected`: the code of a new version could not be inspected, or not
  all of it, so nothing says it is clean. The report gives the reason, for
  example an archive that is too large, damaged or not in the registry. So
  does an entry that depdelta cannot make sense of, such as a requirement
  without an exact version, when it is new or changed.
  `malicious-code` and `suspicious-code` fail on it too, except for a version
  the registry does not know (HTTP 404), such as a private package. Name
  `not-inspected` to fail on those as well. Excuse a package you reviewed
  yourself with an `ignore` entry in the [config file](#repository-config).
- `typosquat`: a new package's name imitates a popular package.
- `provenance-lost`: the previous version had npm provenance or trusted
  publishing and the new one does not.
- `non-registry`: the change adds or changes a package installed from a git
  repository, a URL, a local archive or a folder outside the repository.
  Nothing about such code is checked (no advisories, metadata or code
  inspection). Trusted sources can be allowed in the
  [config file](#repository-config). A package from a private registry that
  the lockfile did not use before gets the flag too; see
  [registries and digests](#registries-and-digests).
- `source-changed`: a package kept its version, but the lockfile now
  downloads it from another registry or expects another digest. Or a Packagist
  package, at any version, now comes from another repository.
- `new-publisher`: a different npm account published the new version.
- `install-script`: a new or updated package runs code at install time: an
  npm install script, or a Composer plugin.
- `recent`: a new version was published within `--min-age`. A public version
  that deps.dev does not know yet counts as recent, since it is most likely
  brand new. When the date is unknown for another reason, such as a private
  package, a note names the version and the build does not fail. If deps.dev
  answers with an error, this flag fails, since nothing was checked.
- `license-denied`: the license is not accepted by the `licenses` section of
  the [config file](#repository-config).
- `license-changed`, `deprecated`, `major`: as named.

Vulnerabilities that were already present before the change never fail the
build: depdelta judges the change, not your whole dependency tree. Use a full
scanner such as [osv-scanner](https://github.com/google/osv-scanner) for that.

A check that did not happen does not pass:

- A changed lockfile that cannot be parsed fails any `--fail-on` policy. If it
  is a test fixture, name the lockfiles to check instead.
- A flag whose data is turned off is an error (status 2): `recent`,
  `deprecated` and `license-changed` with `--no-metadata` or `--offline`,
  `recent` with `--min-age 0`, and the code inspection flags with
  `--no-inspect`.
- So is a named lockfile that exists on neither side, and an interrupted run.

Exit codes: `0` passed, `1` the `--fail-on` policy was violated, `2` error.

### Dev dependencies

Changes whose new versions the lockfile marks as needed only for development
are tagged `(dev)` in the report (`"dev": true` in JSON). With
`--vulnerability-scope runtime` (or `vulnerability-scope: runtime` in the
config file), their vulnerabilities still appear, marked "not counted toward
the policy", but do not fail the severity in `--fail-on`:

```sh
depdelta --base origin/main --fail-on high,malicious-code --vulnerability-scope runtime
```

Every flag still fails for dev dependencies: a malicious test tool runs on
developer machines and in CI just like a runtime package. Known-malware
advisories (OSV `MAL-` records) count toward the severity in dev
dependencies too.

Where the dev marker comes from:

| Lockfile | Dev-only when |
|---|---|
| `package-lock.json` | `"dev": true` (v1, v2, v3). `"devOptional"` counts as runtime: an optional runtime dependency needs it too. |
| `pnpm-lock.yaml` | `dev: true` (v5, v6); in v9, reachable only from `devDependencies` of the importers. |
| `Pipfile.lock` | only in the `develop` section. |
| `poetry.lock` | `category = "dev"`, or a `groups` list without `main`. |
| `uv.lock` | reachable only from the projects' dev dependency groups. |
| `composer.lock` | only in `packages-dev`. |
| `bun.lock` | a direct `devDependencies` entry that no other package depends on; transitive packages count as runtime. |
| others | never: Yarn, Cargo, Go, NuGet, Bundler, Gradle and `requirements.txt` do not record it. |

A package any runtime path needs is runtime. When depdelta cannot tell
(no marker, or a dependency graph it cannot follow to the end), it counts the
package as runtime, the safe side. The marker is read from the lockfile the
change itself edits, so only use the runtime scope where you review lockfile
changes, and keep flags such as `malicious-code` in `--fail-on`.

### Registries and digests

A lockfile also says where each package downloads from and what the download
must hash to, and a change to either can hide behind an unchanged version.
depdelta compares both:

- The same version with another digest is listed and flagged
  `source-changed`. Only values of the same algorithm are compared, and the
  strongest one both lockfiles have decides, so adding `sha512` next to
  `sha1`, or replacing one with the other, is not a change. Neither is a new
  wheel next to the old ones.
- The same version from another registry is listed and flagged
  `source-changed`.
- A Packagist package whose archive or repository is now under another
  owner or name on GitHub, GitLab, Bitbucket or Codeberg is flagged
  `source-changed`, also when its version changes: Packagist keeps no files of
  its own, so a fork looks like the package itself. Projects do move (about 1
  in 300 updates in our sample of lockfiles), so check who the new owner is.
- Any package from a registry that is neither the public one of its
  ecosystem, nor used somewhere in the old lockfile, is flagged
  `non-registry`, unless `sources: allow:` in the
  [config file](#repository-config) names its host. It is still checked, as
  the public package of the same name.

A project that installs everything through one private registry sees nothing
of this in its daily changes. Some cases would repeat for many packages and
are reported once per registry, with the number of other packages:

- **A new lockfile** has nothing to compare with, so each private registry in
  it is flagged once. Add the registry to `sources: allow:` in an earlier
  change to avoid that. The same goes for a switch to another package manager.
- **A move to a mirror**, when the digests show that the content is the same.
- **An index option in `requirements.txt`**, which is one line for all
  packages.
- **More than 10 new versions** from the same new registry.

A version whose digest changed is always reported on its own. When an `ignore`
entry covers the package that stands for the others, the next one that is not
ignored takes its place.

Registries are compared by host, or by the whole URL on hosts that many
owners share: `github.com`, `gitlab.com`, `bitbucket.org`, `codeberg.org`,
`pkgs.dev.azure.com`, `*.pkg.dev`, Cloudsmith, Gemfury, packagecloud, MyGet,
Anaconda's PyPI channels, Private Packagist, GitHub's RubyGems registry, and
buckets on `s3.amazonaws.com` and `storage.googleapis.com`. On any other host
with several owners, one owner's registry can be swapped for another's unseen.
`registry.npmjs.org`, `registry.yarnpkg.com` and `registry.npmmirror.com` all
count as the public npm registry. What each lockfile records:

| Lockfile | Registry | Digest |
|---|---|---|
| `package-lock.json`, Yarn 1 | tarball URL | yes |
| Yarn 2+, `pnpm-lock.yaml`, `bun.lock` | only tarball URLs that differ from the usual one | yes (Yarn 2+: between lockfiles with the same cache key) |
| `requirements.txt` | `--index-url`, `--extra-index-url` and `--find-links` in the same file | `--hash` |
| `Pipfile.lock`, `poetry.lock`, `Cargo.lock` | index URL | yes |
| `uv.lock` | index URL, and the host of each archive (with the owner on shared hosts) | yes |
| `composer.lock` | archive, mirror and repository URLs | the commit |
| `Gemfile.lock` | gem servers of the section | with a `CHECKSUMS` section |
| `packages.lock.json` | no | yes |
| `go.mod`, `gradle.lockfile` | no | no |

### Fixing vulnerabilities

For each vulnerable package, the report gives one upgrade: the smallest
version that removes the most of its vulnerabilities (introduced and already
present), what it does not fix, and the command that applies it with the
lockfile's own tool, for example:

```text
  + semver 7.5.1                         ISC
      HIGH GHSA-c2qf-rxjj-qqgw semver vulnerable to Regular Expression Denial of Service (fixed in 7.5.2)
      fix: upgrade to 7.5.2: npm install semver@7.5.2
```

Commands exist for npm, Yarn 1 and 2+, pnpm, Bun, pip, Pipenv, Poetry, uv,
Go, Cargo, Bundler, Composer, `dotnet` and Gradle. For a transitive
dependency the command updates it in place where the tool can, with a hint
(such as an `overrides` entry) when the packages that depend on it do not
allow the fix yet. When no fix exists the report says "no fixed version yet".

### Repository config

Put a `.depdelta.yml` (or `.depdelta.yaml`) in the repository root to keep the
policy with the code. Flags on the command line override it, and
`--config FILE` reads another file.

```yaml
fail-on: high
fail-on-flags: [malicious-code, typosquat, license-denied]
vulnerability-scope: runtime   # dev dependencies' vulnerabilities do not fail

licenses:
  allow: [MIT, ISC, Apache-2.0, BSD-2-Clause, BSD-3-Clause]
  deny: [AGPL-3.0-only]

sources:
  allow: [github.com/your-org, git.internal.example]

ignore:
  - id: GHSA-c2qf-rxjj-qqgw          # aliases such as the CVE id match too
    reason: only used by build scripts, never on user input
    expires: 2027-03-31
  - package: esbuild
    ecosystem: npm
    version: 0.19.0
    reason: its install script downloads the native binary; reviewed
```

- `licenses`: a new or updated package whose license is denied, or missing
  from a non-empty `allow` list, is flagged `license-denied`. SPDX
  expressions such as `MIT OR Apache-2.0` are understood.
- `sources`: git repositories, URLs, private registries and paths the project
  trusts, by host and optional path prefix. Packages from them are still
  listed, but not flagged `non-registry`, or `source-changed` for moving
  there. A changed digest is always flagged.
- `ignore`: every entry needs a `reason`. After its `expires` date an entry
  stops applying and the report says so. Ignored findings are always listed,
  with their reasons, in every report, so nothing is hidden silently.
- `vulnerability-scope: runtime` leaves vulnerabilities in dev-only
  dependencies out of `fail-on`; see [dev dependencies](#dev-dependencies).
- `--fail-on` on the command line (or the Action's `fail-on` input) replaces
  both `fail-on` and `fail-on-flags`. `--vulnerability-scope` replaces
  `vulnerability-scope` only.
- Unknown keys are errors that name the key and line.

With `--base`, as in the action, a pull request cannot excuse itself: rules
that loosen the check, such as a new `ignore` entry, count only after they are
merged, while stricter ones count at once. Put a new exception in its own pull
request and merge that first. Still protect the file with a `CODEOWNERS`
entry. Every key is described in [docs/config.md](docs/config.md).

## GitHub Action

```yaml
# .github/workflows/dependencies.yml
name: Dependency review
on: pull_request

permissions:
  contents: read
  pull-requests: write # to comment on the pull request

jobs:
  depdelta:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: abdulbaset-ks/depdelta@v0.4.0
        with:
          fail-on: high,malicious-code
```

The action compares the pull request with its base branch, posts the report as
a comment (and updates its own comment on every push), and adds it to the
job summary. If no lockfile changed, it stays quiet, unless the pull request
edits `.depdelta.yml` in a way the report warns about. A changed lockfile that
could not be read is reported.

| Input | Default | Meaning |
|---|---|---|
| `fail-on` | | Same as `--fail-on`. Empty uses `.depdelta.yml`, or else never fails. |
| `vulnerability-scope` | | Same as `--vulnerability-scope` (`all` or `runtime`). Empty uses `.depdelta.yml`, or else `all`. |
| `min-age` | `7d` | Same as `--min-age`. |
| `paths` | all changed | Lockfiles to check, separated by spaces or new lines. One that does not exist is an error. |
| `comment` | `true` | Comment on the pull request. |
| `base` / `head` | PR base / checkout | Revisions to compare. On `push` the base is the previous commit. |
| `args` | | Extra flags, e.g. `--no-metadata`. |
| `github-token` | `github.token` | Token for the comment. |
| `sarif` | | Also write a SARIF file (a path, or `true` for a temporary file) for Code Scanning. |

Outputs: `failed` (`"true"` when the policy was violated), `report` (path
of the Markdown report) and `sarif` (path of the SARIF file, when asked for).

### GitHub Code Scanning

From v0.3.0, depdelta can write SARIF 2.1.0, so new vulnerabilities and
supply-chain flags appear in the repository's Security tab:

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write # to upload SARIF

steps:
  - uses: actions/checkout@v7
  - id: depdelta
    uses: abdulbaset-ks/depdelta@v0.4.0
    with:
      fail-on: high,malicious-code
      sarif: "true"
  - uses: github/codeql-action/upload-sarif@v4
    if: ${{ !cancelled() && steps.depdelta.outputs.sarif != '' }}
    with:
      sarif_file: ${{ steps.depdelta.outputs.sarif }}
      category: depdelta
```

On the command line, use `--format sarif` or add `--sarif FILE` to any
report. Each advisory and each flag is a rule, with a severity from the CVSS
score. Alerts point at the lockfile and keep the same fingerprint across
pushes. See [docs/sarif.md](docs/sarif.md).

Notes:

- The action builds depdelta from source with the Go already installed on
  GitHub-hosted runners (Go downloads the toolchain it needs). It does not
  change the Go version used by the rest of your job.
- Pull requests from forks get a read-only token, so the comment cannot be
  posted; the report is still in the job summary.
- If you check out the pull request's head commit instead of the default
  merge commit, use `fetch-depth: 0` so the merge base can be found.

## How it works

1. Each lockfile is parsed into the exact package versions it installs, before
   and after the change.
2. Versions that appeared or disappeared are sent in batches to the
   [OSV.dev](https://osv.dev) API. Records for the same flaw (for example a
   `GHSA-` and a `GO-` ID) are merged. A vulnerability is **introduced** when
   it affects a new version but no version that was there before, and
   **resolved** when the reverse is true. Severity comes from the advisory
   database, or is computed from the CVSS v3 vector. Informational notices,
   such as RustSec's "unmaintained", are shown as low.
3. License, publish date and deprecation come from
   [deps.dev](https://deps.dev). Install scripts come from the npm lockfile
   itself.
4. For npm, PyPI and crates.io, each new version, and the version it replaces
   when that can make a difference, is downloaded from the registry and read
   without unpacking it to disk; nothing is installed or run. For PyPI that is
   the source archive and every wheel. Archives are checked against the
   registry's digest, except for large wheels, of which only the code is
   downloaded. Rules look for behaviors and,
   more importantly, combinations of them in one place (reading environment
   variables *and* sending data out from an install script). Behavior the
   previous version already had is not reported. An upgrade that adds a
   dependency nothing in the package uses (how the 2026 axios hijack ran its
   payload) or a new command in `binding.gyp` (which npm builds at install
   time even without an install script) is reported too. Names of new packages are
   compared with the most popular packages of their ecosystem. Details and
   measured accuracy: [docs/detection.md](docs/detection.md).

Only package names and versions are sent to these services, never your code.
`--offline` sends nothing.

## Limits

- Code inspection is pattern based. It catches common malware, not a careful
  targeted attack; a clean result is not a guarantee. Go modules are not
  inspected (Go runs no code at install time).
- Inspection covers up to 200 new package versions per run, archives up to
  256 MB and three minutes per version. What goes over is flagged
  `not-inspected`. When a PyPI release has so many wheels that reading them
  takes over a minute, the rest is left out, which a note in the report says.
- A lockfile that is a symbolic link, or not a regular file, is refused. A pipe
  or `/dev/stdin` given as one of two files is read.
- An entry that depdelta cannot make sense of is listed with the range or
  source it has, named in a warning, and flagged `not-inspected` when it is new
  or changed: a `requirements.txt` line without an exact `==` pin, an included
  file whose name does not look like requirements, an npm version that is a
  range, an unknown kind of source, a name with invisible characters. Pin your
  Python dependencies, for example with `pip-compile` or `uv pip compile`.
- A URL with a scheme depdelta does not know counts as outside the registry.
- The digests in a lockfile are compared with those of the lockfile before, not
  with what the registry publishes. A `uv.lock` in which a new version points
  to a file of another release of the same project is not noticed.
- The repository of a Packagist package is only compared with the one it had
  before. For a package that is new to the lockfile, depdelta does not know
  which repository is the right one.
- Gems from servers other than rubygems.org are checked as the rubygems.org
  gems of the same name, which may be wrong for private ones; a warning says
  so.
- A TOML lockfile (Poetry, uv, Cargo) nested over 1,000 levels deep cannot be
  read, and fails like any lockfile that cannot. There is no other limit on
  the size of a lockfile: a hostile one can make the run slow or use up its
  memory, which ends it with an error, not with a pass.
- Packages installed from git, URLs or local paths are listed and flagged
  `non-registry`, but their code is not downloaded or checked. Folders inside
  the repository (workspace members, Cargo path dependencies, local packages)
  are the project's own code and are not listed. Which folders are inside is
  judged from the lockfile's path in the repository; when two files outside
  git are compared, only folders under the lockfile's own folder count.
- An npm tarball on a company registry counts as a registry package when its
  URL has a registry layout (`/<name>/-/<name>-<version>.tgz`, also with the
  scope repeated in the file name, or `/download/` instead of `/-/`) and no
  `package.json` in the lockfile asked for a URL. On the public npm registry
  the URL must name exactly that package and version. A private registry is
  only flagged when it is [new to the lockfile](#registries-and-digests).
- Registries set outside the lockfile (`.npmrc`, `pip.conf`, a requirements
  file included with `-r`) are not seen.
- Install-script detection needs an npm v7+ `package-lock.json`, or a
  `composer.lock` (Composer plugins).
- Code inspection covers npm (including Bun), PyPI and crates.io. Ruby, PHP,
  .NET and Java packages are checked for vulnerabilities and metadata only.
- deps.dev has no data for Packagist, so PHP packages get no license or age
  checks.
- `go.mod` is the source for Go. The `go` and `toolchain` lines are not checked
  against standard library vulnerabilities.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
To report a security problem in depdelta itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
