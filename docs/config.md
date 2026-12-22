# Repository config: `.depdelta.yml`

A config file keeps a project's depdelta policy in the repository, next to
the code it protects, so every run (on a laptop, in CI, in the GitHub Action)
applies the same rules.

depdelta reads `.depdelta.yml` (or `.depdelta.yaml`) from the root of the git
repository, or from the current directory when it is not run inside one.
`--config FILE` reads another file instead. Having both `.depdelta.yml` and
`.depdelta.yaml` is an error, so one is never ignored by accident.

## Example

```yaml
# .depdelta.yml
fail-on: high
fail-on-flags: [malicious-code, typosquat, license-denied]
vulnerability-scope: runtime

licenses:
  allow: [MIT, ISC, Apache-2.0, BSD-2-Clause, BSD-3-Clause, 0BSD]
  deny: [AGPL-3.0-only, AGPL-3.0-or-later]

sources:
  allow: [github.com/your-org, "*.internal.example"]

ignore:
  - id: GHSA-c2qf-rxjj-qqgw
    reason: semver is only used by our build scripts, never on user input
    expires: 2027-03-31
  - package: esbuild
    ecosystem: npm
    reason: its install script downloads the matching native binary; reviewed
```

Every key is optional. An empty file is valid and changes nothing.

## Keys

### `fail-on`

The lowest severity of a vulnerability *introduced* by the change that makes
depdelta exit with status 1: `any`, `low`, `moderate`, `high` or `critical`,
or `none` (the default). These are the severities of the `--fail-on` flag;
vulnerabilities whose severity is unknown also fail, as with the flag. A
changed lockfile that cannot be parsed fails any policy.

```yaml
fail-on: high
```

### `fail-on-flags`

A list of flags that make the run fail when any changed package carries one.
The names are the flags of `--fail-on`: `malicious-code`, `suspicious-code`,
`not-inspected`, `typosquat`, `provenance-lost`, `non-registry`, `source-changed`, `new-publisher`, `install-script`, `recent`,
`license-denied`, `license-changed`, `deprecated` and `major`.

```yaml
fail-on-flags: [malicious-code, typosquat, provenance-lost]
```

`malicious-code` and `suspicious-code` also fail on a package that is
`not-inspected`: code nobody looked at cannot pass a check for bad code. That
includes a new or changed entry depdelta cannot make sense of, such as a line
in `requirements.txt` without an exact `==` version. The
exception is a version the registry does not know, such as a private package.
Add `not-inspected` to fail on those too.

They also fail on a package flagged `non-registry` or `source-changed`: its code
comes from somewhere depdelta does not download from. List sources you trust
under `sources: allow:`.

`license-denied` needs a `licenses` section, since without one nothing is
ever denied. `recent`, `deprecated` and `license-changed` need package
metadata, so with `--offline` or `--no-metadata` they are an error, as is
`recent` with `--min-age 0`.

### `vulnerability-scope`

Which changes the `fail-on` severity counts: `all` (the default) or
`runtime`. With `runtime`, vulnerabilities in a change whose every new
version the lockfile marks as needed only for development do not fail the
run. They are still listed, marked `dev` and "not counted toward the
policy", and the JSON report says `"vulnerability_scope": "runtime"`.

```yaml
fail-on: high
fail-on-flags: [malicious-code, typosquat]
vulnerability-scope: runtime
```

Only the severity is affected. Every flag in `fail-on-flags` still fails for
dev dependencies, because malware in a test or build tool runs on developer
machines and in CI. For the same reason, a known-malware advisory (an OSV
`MAL-` record) always counts toward the severity. Which lockfiles record dev dependencies, and how, is
listed in the [README](../README.md#dev-dependencies); when a lockfile does
not say, the package counts as runtime.

The dev marker comes from the lockfile, which the change itself edits. Use
`runtime` where lockfile changes are reviewed, and keep `malicious-code` in
`fail-on-flags`.

### `licenses`

SPDX license ids the project accepts (`allow`) or refuses (`deny`). Every new
or updated package whose license is not accepted gets the flag
`license-denied`, which is shown in the report and fails the run when listed
in `fail-on-flags`.

```yaml
licenses:
  allow: [MIT, Apache-2.0, BSD-3-Clause]
  deny: [GPL-3.0-only]
```

- With an `allow` list, only those licenses are accepted. Without one, every
  license that is not denied is accepted.
- `deny` wins over `allow`.
- Ids are compared without regard to case.
- License expressions are understood: `MIT OR GPL-3.0-only` is accepted when
  either choice is, `MIT AND GPL-3.0-only` only when both are, and an
  exception (`GPL-2.0-only WITH Classpath-exception-2.0`) is judged by its
  base license.
- Text that is not an SPDX expression, such as `SEE LICENSE IN LICENSE.md`,
  is judged as a whole, so it fails an `allow` list.
- The license is the one depdelta already shows: from the registry, through
  [deps.dev](https://deps.dev), and from the lockfile (npm v7+, Composer)
  only when deps.dev has none. A pull request can write anything into a
  lockfile, so the registry wins. Packages whose license is unknown are not
  flagged, which includes every package except npm and Composer lockfile
  entries when running with `--offline` or `--no-metadata`.
- Removed packages are never flagged.

### `sources`

Git repositories, download URLs, private registries and local paths the
project trusts. A package installed from outside its registry is flagged
`non-registry`, since nothing about its code is checked: no advisories, no
metadata, no code inspection. So is a package from a private registry the
lockfile did not use before, which is checked only as the public package of
the same name. When every source a change brings in matches an `allow` entry,
the change is still listed, with its source, but not flagged. A version that
moves to an allowed registry is not flagged `source-changed` either, unless
its digest changed too.

Listing your private registry here matters most for new lockfiles, where
depdelta has no older version to learn it from.

```yaml
sources:
  allow:
    - github.com/your-org          # every repository of an organization
    - github.com/other-org/one-repo
    - git.internal.example         # every path on a host
    - npm.internal.example         # a private registry or mirror
    - "*.internal.example"         # every subdomain (quote a leading *)
    - file:vendor/                 # archives committed under vendor/
    - path:../shared               # a folder next to the repository
```

- A host entry matches the host exactly; `*.example.com` matches its
  subdomains, not `example.com` itself. A scheme (`https://`) may be written
  and is ignored.
- A path after the host matches whole path segments: `github.com/acme`
  covers `github.com/acme/tool` but not `github.com/acme-evil/tool`. A
  trailing `/*` changes nothing. Paths are compared without regard to case
  and without a `.git` suffix.
- A source whose path has `.` or `..` segments, or an encoded slash or
  backslash (`%2F`, `%5C`), never matches an entry: a server may resolve it
  to a path outside the allowed one.
- `file:` and `path:` entries match local archives and folders by path
  prefix, as the report shows them (relative to the lockfile). A relative
  entry such as `file:vendor/` does not match an absolute path such as
  `file:/vendor/x.tgz`, and an absolute entry does not match a relative
  path.
- The source is what the lockfile records, which the pull request can edit,
  so allow only hosts and organizations whose code you trust as a whole.
  To accept one package instead, use an `ignore` entry with `package`.

Folders inside the repository (workspace members, monorepo packages, Cargo
path dependencies, Composer path repositories, `go.mod` replacements with a
local folder) are the project's own code, reviewed in the same change, and
are not listed at all. A folder outside the repository (`../other-repo`) is
flagged, since its code is not part of the change. depdelta judges this from
the lockfile's path in the repository; when it compares two files outside
git, only folders under the lockfile's own folder count as inside.

### `ignore`

Findings the project has reviewed and accepts. Each entry suppresses either a
vulnerability or the findings of a package, and must say why.

| Key | Required | Meaning |
|---|---|---|
| `id` | `id` or `package` | A vulnerability id. Aliases count too: `CVE-2024-1234` also ignores the `GHSA-` record for the same flaw. |
| `package` | `id` or `package` | A package name. With `id`, the vulnerability is ignored only in this package; without, every finding of the package is (vulnerabilities and every flag, including `malicious-code`, `install-script` and `license-denied`). |
| `version` | no | Only this version of `package`: one the change brings in, or one that kept its number and is flagged `source-changed`. The entry then covers flags only when the change is about no other version. |
| `ecosystem` | no | Only in this ecosystem: `npm`, `PyPI`, `Go`, `crates.io`, `RubyGems`, `Packagist`, `NuGet` or `Maven`. |
| `reason` | yes | Why it is safe to ignore. Shown in every report. |
| `expires` | no | The last day the entry applies, as `YYYY-MM-DD` (UTC). |

```yaml
ignore:
  # A vulnerability, wherever it appears, until the end of March 2027.
  - id: GHSA-c2qf-rxjj-qqgw
    reason: only used by build scripts, never on user input
    expires: 2027-03-31

  # A vulnerability in one package only.
  - id: CVE-2024-4068
    package: braces
    reason: patterns come from our own config, not from users

  # Every finding of one package version.
  - package: esbuild
    version: 0.19.0
    ecosystem: npm
    reason: install script downloads its native binary; reviewed
```

Ignoring is never silent. Each report ends with a short note that counts the
ignored findings and lists every package, finding and reason:

```text
  ignored by config: 2 findings
    - semver 7.5.1: GHSA-c2qf-rxjj-qqgw: only used by build scripts, never on user input (until 2027-03-31)
    - esbuild 0.19.0: install-script: install script downloads its native binary; reviewed
```

The JSON report has the same list under `ignored`, and the count as
`summary.ignored_findings`.

When an entry's `expires` date has passed, it stops applying, so the finding
is reported (and can fail the run) again, and the report shows a note such as:

```text
  note: .depdelta.yml:9: ignore entry for GHSA-c2qf-rxjj-qqgw expired on 2027-03-31 and no longer applies (reason was: ...)
```

An entry with a `package` but no `id` or `version` also hides findings in
every future version of that package, including `malicious-code` if a later
release is compromised. Prefer adding `version`, `expires`, or both.

A registry that many packages move to is reported on one of them. Ignoring that
package does not cover the others: the report moves to the next one. To accept
the registry, list it under `sources: allow:`.

Ignore entries only hide findings; the package change itself is still listed.
Vulnerabilities that were already present before the change never fail a
run, so they need no entry.

## Command-line flags win

A flag given on the command line overrides the file. `--fail-on` replaces
both `fail-on` and `fail-on-flags`, and `--vulnerability-scope` replaces
`vulnerability-scope` (each one on its own: a `--fail-on` flag still uses the
file's `vulnerability-scope`):

```sh
depdelta --base main                 # policy from .depdelta.yml
depdelta --base main --fail-on none  # never fail, whatever the file says
depdelta --base main --fail-on critical,malicious-code
depdelta --base main --vulnerability-scope all  # count dev dependencies too
```

`licenses`, `sources` and `ignore` have no flags and always apply when the
file is read, except as described [below](#pull-requests-that-change-the-config).

In the GitHub Action, leave the `fail-on` and `vulnerability-scope` inputs
empty to use the file; set them to override the file.

## Errors

A config that cannot be fully understood (including a second YAML document
after `---`) stops depdelta with exit status 2,
instead of silently checking less than intended. The message names the file
and line:

```text
depdelta: .depdelta.yml:2: unknown key "fail-on-flag" in the top level (known keys: fail-on, fail-on-flags, ignore, licenses, vulnerability-scope)
depdelta: .depdelta.yml:7: the ignore entry for GHSA-c2qf-rxjj-qqgw needs a reason, so others know why it is safe
depdelta: .depdelta.yml:9: expires "31/03/2027" is not a date like 2027-01-31
```

When the config is reached through a symbolic link, the message leaves out the
reason, which may quote the file: a pull request could plant a link to a file
with credentials. Check such a config by its own path with `--config`.

## Pull requests that change the config

With `--base` (as in the action), the change under review must not be able to
excuse itself. The rules come from the config **at the base revision**, and
the one in the work tree only counts where it is stricter:

| Setting | What applies |
|---|---|
| `ignore`, `sources.allow` | the base's only |
| `licenses` | both: a license that either one refuses is denied |
| `fail-on` | the lower severity of the two |
| `fail-on-flags` | the flags of both |
| `vulnerability-scope` | `runtime` only when both say so |

So a new `ignore` entry, a new trusted source or a dropped flag takes effect
**after it is merged**, and the report says so:

```text
  warning: this change edits .depdelta.yml. New rules that loosen the check take effect only after they are merged; stricter ones count now. Not in effect yet: 1 ignore entry
```

- To accept a finding, merge the exception in a pull request of its own, then
  update the one that needs it.
- The first pull request that adds a config has no config at the base, so its
  `ignore`, `sources` and other loosening settings do not count in it.
- In a run on `push`, the base is what the branch held before the push. A push
  that brings in an exception together with the dependency it is for still
  reports the finding, once.
- That also means that on a branch, rules pushed earlier count in later
  pushes, although nobody has merged or reviewed them. Rely on the
  `pull_request` run, and limit `push` runs to protected branches.
- The base revision itself counts, not the commit where the branch split off,
  so an old branch cannot bring back rules that were since removed.
- Deleting the config also takes effect after it is merged.
- `--fail-on` and `--vulnerability-scope` on the command line still win.
- A file given with `--config` is treated the same when it is inside the
  repository. One outside it is not part of the change and applies as it is.
- A config that is invalid at the base, or that is a link there which leaves
  the repository, is an error: nothing says what it asks for. For a shared
  config outside the repository, give its own path with `--config`.

Without `--base`, depdelta compares your uncommitted changes with `HEAD` and
uses the config in the work tree as it is, so you can try out an edit.

The workflow file that runs the action, with its inputs, is not covered: treat
changes to it, and to `.depdelta.yml`, with care, for example with a
`CODEOWNERS` entry.
