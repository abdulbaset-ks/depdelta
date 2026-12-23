# SARIF and GitHub Code Scanning

depdelta can write its findings as [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html),
the format GitHub Code Scanning reads. Uploaded results show up in the
repository's **Security** tab and in the Code Scanning check on pull
requests.

```sh
# SARIF instead of the normal report
depdelta --base origin/main --format sarif --output depdelta.sarif

# Markdown report and SARIF from the same run
depdelta --base origin/main --format markdown --output report.md --sarif depdelta.sarif
```

The SARIF file lists what the change **introduces**, the same things
`--fail-on` can act on:

- each new known vulnerability, one result per package;
- each supply-chain flag: `malicious-code`, `typosquat`, `provenance-lost`,
  `suspicious-code`, `not-inspected`, `non-registry`, `source-changed`, `new-publisher`, `install-script`, `recent`,
  `license-changed`, `deprecated` and `license-denied`.

Vulnerabilities that were already present before the change, resolved
vulnerabilities and major version bumps are not included.

## With the GitHub Action

Set the `sarif` input and upload the file with
[`github/codeql-action/upload-sarif`](https://github.com/github/codeql-action).
The upload needs the `security-events: write` permission.

```yaml
# .github/workflows/dependencies.yml
name: Dependency review
on: pull_request

permissions:
  contents: read
  pull-requests: write   # to comment on the pull request
  security-events: write # to upload SARIF to Code Scanning

jobs:
  depdelta:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - id: depdelta
        uses: abdulbaset-ks/depdelta@v0.5.0
        with:
          fail-on: high,malicious-code
          sarif: "true"
      - uses: github/codeql-action/upload-sarif@v4
        # Upload even when the fail-on policy failed the previous step.
        if: ${{ !cancelled() && steps.depdelta.outputs.sarif != '' }}
        with:
          sarif_file: ${{ steps.depdelta.outputs.sarif }}
          category: depdelta
```

`sarif: "true"` writes the file to the runner's temp folder; give a path
instead (`sarif: depdelta.sarif`) to choose where it goes. The `sarif`
output holds the path. The existing comment, job summary and `fail-on`
behavior do not change.

Code Scanning is free for public repositories. Private repositories need
GitHub Code Security (Advanced Security) for uploads to be accepted.
Pull requests from forks get a token without `security-events: write`, so
the upload fails there; the comment fallback and job summary still work.

## How results look

- **Rules.** Each vulnerability is its own rule, named by its advisory ID
  (`GHSA-...`, `GO-...`, `RUSTSEC-...`), with the advisory link as help.
  Each supply-chain flag is one rule named after the flag.
- **Severity.** Vulnerabilities rated critical or high are `error`, moderate
  and unknown are `warning`, low is `note`. The `security-severity`
  property, which GitHub uses to show Critical/High/Medium/Low, is the
  advisory's CVSS base score. Without a score it is a value in the middle of
  the severity's CVSS band (critical 9.5, high 8.0, moderate 5.5, low 2.0);
  for unknown severity it is left out.
- **Location.** Every result points at the lockfile, at line 1, because
  depdelta does not track where in a lockfile each package is written. The
  message names the package, its versions and what changed. GitHub shows
  an alert inline in a pull request's "Files changed" view only when its
  line is part of the diff, so most depdelta alerts appear in the Code
  Scanning check and the Security tab rather than next to the lockfile
  lines.
- **Fingerprints.** Each result has a `depdelta/v1` partial fingerprint made
  from the rule, the lockfile path and the package name. It leaves out
  versions and lines, so new pushes to a pull request update the same alerts
  instead of opening new ones.
- **Dev dependencies.** When every new version of a package is needed
  only for development, the message says "dev dependency" and the result has
  a `dev: true` property. With `--vulnerability-scope runtime`, a
  vulnerability result for such a package adds "Not counted toward the
  policy". The result is still reported, at the same level, so the alert
  stays visible; the fingerprint does not change.
- **Notes.** Problems that limited the analysis (a service that did not
  answer, too many packages to inspect) are added as tool notifications.

## Rules

| Rule | Level | security-severity | Meaning |
|---|---|---|---|
| advisory ID | by severity | CVSS score | The change brings in this known vulnerability. |
| `malicious-code` | error | 9.0 | The new code combines behaviors seen in malware. |
| `typosquat` | error | 8.0 | A new package's name imitates a popular package. |
| `provenance-lost` | warning | 7.0 | Published without the provenance or trusted publishing the previous version had. |
| `suspicious-code` | warning | 5.0 | The new code does something risky worth a human look. |
| `not-inspected` | warning | 5.0 | A new version's code could not be inspected, or not all of it, or a new or changed lockfile entry could not be read. The message gives the reason. |
| `source-changed` | warning | 7.0 | A package kept its version, but downloads from another registry or has another digest, or a Packagist package comes from another repository. |
| `non-registry` | warning | 5.0 | A new or changed package comes from a git repository, a URL, a local archive, a folder outside the repository or a private registry new to the lockfile. The result's `sources` property lists them. |
| `new-publisher` | note | 3.0 | A different npm account published the new version. |
| `install-script` | note | 3.0 | A new or updated package runs code at install time (an npm install script or a Composer plugin). |
| `recent` | note | 2.0 | The version was published within `--min-age`, or is public but too new for deps.dev to know. |
| `license-changed` | note | | The declared license differs from the previous version. |
| `deprecated` | note | | The version is deprecated by its maintainers. |
| `license-denied` | warning | | The license is not accepted by the repository config. |

## Limits

- depdelta reports what a change brings in, not your whole dependency tree.
  Upload on `pull_request`. If you also upload on `push` to the default
  branch, each run only holds that push's changes, so Code Scanning closes
  the previous push's alerts as fixed. Use a full scanner such as
  [osv-scanner](https://github.com/google/osv-scanner) for an inventory of
  everything present.
- Paths in the SARIF file are the lockfile paths depdelta reports. With
  `--base` they are relative to the repository root, as Code Scanning
  expects. When you compare two files (`depdelta OLD NEW`), the new file's
  path is written as given: run it from the repository root and give a
  relative path, since an absolute path does not match a file in the
  repository.
