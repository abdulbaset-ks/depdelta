# How depdelta detects malicious packages

depdelta inspects the code of every new or updated npm, PyPI and crates.io
package in a change. This page explains what it looks for, how accurate it is,
and how that was measured.

## What happens

1. The new version, and the version it replaces, are downloaded from the
   registry and checked against the registry's digest (sha512 for npm, sha256
   for PyPI). For PyPI the source distribution is preferred, because it holds
   `setup.py`, the code that runs at install time.
2. Archives are read in memory with size limits. Nothing is installed, written
   to disk or run.
3. Rules find behaviors: network access, running programs, reading
   credentials or all environment variables, collecting host details,
   decoding and running hidden strings, obfuscation, code hidden after long
   runs of spaces, detached background processes, persistence, contacting
   services attackers use to receive data (webhooks, paste sites, tunnels),
   placeholder versions such as `99.9.9`, and more.
4. Code that runs at install time is tracked: npm `preinstall`/`install`/
   `postinstall` scripts and the files they load, `setup.py`, `build.rs` and
   `.pth` files.
5. A verdict combines the behaviors. One behavior alone is rarely telling:
   many real packages use the network or read environment variables. The
   alarm comes from combinations in one place, such as an install script that
   collects environment variables and sends them out. Large bundled files are
   judged in 64 KB regions, so unrelated modules merged by a bundler do not
   count as "together". Tests, docs, examples and CI scripts are skipped.
6. For an upgrade, behavior the previous version already had is not reported.

Verdicts are **malicious** (a combination seen in malware and rarely in real
packages) or **suspicious** (risky, worth a human look).

Names of new packages are also compared with the most popular packages of
their ecosystem (`typosquat`), and npm publishing data is compared between
versions (`provenance-lost`, `new-publisher`).

## Accuracy

Measured on 2026-12-13 with real malware from the
[Datadog malicious software packages dataset](https://github.com/DataDog/malicious-software-packages-dataset)
and real legitimate packages downloaded from npm and PyPI.

| Sample | Count | Flagged | Malicious verdict |
|---|---:|---:|---:|
| Malicious npm packages (new) | 400 | 77% | 51% |
| Hijacked npm releases, as a new package | 300 | 82% | 64% |
| Hijacked npm releases, as an upgrade from the good version | 284 | 82% | 63% |
| Malicious PyPI packages (new) | 400 | 83% | 68% |
| Hijacked PyPI releases (new / upgrade) | 17 / 16 | 35% / 38% | 6% / 6% |
| Top 300 npm packages (new / upgrade) | 300 / 298 | 0.3% / 0% | 0% / 0% |
| Top 300 PyPI packages (new / upgrade) | 298 / 293 | 4.0% / 0% | 0% / 0% |
| Less popular npm packages (rank 3,000+, random) | 295 | 1.0% | 0% |
| Less popular PyPI packages (rank 3,000+, random) | 295 | 5.4% | 0.3% |

"Flagged" means a malicious or suspicious verdict.

Before this inspection existed (v0.1.0), depdelta could only report a new
malicious package once an advisory had been published for it, which usually
takes hours to days.

The typosquat check alone flags about 6% of malicious PyPI names and 1% of
malicious npm names in the dataset (most current malware uses new names
rather than lookalikes), and 0.3% to 0.6% of real package names.

On about 600 real dependency updates in seven open source projects (vite,
excalidraw, flask, poetry, ruff, ripgrep, GitHub CLI) it raised no malicious or
suspicious alarms.

### Method and caveats

- Rules were tuned on one half of the samples and checked on the other half
  (split by a hash of the sample name). The held-out half gave similar
  numbers. One fix (judging large bundled files by region) was prompted by a
  false alarm seen in the held-out half, so it is not perfectly untouched.
- The dataset's authors note it leans toward what their own scanner detects.
- Hijacked PyPI releases are few in the dataset and the weakest result.
- Some "malicious" samples are spam packages or bare dependency-confusion
  placeholders with no harmful code; the harm, if any, is elsewhere.
- Pattern rules catch common malware, not a careful targeted attack. A clean
  result is not a guarantee.

### Reproducing

The evaluation harness is `internal/inspect/eval_test.go`. It needs a data
folder of unpacked malware samples (`mal/<ecosystem>/<group>/<n>/` with a
`.source` file), the good versions before each hijack (`prev/`), and
legitimate archives (`ben/`, `benprev/`, `ben2/`), then:

```sh
DEPDELTA_EVAL=/path/to/eval DEPDELTA_EVAL_SPLIT=all go test ./internal/inspect -run TestEvaluate -v -timeout 30m
```

Malware samples are never stored in this repository.

## Keeping it current

The popular-package lists for the typosquat check are regenerated with:

```sh
go run ./internal/typo/gen.go
```
