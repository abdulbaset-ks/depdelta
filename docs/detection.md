# How depdelta detects malicious packages

depdelta inspects the code of every new or updated npm, PyPI and crates.io
package in a change. This page explains what it looks for, how accurate it is,
and how that was measured.

## What happens

1. The new version, and the version it replaces, are downloaded from the
   registry and checked against the registry's digest (sha512 for npm, sha256
   for PyPI). When a change adds several versions of a package, each is
   inspected. For PyPI that means the source distribution, which holds
   `setup.py`, the code that runs at install time, and the wheels, which pip
   prefers and which need not hold the same code: see
   [Wheels](#wheels).
2. Archives are read as they arrive, with [limits](#limits). Nothing is
   installed or run, and no file is unpacked to disk. A zip archive (a wheel)
   over 32 MB is kept in a temporary file while it is read, because a zip can
   only be read once it is complete. Of a wheel over 1 MB only the parts the
   inspection looks at are downloaded when the server allows it: the list of
   files, the code, and the start of everything else. Its digest cannot be
   checked then; pip checks it before it installs the file. Any other archive
   must match its digest.
3. Rules find behaviors: network access, running programs, reading
   credentials or all environment variables, collecting host details,
   decoding and running hidden strings, obfuscation, code hidden after long
   runs of spaces, detached background processes, persistence (cron, startup
   items, SSH keys, and code that writes VS Code `tasks.json` or
   `settings.json`, Claude Code settings or hooks under `.claude/`, Cursor
   rules or GitHub Actions workflows, as the 2026 npm worms did), contacting
   services attackers use to receive data (webhooks, paste sites, tunnels),
   placeholder versions such as `99.9.9`, and more.
4. Code that runs at install time is tracked: npm `preinstall`/`install`/
   `postinstall` scripts and the files they load, `setup.py`, `build.rs`,
   `.pth` files, and `binding.gyp`. Hooks are followed the way the shell, npm
   and Node.js do: `node scripts/setup`, `npm run setup`,
   `cd scripts && node .`. When depdelta cannot tell what a hook runs, it also
   inspects the code in test, script and documentation folders. npm builds a package that has a
   `binding.gyp` at its root with node-gyp, even without an install script,
   and the command expansions (`<!(cmd)`, `<!@(cmd)`, also with a name
   before the parenthesis, such as `<!pymod_do_main(module)`, which runs a
   Python module of the package) and the `action` lists in it and in the package's other `.gyp` and
   `.gypi` files run while it does. An expansion that runs a script of the
   package, a shell or a network command counts as an install hook, and the
   script it runs as install-time code. Lookups that native modules use
   every day, such as `node -p "require('node-addon-api').include"`,
   `pkg-config`, or `pkg-config` piped through `sed`, `tr` or similar text
   tools, do not.
5. A verdict combines the behaviors. One behavior alone is rarely telling:
   many real packages use the network or read environment variables. The
   alarm comes from combinations in one place, such as an install script that
   collects environment variables and sends them out. Large bundled files are
   judged in 64 KB regions, so unrelated modules merged by a bundler do not
   count as "together". Tests, docs, examples and CI scripts are
   skipped, unless an install hook runs them, it cannot be known what the
   hook runs, or the package itself uses them: its ordinary code imports them,
   or they are its main file, an export or a command.
6. For an upgrade, behavior the previous version already had is not reported.
   The previous version is only downloaded when it can make a difference: when
   the new one does something worth reporting, or has a dependency or a
   `binding.gyp` that may be new.
   Two more checks compare the releases themselves:
   - **A dependency nothing uses.** When the new version's manifest
     (`package.json` dependencies and optionalDependencies, PKG-INFO
     `Requires-Dist`, Cargo.toml dependencies and build-dependencies) gains a
     dependency, the package's own files are searched for it: any quoted
     mention in npm code, styles or config (`require('x')`,
     `import ... from 'x'`, `import('x')`, `require.resolve('x')`, plugin
     lists, `.gyp` files) or in `package.json` outside the dependency lists
     and descriptive fields such as description, keywords and author; the
     crate name
     with `-` as `_` in Rust paths, `use` and `extern crate`; likely import
     names in Python (`PyYAML` as `yaml`, `python-dateutil` as `dateutil`).
     A new dependency that nothing mentions is how the 2026 axios hijack
     (`plain-crypto-js`, which ran its own install script) and the arrayref
     crate hijack (`proc-macro1`) worked. It is **suspicious**, and
     **malicious** when the release changes no code at all besides the
     version (the manifest gained a dependency and nothing else did) or the
     name imitates a popular package. Well-known packages, `@types/*` and
     stub packages, plugins, presets and shared configs (loaded by short
     name from user settings) and dependencies that are also peer
     dependencies are left out. Python import names often differ from
     package names (`beautifulsoup4` is `bs4`), so a Python miss stays
     suspicious; so does an npm dependency when the package loads modules by
     computed name (`require(name)`, ``require(`x-${platform}`)``,
     `require('x-' + platform)`), which no search can resolve, even in a
     release that changes no code: packages such as lightningcss add a
     platform binary that way.
   - **binding.gyp.** A `binding.gyp` that appears in a package that had none,
     or a new expansion that runs a script, shell or network command, is
     suspicious.

Verdicts are **malicious** (a combination seen in malware and rarely in real
packages) or **suspicious** (risky, worth a human look).

Names of new packages are also compared with the most popular packages of
their ecosystem (`typosquat`), and npm publishing data is compared between
versions (`provenance-lost`, `new-publisher`).

Only packages from the registry are inspected. A package installed from a
git repository, a URL, a local archive or a folder outside the repository is
not downloaded (depdelta never fetches code from a URL a pull request
chose), and it is not looked up by name either, since the registry package
of the same name is other code. Such a package gets the `non-registry` flag
instead, with its source and host in the report, for a human to review. A
package from a private registry is inspected as the public package of the
same name.

### Limits

A package that was not fully inspected is flagged `not-inspected`, with the
reason, and fails `--fail-on malicious-code` and `suspicious-code`. That
happens when:

- the registry does not know the version, or the archive cannot be downloaded;
- the archive is over 256 MB, damaged, does not match its digest, unpacks to
  over 2 GB or holds more than 100,000 files;
- file names take more than 32 MB, or one is longer than 4,096 bytes;
- the archive is made so that package managers may unpack other files than
  depdelta read, for example with data after its end, two names for one file,
  or a second directory;
- a link in an sdist points to a file that was not read;
- a `binding.gyp` holds code or more than 1,000 commands;
- an install hook runs a file whose name does not say that it is code, and
  which has no `#!` line;
- a code file is over 16 MB, or the package holds more than 128 MB of code
  (tests, docs and examples do not count unless an install script runs them);
- npm's `package.json` does not parse;
- a zip entry cannot be unpacked;
- downloading and inspecting the version takes over three minutes;
- the change adds more than 200 new package versions;
- depdelta cannot make sense of a new or changed lockfile entry, so it does not
  know what to download (see [Limits](../README.md#limits) in the README).

**The 404 exception.** A version the registry answers "not found" for is
flagged and named in the report, but does not fail `malicious-code` or
`suspicious-code`. That is the normal answer for a private package, and
failing on it would keep every project that uses one permanently red. It
leaves a gap: depdelta cannot tell a private package from a public one that
was removed, or that your own registry serves and the public one does not, and
nobody looked at the code of any of them. Use `--fail-on not-inspected` with
`ignore` entries for your private packages to close it. Every other reason
fails, including a refused download (HTTP 401 or 403), a server error, a
timeout, and an archive that the registry lists but does not have.

Large files that are not code (native binaries, data, images, source maps)
do not count: only their type is looked at. The limits come from
measurements. Among about 1,800 popular and random legitimate releases, 112
have a file over 2 MB and 17 have a code file over 2 MB, but the largest code
file is 12 MB and the most code in one package is 86 MB.

What the limits do not cover, and no flag tells you about: a file whose name
does not say that it is code is not scanned unless an install hook runs it or it
is a command of the package with a `#!` line, and a file in a test or example
folder is not scanned when the package loads it by a name that it puts together
while it runs, in one of a few unusual ways (Python's `import *` with `__all__`),
or when only another package loads it.

A NUL byte does not turn a script into a binary file. Node.js and Bun run
JavaScript with one in a comment or a string, dash ignores it, and Python
skips it in a comment of a `.pth` file, so such files are scanned. A
JavaScript or Rust file whose first NUL byte comes before anything that could
start a comment or a string cannot run, and is left out: that is what the
header of a real binary, such as a video named `.ts`, looks like. Code in
UTF-16, which Bun and PowerShell read, is converted first.

### Wheels

A PyPI release can have a hundred wheels, one for each system, processor and
Python version. depdelta inspects all of them. It starts with one for each of
Linux, Windows, macOS and "any" (pure Python), for the most common processor and
the newest Python version. When a release takes over two minutes, the rest is
left out, and the version is flagged `not-inspected`. Each archive is judged on
its own, against the same kind of archive of the version it replaces.

A wheel is read by its directory, as pip does. What a file in it is called in
the copy of its header next to the data is not compared, so a tool that unpacks
a wheel by those headers may see other names.

## Accuracy

Measured on 2026-12-23 with real malware from the
[Datadog malicious software packages dataset](https://github.com/DataDog/malicious-software-packages-dataset)
and real legitimate packages downloaded from npm and PyPI.

| Sample | Count | Flagged | Malicious verdict | v0.3.0 (flagged / malicious) |
|---|---|---|---|---|
| Malicious npm packages (new) | 378 | 84% | 56% | 84% / 55% |
| Hijacked npm releases, as a new package | 299 | 86% | 68% | 83% / 64% |
| Hijacked npm releases, as an upgrade from the good version | 284 | 99% | 78% | 94% / 63% |
| Malicious PyPI packages (new) | 398 | 87% | 71% | 87% / 71% |
| Hijacked PyPI releases (new / upgrade) | 16 / 16 | 88% / 81% | 38% / 38% | 88% / 38%, 81% / 38% |
| Malware samples with no code at all (npm / PyPI) | 23 / 3 | 4% / 0% | 0% / 0% | counted above |
| Top 300 npm packages (new / upgrade) | 300 / 298 | 0.3% / 0% | 0% / 0% | 0.3% / 0%, 0% / 0% |
| Top 300 PyPI packages (new / upgrade) | 298 / 293 | 4.0% / 0% | 0% / 0% | 4.0% / 0%, 0.3% / 0% |
| Less popular npm packages (rank 3,000+, random) | 295 | 1.4% | 0% | 1.0% / 0% |
| Less popular PyPI packages (rank 3,000+, random) | 295 | 5.4% | 0.3% | 5.4% / 0.3% |

Changes since v0.3.0. One legitimate package in the evaluation, `wd`, is newly
flagged for them, as suspicious: its install hook leaves out the `.js` of the
script it runs, so that script was not inspected before.

- An upgrade that adds a dependency nothing in the package uses is
  reported. Most of the gain on hijacked npm upgrades comes from this check,
  and 37 of the 55 samples it newly catches belong to one campaign
  (`easy-day-js` added to releases that change no code), so expect less on
  other attacks of this kind.
- `binding.gyp` counts as install-time code. Nine hijacked releases that
  run their payload from it are now caught.
- Writes to editor, agent and CI configuration (`.vscode/`, `.claude/`,
  `.cursor/rules`, `.github/workflows`) count as persistence.
- Code files are read whole up to 16 MB instead of 2 MB. That made the
  verdict of two hijacked npm releases malicious, whose payload is in a file
  over 2 MB, and ended a false alarm on a PyPI upgrade that was too large to
  read before. No legitimate package in the evaluation is `not-inspected`.
- More spellings of install hooks are followed. That made the verdict of 18
  malware samples malicious.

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
  numbers. Some fixes were prompted by false alarms seen in the held-out
  half (judging large bundles by region in v0.2.0; in this round, a
  subpackage treated as code that runs on import, a test folder scanned as
  package code, and a bundle matching a rule across distant parts), so it is
  not perfectly untouched. The fixes were general, not per package.
- One hijacked PyPI release (ultralytics 8.3.41) used to be caught only
  because a subpackage was wrongly treated as running on import. With that
  fixed it was missed, until the miner and detached-process rules caught it
  for the right reason: it starts a Monero miner. Those two rules changed no
  other verdict in the evaluation, but they were written after studying this
  sample, so the hijacked PyPI row is not an untouched measurement. With 16
  samples, one sample moves that row by 6 points.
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
