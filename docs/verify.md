# Verifying a depdelta download

Every release on the
[releases page](https://github.com/abdulbaset-ks/depdelta/releases) is built
by the [release workflow](../.github/workflows/release.yml) from the tagged
commit, on a GitHub-hosted runner. Each release has:

- one archive per platform, for example `depdelta_0.4.0_linux_amd64.tar.gz`
  or `depdelta_0.4.0_windows_amd64.zip`;
- `checksums.txt`, the SHA-256 of every archive;
- a signed build provenance attestation for every archive and for
  `checksums.txt`, made with
  [GitHub artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations).

There are two checks. The checksum shows the file was not damaged or swapped
after `checksums.txt` was written. The attestation shows the file was built by
this repository's release workflow, and not uploaded by someone else. Do both
if you can; the attestation is the stronger one.

## 1. Check the SHA-256 checksum

Download your archive and `checksums.txt` from the same release into one
folder, then:

```sh
# Linux
sha256sum --ignore-missing -c checksums.txt

# macOS (pick out the line for your file)
grep ' depdelta_0.4.0_darwin_arm64.tar.gz$' checksums.txt | shasum -a 256 -c
```

On Linux, `--ignore-missing` skips the archives you did not download. You
should see your file followed by `OK`. Any other result means the file does
not match: do not use it.

On Windows, in PowerShell, compare the hash by eye with the line for your file
in `checksums.txt`:

```powershell
Get-FileHash .\depdelta_0.4.0_windows_amd64.zip -Algorithm SHA256
```

A checksum alone only proves the archive matches `checksums.txt`. If both
came from the same tampered place, they would still match, which is why the
next step matters.

## 2. Check the build provenance attestation

This needs the [GitHub CLI](https://cli.github.com/) 2.49 or newer. Signed in
to `gh` is enough; no special access is needed for a public repository.

```sh
gh attestation verify depdelta_0.4.0_linux_amd64.tar.gz --repo abdulbaset-ks/depdelta
```

To check every file you downloaded, including `checksums.txt`:

```sh
for f in depdelta_*.tar.gz depdelta_*.zip checksums.txt; do
  [ -e "$f" ] && gh attestation verify "$f" --repo abdulbaset-ks/depdelta
done
```

A good result says the verification succeeded and shows the workflow that
built the file (`.github/workflows/release.yml`) and the tag it ran on. If it
fails, the file was not built by this repository's release workflow: do not
use it.

To be stricter, also require the exact workflow file:

```sh
gh attestation verify depdelta_0.4.0_linux_amd64.tar.gz \
  --repo abdulbaset-ks/depdelta \
  --signer-workflow abdulbaset-ks/depdelta/.github/workflows/release.yml
```

Because `checksums.txt` is attested too, verifying it and then running
`sha256sum -c` gives the same assurance for every archive it lists.

## Releases made before attestations

Attestations start with the first release after v0.2.0. v0.1.0 and v0.2.0
have `checksums.txt` but no attestation, so `gh attestation verify` fails
for them. For those, use the checksum, or build from source with
`go install github.com/abdulbaset-ks/depdelta/cmd/depdelta@<version>`, which
the Go checksum database protects.
