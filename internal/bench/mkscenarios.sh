#!/bin/bash
# mkscenarios.sh DIR builds the benchmark scenarios as small git repos under
# DIR, each with a "base" and a "head" commit. Every lockfile is a real file
# from a public repository, fetched at a pinned commit, so the inputs never
# change. Usage: internal/bench/mkscenarios.sh /path/to/bench/scenarios
set -euo pipefail
OUT=${1:?usage: mkscenarios.sh DIR}
CACHE=${BENCH_FETCH_CACHE:-$OUT/../fetch-pinned}
mkdir -p "$OUT" "$CACHE"

fetch() { # repo sha path -> cached file path
	local f="$CACHE/$(echo "$1" | tr / _)@$2@$(echo "$3" | tr / _)"
	[ -s "$f" ] || curl -sfL --retry 3 "https://raw.githubusercontent.com/$1/$2/$3" -o "$f"
	echo "$f"
}

# scenario NAME then lines "dest repo basesha headsha path"
scenario() {
	local name=$1; shift
	local dir="$OUT/$name"
	rm -rf "$dir"; mkdir -p "$dir"
	git -C "$dir" init -q -b main
	local spec
	for phase in base head; do
		for spec in "$@"; do
			read -r dest repo bsha hsha src <<<"$spec"
			local sha=$bsha; [ $phase = head ] && sha=$hsha
			mkdir -p "$dir/$(dirname "$dest")"
			cp "$(fetch "$repo" "$sha" "$src")" "$dir/$dest"
		done
		git -C "$dir" add -A
		local date="2026-12-01T00:00:00Z"; [ $phase = head ] && date="2026-12-02T00:00:00Z"
		GIT_AUTHOR_DATE=$date GIT_COMMITTER_DATE=$date git -C "$dir" -c user.name=bench -c user.email=bench@example.invalid commit -q -m "$phase"
		git -C "$dir" tag -f "$phase" >/dev/null
	done
	git -C "$dir" checkout -q head
	echo "$name: $(git -C "$dir" rev-parse base) -> $(git -C "$dir" rev-parse head)"
}

# a) large npm package-lock.json: microsoft/vscode, 2026-09-18 -> 2026-11-02 (1670 packages)
scenario npm-large \
	"package-lock.json microsoft/vscode e33449695d56262a3c25ff6574686bb353f1b8a0 d041bd1a3183ba62a0fafb880d2bce0ec3aa3b99 package-lock.json"

# b) large pnpm-lock.yaml: vitejs/vite, 2026-12-14 -> 2026-12-17
scenario pnpm-large \
	"pnpm-lock.yaml vitejs/vite 694a698c9a8fb92dadbe17999474f5b4aa6a7339 331f6e00fa69ac73d62162a3086bd30fdf55b9d9 pnpm-lock.yaml"

# c) Python: pydantic/pydantic uv.lock + apache/superset requirements/base.txt
scenario python \
	"uv.lock pydantic/pydantic 26693b2a9bc361deed440a2b317895f35620eb01 f572cc8ddc2ca75cce1be2f6327be4ce92414ea9 uv.lock" \
	"requirements.txt apache/superset 68ec89960920213874982a7605de5c1760256a05 56b0264fa5c16078904e9697ca98a47257fce228 requirements/base.txt"

# d) multi-ecosystem: astral-sh/ruff Cargo.lock + cli/cli go.mod + mozilla/pdf.js package-lock.json
scenario multi \
	"rust/Cargo.lock astral-sh/ruff 587bee4d0c3af055360a83d5e53c91f22ac0229b fa2a6127d32e28b7a3ce6a8e7ed269385ba91c5c Cargo.lock" \
	"go/go.mod cli/cli cd2264574f60f2f7613d2ab3c80adc4cfe25b74d 8716c92a7fec72cbb251eccd421e63140c38608c go.mod" \
	"web/package-lock.json mozilla/pdf.js 9c90cb0f8a10f315ce1c12e1db679c475eb91719 f1d29185d38cf406579a0b57016a05a6cd03eee9 package-lock.json"

# Extra large lockfiles for the parser micro-benchmarks only.
mkdir -p "$OUT/../micro"
cp "$(fetch facebook/docusaurus c1663f1af934411c5c1e3fb5d5ac1d11ea144aee yarn.lock)" "$OUT/../micro/yarn.lock"
cp "$(fetch python-poetry/poetry 64b38a9fd3a8e54c0159219a5ce381b258f06374 poetry.lock)" "$OUT/../micro/poetry.lock"
echo "micro: $(ls "$OUT/../micro" | tr '\n' ' ')"

# Large legitimate archives for the inspection micro-benchmarks (pinned versions).
mkdir -p "$OUT/../archives"
arch() { [ -s "$OUT/../archives/$1" ] || curl -sfL --retry 3 "$2" -o "$OUT/../archives/$1"; }
arch typescript-5.6.3.tgz https://registry.npmjs.org/typescript/-/typescript-5.6.3.tgz
arch lodash-4.17.21.tgz https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz
arch next-15.0.3.tgz https://registry.npmjs.org/next/-/next-15.0.3.tgz
arch django-5.1.4.tar.gz https://files.pythonhosted.org/packages/d3/e8/536555596dbb79f6e77418aeb40bdc1758c26725aba31919ba449e6d5e6a/Django-5.1.4.tar.gz
arch setuptools-75.6.0-py3-none-any.whl https://files.pythonhosted.org/packages/py3/s/setuptools/setuptools-75.6.0-py3-none-any.whl
echo "archives: $(cd "$OUT/../archives" && ls -s | tr '\n' ' ')"
