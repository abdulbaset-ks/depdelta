#!/usr/bin/env bash
# Runs depdelta inside the GitHub Action. Inputs arrive as environment
# variables (never interpolated into the script) to avoid shell injection.
set -euo pipefail
set -f # no globbing of user input

log() { echo "depdelta: $*" >&2; }

# ---- build ----
if ! command -v go >/dev/null 2>&1; then
  echo "::error::depdelta needs Go to build. Add actions/setup-go before this step."
  exit 2
fi
bin_dir="${RUNNER_TEMP:-/tmp}/depdelta-bin"
mkdir -p "$bin_dir"
bin="$bin_dir/depdelta$(go env GOEXE)"
version="$(git -C "$GITHUB_ACTION_PATH" describe --tags --always 2>/dev/null || echo action)"
log "building depdelta ($version)"
(
  cd "$GITHUB_ACTION_PATH"
  GOTOOLCHAIN=auto GOFLAGS=-mod=readonly go build -trimpath \
    -ldflags "-s -w -X github.com/abdulbaset-ks/depdelta/internal/version.Version=$version" \
    -o "$bin" ./cmd/depdelta
)

# ---- what to compare ----
base="${INPUT_BASE:-}"
if [[ -z "$base" ]]; then
  case "${EVENT_NAME:-}" in
    pull_request|pull_request_target)
      base="${PR_BASE_SHA:-}" ;;
    push)
      if [[ -n "${PUSH_BEFORE:-}" && ! "$PUSH_BEFORE" =~ ^0+$ ]]; then
        base="$PUSH_BEFORE"
      fi ;;
  esac
fi
if [[ -z "$base" ]]; then
  if git rev-parse --verify --quiet HEAD~1 >/dev/null; then
    base="HEAD~1"
  else
    echo "::error::Cannot tell what to compare against. Set the 'base' input."
    exit 2
  fi
fi
for rev in "$base" "${INPUT_HEAD:-}"; do
  [[ -z "$rev" ]] && continue
  # A revision can come from the pull request (a branch name). git would read
  # one that starts with "-" as an option, and a line break would let it write
  # workflow commands to the log.
  if [[ "$rev" == -* || "$rev" =~ [[:cntrl:]] ]]; then
    echo "::error::Invalid revision in the 'base' or 'head' input."
    exit 2
  fi
  if ! git cat-file -e "$rev^{commit}" 2>/dev/null; then
    log "fetching $rev"
    git fetch --no-tags --quiet --depth=1 origin "$rev" ||
      { echo "::error::Could not fetch $rev. Use actions/checkout with fetch-depth: 0."; exit 2; }
  fi
done

args=(--base "$base" --format markdown --min-age "${INPUT_MIN_AGE:-7d}")
# Without the input, fail-on comes from .depdelta.yml (or is none).
[[ -n "${INPUT_FAIL_ON:-}" ]] && args+=(--fail-on "$INPUT_FAIL_ON")
# Likewise vulnerability-scope (all or runtime).
[[ -n "${INPUT_VULNERABILITY_SCOPE:-}" ]] && args+=(--vulnerability-scope "$INPUT_VULNERABILITY_SCOPE")
[[ -n "${INPUT_HEAD:-}" ]] && args+=(--head "$INPUT_HEAD")
# shellcheck disable=SC2206 # word splitting of extra args is intended
[[ -n "${INPUT_ARGS:-}" ]] && args+=(${INPUT_ARGS})
paths=()
if [[ -n "${INPUT_PATHS:-}" ]]; then
  # shellcheck disable=SC2206
  paths=(${INPUT_PATHS})
fi

report="${RUNNER_TEMP:-/tmp}/depdelta-report.md"
args+=(--output "$report")

# Optional SARIF file for Code Scanning, written by the same run.
sarif="${INPUT_SARIF:-}"
if [[ "$sarif" == "true" ]]; then
  sarif="${RUNNER_TEMP:-/tmp}/depdelta.sarif"
elif [[ "$sarif" == "false" ]]; then
  sarif=""
fi
if [[ -n "$sarif" ]]; then
  mkdir -p "$(dirname -- "$sarif")"
  args+=(--sarif "$sarif")
fi

# ---- run ----
set +e
"$bin" "${args[@]}" -- ${paths[@]+"${paths[@]}"}
code=$?
set -e
if (( code >= 2 )); then
  echo "::error::depdelta failed (exit $code); see the log above."
  exit "$code"
fi

failed=false
(( code == 1 )) && failed=true
{
  echo "failed=$failed"
  echo "report=$report"
  echo "sarif=$sarif"
} >> "${GITHUB_OUTPUT:-/dev/null}"
cat "$report" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

# ---- pull request comment ----
if [[ "${INPUT_COMMENT:-true}" == "true" && -n "${PR_NUMBER:-}" ]]; then
  marker='<!-- depdelta -->'
  # Only touch a comment this token's own account wrote. Anyone can post one
  # that starts with the marker, and could edit a report written into it.
  me="$(gh api graphql -f query='{viewer{login}}' --jq .data.viewer.login 2>/dev/null || true)"
  [[ "$me" =~ ^[A-Za-z0-9_-]+(\[bot\])?$ ]] || me='github-actions[bot]'
  existing="$(gh api "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" --paginate \
    --jq ".[] | select(.user.login == \"$me\" and (.body | startswith(\"$marker\"))) | .id" 2>/dev/null | head -n 1 || true)"
  # A pull request that only edits the config can still switch checks off.
  if [[ -z "$existing" ]] && grep -q "^No lockfile changes found\.$" "$report" && ! grep -q '^> \*\*Policy changed:\*\*' "$report"; then
    log "no lockfile or policy changes; not commenting"
  elif [[ -n "$existing" ]] && gh api --silent -X PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$existing" -F "body=@$report" 2>/dev/null; then
    log "updated comment $existing"
  elif gh api --silent -X POST "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" -F "body=@$report" 2>/dev/null; then
    log "posted a comment"
  else
    echo "::warning::Could not post the pull request comment (pull requests from forks get a read-only token). The report is in the job summary."
  fi
fi

if [[ "$failed" == true ]]; then
  echo "::error::depdelta: the fail-on policy (${INPUT_FAIL_ON:-from .depdelta.yml}) was violated; see the report."
  exit 1
fi
