#!/usr/bin/env bash
# gitleaks-scan.sh — run gitleaks over the right slice of git history.
#
# Usage:
#   gitleaks-scan.sh --mode pr   --base <sha> --head <sha> [options]
#   gitleaks-scan.sh --mode push --base <sha-or-empty> --head <sha> [options]
#   gitleaks-scan.sh --mode full [options]
#
# Modes:
#   pr    scan the PR's own commits, <base>..<head>
#   push  scan the pushed range <base>..<head>. A missing, all-zero or unknown
#         <base> (new branch, force-push) falls back to the whole history
#         reachable from <head>.
#   full  scan every commit reachable from any ref (--all)
#
# Options:
#   --repo <dir>       repository to scan (default .)
#   --report <file>    redacted JSON report to write (default ./gitleaks-report.json)
#   --gitleaks <bin>   gitleaks binary (default: $GITLEAKS_BIN, else gitleaks on PATH)
#
# Always runs gitleaks with --redact, and with --ignore-gitleaks-allow so a
# "gitleaks:allow" comment in the scanned code cannot approve its own secret
# (use the allowlist instead). Exits 0 when clean, 1 on any finding,
# 2 on bad usage or an error (a failed scan never counts as a pass).
#
# Allowlist: an optional .gitleaks.toml (and .gitleaksignore) at the repo
# root; see docs/gitleaks.md. In pr mode they are read from the PR's BASE
# commit, so a PR cannot allowlist its own secret by editing them.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "gitleaks-scan: $*" >&2; exit 2; }

mode="" base="" head="" repo="." report="gitleaks-report.json"
bin="${GITLEAKS_BIN:-gitleaks}"
while [ $# -gt 0 ]; do
  case "$1" in
    --mode)     mode="${2:-}"; shift 2 ;;
    --base)     base="${2:-}"; shift 2 ;;
    --head)     head="${2:-}"; shift 2 ;;
    --repo)     repo="${2:-}"; shift 2 ;;
    --report)   report="${2:-}"; shift 2 ;;
    --gitleaks) bin="${2:-}"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done

# A gitleaks config from the environment must not silently replace the repo's
# (or the default) one.
unset GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML

command -v "$bin" >/dev/null 2>&1 || die "gitleaks binary not found ($bin)"
command -v python3 >/dev/null 2>&1 || die "python3 not found"
[ -d "$repo" ] || die "not a directory: $repo"
repo="$(cd "$repo" && pwd)"
mkdir -p "$(dirname "$report")"
report="$(cd "$(dirname "$report")" && pwd)/$(basename "$report")"
git -C "$repo" rev-parse --git-dir >/dev/null 2>&1 || die "not a git repository: $repo"

is_sha() { [[ "$1" =~ ^[0-9a-fA-F]{7,40}$ ]]; }
is_zero() { [[ "$1" =~ ^0+$ ]]; }
has_commit() { git -C "$repo" cat-file -e "$1^{commit}" 2>/dev/null; }

log_opts=""
case "$mode" in
  pr)
    is_sha "$base" || die "--base must be a commit sha in pr mode"
    is_sha "$head" || die "--head must be a commit sha in pr mode"
    has_commit "$base" || die "base commit $base is not in the clone; check out with fetch-depth: 0"
    has_commit "$head" || die "head commit $head is not in the clone; check out with fetch-depth: 0"
    log_opts="${base}..${head}"
    ;;
  push)
    is_sha "$head" || die "--head must be a commit sha in push mode"
    has_commit "$head" || die "head commit $head is not in the clone; check out with fetch-depth: 0"
    if [ -n "$base" ] && ! is_zero "$base" && is_sha "$base" && has_commit "$base"; then
      log_opts="${base}..${head}"
    else
      echo "gitleaks-scan: no usable push base; scanning all history reachable from $head"
      base=""
      log_opts="$head"
    fi
    ;;
  full)
    log_opts="--all"
    ;;
  *) die "--mode must be pr, push or full" ;;
esac

# gitleaks reads "git log -p", which prints no patch for merge commits, so a
# secret that appears only in a merge (e.g. a conflict resolution) would be
# missed. Show each merge's diff against its first parent as well. This does not
# change which commits are walked. Trade-off: a merge of the base branch into a
# PR branch shows what that merge brought in, so a secret already on the base
# branch can be reported on such a PR (it is a real finding either way).
log_opts="$log_opts --diff-merges=first-parent"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Pick the allowlist config. In pr mode it comes from the base commit; otherwise
# from the checked-out tree (the default branch, which has been reviewed).
config="$work/config.toml"
ignore_dir="$work/ignore"
mkdir -p "$ignore_dir"
have_config=0
if [ "$mode" = "pr" ]; then
  if git -C "$repo" cat-file -e "${base}:.gitleaks.toml" 2>/dev/null; then
    git -C "$repo" show "${base}:.gitleaks.toml" > "$config"; have_config=1
    cc=0; python3 "$here/gitleaks-config-check.py" "$config" || cc=$?
    [ "$cc" -eq 0 ] || die "refusing the base branch's .gitleaks.toml in pr mode (see above)"
  fi
  if git -C "$repo" cat-file -e "${base}:.gitleaksignore" 2>/dev/null; then
    git -C "$repo" show "${base}:.gitleaksignore" > "$ignore_dir/.gitleaksignore"
  fi
  if git -C "$repo" diff --name-only "$base" "$head" -- .gitleaks.toml .gitleaksignore | grep -q .; then
    echo "gitleaks-scan: note: this PR changes .gitleaks.toml/.gitleaksignore; the scan uses the base branch's copy, so the change takes effect once merged"
  fi
else
  if [ -f "$repo/.gitleaks.toml" ]; then
    cp "$repo/.gitleaks.toml" "$config"; have_config=1
  fi
  if [ -f "$repo/.gitleaksignore" ]; then
    cp "$repo/.gitleaksignore" "$ignore_dir/.gitleaksignore"
  fi
fi
if [ "$have_config" -eq 0 ]; then
  printf '[extend]\nuseDefault = true\n' > "$config"
fi

# gitleaks also reads a .gitleaksignore from the root of the repo it scans. In pr
# mode that would be the PR's own copy, so scan a bare repository that borrows
# the clone's objects instead: it has no working tree, so only the base-branch
# ignore file in $ignore_dir applies.
scan_repo="$repo"
if [ "$mode" = "pr" ]; then
  scan_repo="$work/scan.git"
  git init -q --bare "$scan_repo"
  objects="$(git -C "$repo" rev-parse --path-format=absolute --git-path objects)"
  mkdir -p "$scan_repo/objects/info"
  printf '%s\n' "$objects" > "$scan_repo/objects/info/alternates"
fi

# gitleaks writes its raw report (which includes commit messages, unredacted)
# under $work. Only a report that has been sanitized is copied to $report, so a
# crash, a cancellation or a signal at any point leaves nothing unsanitized at
# the path the workflow uploads.
rm -f "$report"
raw="$work/raw-report.json"

rc=0
"$bin" git \
  --no-banner --no-color \
  --redact \
  --ignore-gitleaks-allow \
  --exit-code 2 \
  --config "$config" \
  --gitleaks-ignore-path "$ignore_dir" \
  --report-format json \
  --report-path "$raw" \
  --log-opts "$log_opts" \
  "$scan_repo" || rc=$?

if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
  die "gitleaks failed to run (exit $rc); treating the scan as failed"
fi
[ -f "$raw" ] || die "gitleaks wrote no report"

rrc=0
python3 "$here/gitleaks-report.py" "$raw" || rrc=$?
# 0 = clean, 3 = findings (report sanitized). Anything else, an uncaught
# exception (exit 1) or a signal included, means the report cannot be trusted:
# publish nothing.
if [ "$rrc" -ne 0 ] && [ "$rrc" -ne 3 ]; then
  die "could not process the gitleaks report (sanitizer exit $rrc)"
fi
cp "$raw" "$report"
if [ "$rc" -eq 2 ] || [ "$rrc" -eq 3 ]; then
  echo "gitleaks-scan: FAILED: secrets detected (values redacted). Rotate anything real; allowlist known test fixtures per docs/gitleaks.md." >&2
  exit 1
fi
echo "gitleaks-scan: clean ($mode scan)"
