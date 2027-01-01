#!/usr/bin/env bash
# gitleaks-scan.sh — run gitleaks over the right slice of git history.
#
# Usage:
#   gitleaks-scan.sh --mode pr   --base <sha> --head <sha> [options]
#   gitleaks-scan.sh --mode push --base <sha-or-empty> --head <sha> [options]
#   gitleaks-scan.sh --mode full [options]
#
# Modes:
#   pr    scan the PR or merge-group commits (<base>..<head>) AND the full
#         contents (with surrounding file context) of every file added or
#         modified in the resulting 3-way merge tree (<base> -> merge_tree,
#         plus --candidate tree when distinct), all under base-controlled policy
#   push  scan the pushed range <base>..<head>. A missing, all-zero or unknown
#         <base> (new branch, force-push) falls back to the whole history
#         reachable from <head>.
#   full  scan every commit reachable from any locally fetched ref (--all)
#
# Options:
#   --repo <dir>         repository to scan (default .)
#   --report <file>      redacted JSON report to write (default ./gitleaks-report.json)
#   --gitleaks <bin>     gitleaks binary (default: $GITLEAKS_BIN, else gitleaks on PATH)
#   --candidate <sha>    optional merge-commit SHA in pr mode (e.g. github.sha on
#                        pull_request) whose tree is also policy-validated and
#                        content-scanned against <base> under <base>'s policy
#
# Security & completeness controls:
#   * Always runs gitleaks with --redact, --platform none, and
#     --ignore-gitleaks-allow (inline "gitleaks:allow" cannot self-approve).
#   * Rejects shallow clones across all modes and sets GIT_NO_REPLACE_OBJECTS=1.
#   * Scans an isolated bare repository initialized with the source repository's
#     exact object format (sha1 or sha256), with --attr-source set to the empty
#     tree, core.attributesFile=/dev/null, GIT_ATTR_NOSYSTEM=1, --no-ext-diff,
#     and --no-textconv so .gitattributes binary/-diff settings cannot hide text.
#   * Disables rename detection (--no-renames) and diffs merges against their
#     first parent (--diff-merges=first-parent).
#   * Verifies both a preflight git log --binary read AND clean exit 0 + empty
#     stderr of the exact git child process(es) spawned by gitleaks itself.
#   * Validates active and candidate .gitleaksignore files completely (preventing
#     silent truncation at Go bufio.Scanner's 64 KiB token limit).
#   * In pr mode, active suppressions come strictly from <base>, while candidate
#     policy is validated and merged contents are scanned across <head>, the
#     3-way merge tree, and --candidate.
#
# Exits 0 when clean, 1 on any finding, 2 on bad usage or an error.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "gitleaks-scan: $*" >&2; exit 2; }

mode="" base="" head="" candidate="" repo="." report="gitleaks-report.json"
bin="${GITLEAKS_BIN:-gitleaks}"
while [ $# -gt 0 ]; do
  case "$1" in
    --mode)      [ $# -ge 2 ] || die "missing value for $1"; mode="$2"; shift 2 ;;
    --base)      [ $# -ge 2 ] || die "missing value for $1"; base="$2"; shift 2 ;;
    --head)      [ $# -ge 2 ] || die "missing value for $1"; head="$2"; shift 2 ;;
    --candidate) [ $# -ge 2 ] || die "missing value for $1"; candidate="$2"; shift 2 ;;
    --repo)      [ $# -ge 2 ] || die "missing value for $1"; repo="$2"; shift 2 ;;
    --report)    [ $# -ge 2 ] || die "missing value for $1"; report="$2"; shift 2 ;;
    --gitleaks)  [ $# -ge 2 ] || die "missing value for $1"; bin="$2"; shift 2 ;;
    *) die "unknown option" ;;
  esac
done

unset GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML
export GIT_NO_REPLACE_OBJECTS=1
export GIT_ATTR_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null

[ -n "$bin" ] || die "gitleaks binary not found"
bin_path="$(type -P -- "$bin" 2>/dev/null)" || die "gitleaks binary not found"
case "$bin_path" in
  /*) ;;
  *) bin_path="$(cd "$(dirname "$bin_path")" && pwd)/$(basename "$bin_path")" ;;
esac
[ -x "$bin_path" ] || die "gitleaks binary is not executable"

real_git="$(type -P -- git 2>/dev/null)" || die "git binary not found"
case "$real_git" in
  /*) ;;
  *) real_git="$(cd "$(dirname "$real_git")" && pwd)/$(basename "$real_git")" ;;
esac

command -v python3 >/dev/null 2>&1 || die "python3 not found"
[ -n "$repo" ] && [ -d "$repo" ] || die "target repository path is not a directory"
repo="$(cd "$repo" && pwd)"
[ -n "$report" ] || die "--report must not be empty"
mkdir -p "$(dirname "$report")"
report="$(cd "$(dirname "$report")" && pwd)/$(basename "$report")"
"$real_git" -C "$repo" rev-parse --git-dir >/dev/null 2>&1 || die "target path is not a git repository"

if [ "$("$real_git" -C "$repo" rev-parse --is-shallow-repository 2>/dev/null || echo true)" != "false" ]; then
  die "shallow repository is not supported; check out with fetch-depth: 0"
fi

obj_format="$("$real_git" -C "$repo" rev-parse --show-object-format=storage 2>/dev/null || printf 'sha1')"
case "$obj_format" in
  sha1|sha256) ;;
  *) die "unsupported git object format" ;;
esac

is_sha() { [[ "$1" =~ ^[0-9a-fA-F]{7,64}$ ]]; }
is_zero() { [[ "$1" =~ ^0+$ ]]; }
has_commit() { "$real_git" -C "$repo" cat-file -e "$1^{commit}" 2>/dev/null; }
tree_entry_mode() {
  "$real_git" -C "$1" ls-tree "$2" -- "$3" 2>/dev/null | awk '{print $1; exit}'
}

case "$mode" in
  pr)
    is_sha "$base" || die "--base must be a commit sha in pr mode"
    is_sha "$head" || die "--head must be a commit sha in pr mode"
    has_commit "$base" || die "base commit $base is not in the clone; check out with fetch-depth: 0"
    has_commit "$head" || die "head commit $head is not in the clone; check out with fetch-depth: 0"
    base="$("$real_git" -C "$repo" rev-parse --verify "${base}^{commit}")"
    head="$("$real_git" -C "$repo" rev-parse --verify "${head}^{commit}")"
    if [ -n "$candidate" ]; then
      is_sha "$candidate" || die "--candidate must be a commit sha in pr mode"
      has_commit "$candidate" || die "candidate merge commit $candidate is not in the clone; check out with fetch-depth: 0"
      candidate="$("$real_git" -C "$repo" rev-parse --verify "${candidate}^{commit}")"
    fi
    ;;
  push)
    is_sha "$head" || die "--head must be a commit sha in push mode"
    has_commit "$head" || die "head commit $head is not in the clone; check out with fetch-depth: 0"
    head="$("$real_git" -C "$repo" rev-parse --verify "${head}^{commit}")"
    if [ -n "$base" ] && ! is_zero "$base" && is_sha "$base" && has_commit "$base"; then
      base="$("$real_git" -C "$repo" rev-parse --verify "${base}^{commit}")"
    else
      echo "gitleaks-scan: no usable push base; scanning all history reachable from $head"
      base=""
    fi
    ;;
  full) ;;
  *) die "--mode must be pr, push or full" ;;
esac

work="$(mktemp -d)"
work="$(cd "$work" && pwd)"
trap 'rm -rf "$work" "${report}.tmp"' EXIT

# Always scan an isolated bare repository initialized with the source repo's
# storage object format (sha1/sha256) and borrowing $repo's object store. This
# prevents working-tree .gitleaksignore, .gitattributes, .git/info/attributes
# and repository .git/config diff drivers from altering diffs in any mode.
scan_repo="$work/scan.git"
"$real_git" init -q --bare --object-format="$obj_format" "$scan_repo"
objects="$("$real_git" -C "$repo" rev-parse --path-format=absolute --git-path objects)"
mkdir -p "$scan_repo/objects/info"
printf '%s\n' "$objects" > "$scan_repo/objects/info/alternates"
empty_tree="$("$real_git" -C "$scan_repo" hash-object -t tree /dev/null)"

if [ "$mode" = "full" ]; then
  "$real_git" -C "$repo" for-each-ref --format='%(objectname) %(refname)' refs/ > "$scan_repo/packed-refs"
  head_oid="$("$real_git" -C "$repo" rev-parse --verify 'HEAD^{commit}' 2>/dev/null || true)"
  if [ -n "$head_oid" ]; then
    "$real_git" -C "$scan_repo" update-ref refs/scan/head "$head_oid"
  fi
fi

validate_ignore_file() {
  local ign_path="$1"
  local label="$2"
  local icc=0
  python3 -B "$here/gitleaks-config-check.py" --ignore "$ign_path" || icc=$?
  [ "$icc" -eq 0 ] || die "refusing .gitleaksignore ($label; see above)"
}

validate_candidate_tree() {
  local tree_ish="$1"
  local label="$2"
  local cand_toml_mode cand_ign_mode cand_cfg cand_ign_dir hcc hrc
  cand_toml_mode="$(tree_entry_mode "$scan_repo" "$tree_ish" .gitleaks.toml)"
  cand_ign_mode="$(tree_entry_mode "$scan_repo" "$tree_ish" .gitleaksignore)"
  cand_cfg="$work/cand-config.toml"
  cand_ign_dir="$work/cand-ignore"
  rm -rf "$cand_cfg" "$cand_ign_dir" "$work/empty-dir" "$work/cand-check.json"
  mkdir -p "$cand_ign_dir"

  if [ -n "$cand_toml_mode" ]; then
    case "$cand_toml_mode" in
      100644|100755) ;;
      *) die "candidate .gitleaks.toml ($label) is not a regular file (mode $cand_toml_mode)" ;;
    esac
    "$real_git" -C "$scan_repo" show "${tree_ish}:.gitleaks.toml" > "$cand_cfg"
    hcc=0; python3 -B "$here/gitleaks-config-check.py" "$cand_cfg" || hcc=$?
    [ "$hcc" -eq 0 ] || die "candidate .gitleaks.toml ($label) failed policy validation (see above)"
  else
    printf '[extend]\nuseDefault = true\n' > "$cand_cfg"
  fi

  if [ -n "$cand_ign_mode" ]; then
    case "$cand_ign_mode" in
      100644|100755) ;;
      *) die "candidate .gitleaksignore ($label) is not a regular file (mode $cand_ign_mode)" ;;
    esac
    "$real_git" -C "$scan_repo" show "${tree_ish}:.gitleaksignore" > "$cand_ign_dir/.gitleaksignore"
    validate_ignore_file "$cand_ign_dir/.gitleaksignore" "$label"
  fi

  if [ -n "$cand_toml_mode" ] || [ -n "$cand_ign_mode" ]; then
    mkdir -p "$work/empty-dir"
    hrc=0
    (
      cd "$work/empty-dir"
      "$bin_path" dir \
        --no-banner --no-color \
        --config "$cand_cfg" \
        --gitleaks-ignore-path "$cand_ign_dir" \
        --report-format json \
        --report-path "$work/cand-check.json" \
        "$work/empty-dir"
    ) >/dev/null 2>&1 || hrc=$?
    [ "$hrc" -eq 0 ] || die "candidate gitleaks config/ignore ($label) is rejected by gitleaks (exit $hrc)"
  fi
}

make_synth_commit() {
  local tree_oid="$1"
  shift
  GIT_AUTHOR_NAME=gitleaks-scan \
  GIT_AUTHOR_EMAIL=scan@invalid \
  GIT_COMMITTER_NAME=gitleaks-scan \
  GIT_COMMITTER_EMAIL=scan@invalid \
  GIT_AUTHOR_DATE='1970-01-01T00:00:00Z' \
  GIT_COMMITTER_DATE='1970-01-01T00:00:00Z' \
  "$real_git" -C "$scan_repo" commit-tree "$tree_oid" "$@" -m "prospective-merge"
}

build_changed_tree() {
  # Build a tree containing the full post-merge blob for every path added,
  # modified or type-changed between $1 (base) and $2 (target tree), excluding
  # untouched base files. Diffing this tree against $empty_tree feeds full
  # surrounding file context to multiline rules (e.g. kubernetes-secret-yaml).
  local from_ref="$1"
  local to_ref="$2"
  local idx_file="$work/changed.idx"
  rm -f "$idx_file"
  local brc=0
  python3 -B -c '
import subprocess, sys
git_bin, repo_dir, from_ref, to_ref = sys.argv[1:5]
raw = subprocess.check_output(
    [git_bin, "-C", repo_dir, "diff-tree", "-r", "--no-renames", "--diff-filter=AMT", "-z", from_ref, to_ref],
    stderr=subprocess.DEVNULL,
)
if not raw:
    sys.exit(0)
parts = raw.split(b"\x00")
if parts and parts[-1] == b"":
    parts.pop()
out = bytearray()
for i in range(0, len(parts), 2):
    fields = parts[i].decode("ascii").lstrip(":").split(" ")
    new_mode, new_oid = fields[1], fields[3]
    out.extend(f"{new_mode} {new_oid} 0\t".encode("ascii") + parts[i + 1] + b"\x00")
sys.stdout.buffer.write(out)
' "$real_git" "$scan_repo" "$from_ref" "$to_ref" \
    | GIT_INDEX_FILE="$idx_file" "$real_git" -C "$scan_repo" update-index -z --index-info 2>/dev/null || brc=$?
  [ "$brc" -eq 0 ] || die "cannot construct changed-file tree (missing or corrupt git object)"
  if [ -f "$idx_file" ]; then
    local tree_out=""
    tree_out="$(GIT_INDEX_FILE="$idx_file" "$real_git" -C "$scan_repo" write-tree 2>/dev/null)" || die "cannot write changed-file tree"
    rm -f "$idx_file"
    printf '%s\n' "$tree_out"
  else
    printf '%s\n' "$empty_tree"
  fi
}

config="$work/config.toml"
ignore_dir="$work/ignore"
mkdir -p "$ignore_dir"
have_config=0
log_args=()
run_cwd="$scan_repo"
synth_merge_commit=""
synth_cand_commit=""

if [ "$mode" = "pr" ]; then
  toml_mode="$(tree_entry_mode "$scan_repo" "$base" .gitleaks.toml)"
  if [ -n "$toml_mode" ]; then
    case "$toml_mode" in
      100644|100755) ;;
      *) die "refusing non-regular .gitleaks.toml (mode $toml_mode) on base commit $base" ;;
    esac
    "$real_git" -C "$scan_repo" show "${base}:.gitleaks.toml" > "$config"; have_config=1
    cc=0; python3 -B "$here/gitleaks-config-check.py" "$config" || cc=$?
    [ "$cc" -eq 0 ] || die "refusing the base branch's .gitleaks.toml in pr mode (see above)"
  fi
  ign_mode="$(tree_entry_mode "$scan_repo" "$base" .gitleaksignore)"
  if [ -n "$ign_mode" ]; then
    case "$ign_mode" in
      100644|100755) ;;
      *) die "refusing non-regular .gitleaksignore (mode $ign_mode) on base commit $base" ;;
    esac
    "$real_git" -C "$scan_repo" show "${base}:.gitleaksignore" > "$ignore_dir/.gitleaksignore"
    validate_ignore_file "$ignore_dir/.gitleaksignore" "base commit"
  fi

  validate_candidate_tree "$head" "head commit"

  mt_rc=0
  mt_out="$("$real_git" -C "$scan_repo" merge-tree --write-tree "$base" "$head" 2>/dev/null)" || mt_rc=$?
  if [ "$mt_rc" -ne 0 ]; then
    die "cannot compute a clean merge tree between base ($base) and head ($head); resolve merge conflicts against base"
  fi
  merge_tree="$(printf '%s\n' "$mt_out" | head -n 1)"
  head_tree="$("$real_git" -C "$scan_repo" rev-parse --verify "${head}^{tree}")"
  if [ "$merge_tree" != "$head_tree" ]; then
    validate_candidate_tree "$merge_tree" "prospective merge tree"
  fi

  cand_tree=""
  if [ -n "$candidate" ]; then
    cand_tree="$("$real_git" -C "$scan_repo" rev-parse --verify "${candidate}^{tree}")"
    if [ "$cand_tree" != "$head_tree" ] && [ "$cand_tree" != "$merge_tree" ]; then
      validate_candidate_tree "$cand_tree" "candidate merge commit"
    fi
  fi

  # Scan BOTH the per-commit PR history (base..head) AND the full contents (with
  # surrounding file context) of every file added/modified/type-changed in the
  # resulting merge tree(s) compared to <base>, all under base-controlled policy.
  # Diffing changed_tree against an empty-tree first parent emits 100% of each
  # changed file's lines as additions so multiline context rules match single-line
  # credential updates inside existing manifests.
  empty_commit="$(make_synth_commit "$empty_tree")"
  if [ "$base" = "$head" ]; then
    if [ -n "$cand_tree" ] && [ "$cand_tree" != "$head_tree" ]; then
      changed_cand_tree="$(build_changed_tree "$base" "$cand_tree")"
      synth_cand_commit="$(make_synth_commit "$changed_cand_tree" -p "$empty_commit")"
      log_args=("$synth_cand_commit" "^${empty_commit}")
    else
      log_args=("${base}..${head}")
    fi
  else
    changed_merge_tree="$(build_changed_tree "$base" "$merge_tree")"
    synth_merge_commit="$(make_synth_commit "$changed_merge_tree" -p "$empty_commit" -p "$head")"
    synth_tip="$synth_merge_commit"
    if [ -n "$cand_tree" ] && [ "$cand_tree" != "$merge_tree" ]; then
      changed_cand_tree="$(build_changed_tree "$base" "$cand_tree")"
      synth_cand_commit="$(make_synth_commit "$changed_cand_tree" -p "$empty_commit" -p "$synth_tip")"
      synth_tip="$synth_cand_commit"
    fi
    log_args=("${base}..${synth_tip}" "^${empty_commit}")
  fi

  mb="$("$real_git" -C "$scan_repo" merge-base "$base" "$head" 2>/dev/null || printf '%s' "$base")"
  if [ -n "$("$real_git" -C "$scan_repo" diff --name-only "$mb" "$head" -- .gitleaks.toml .gitleaksignore)" ]; then
    echo "gitleaks-scan: note: this PR changes .gitleaks.toml/.gitleaksignore; candidate syntax passed, and the scan uses the base branch's copy so allowlist changes take effect once merged"
  fi
else
  # In push/full modes run with cwd=$repo so relative [extend] path resolves
  # against $repo, while still passing the isolated bare $scan_repo to gitleaks.
  run_cwd="$repo"
  if [ -L "$repo/.gitleaks.toml" ] || { [ -e "$repo/.gitleaks.toml" ] && [ ! -f "$repo/.gitleaks.toml" ]; }; then
    die "refusing non-regular .gitleaks.toml"
  fi
  if [ -f "$repo/.gitleaks.toml" ]; then
    cp "$repo/.gitleaks.toml" "$config"; have_config=1
  fi
  if [ -L "$repo/.gitleaksignore" ] || { [ -e "$repo/.gitleaksignore" ] && [ ! -f "$repo/.gitleaksignore" ]; }; then
    die "refusing non-regular .gitleaksignore"
  fi
  if [ -f "$repo/.gitleaksignore" ]; then
    cp "$repo/.gitleaksignore" "$ignore_dir/.gitleaksignore"
    validate_ignore_file "$ignore_dir/.gitleaksignore" "active repository"
  fi
  if [ "$mode" = "push" ]; then
    if [ -n "$base" ]; then
      log_args=("${base}..${head}")
    else
      log_args=("$head")
    fi
  else
    log_args=("--all")
  fi
fi

if [ "$have_config" -eq 0 ]; then
  printf '[extend]\nuseDefault = true\n' > "$config"
fi

log_args+=("--diff-merges=first-parent" "--no-renames" "--no-ext-diff" "--no-textconv")
log_opts="${log_args[*]}"

# Preflight: positively verify full binary+text history readability before gitleaks.
git_rc=0
"$real_git" --attr-source="$empty_tree" -c core.attributesFile=/dev/null \
  -C "$scan_repo" log -p --binary -U0 "${log_args[@]}" >/dev/null 2>"$work/git-log.err" || git_rc=$?
if [ "$git_rc" -ne 0 ] || [ -s "$work/git-log.err" ]; then
  die "git history preflight read failed (exit $git_rc); refusing to treat an incomplete scan as clean"
fi

# Wrap the actual git child process(es) spawned by gitleaks itself: enforces
# empty-tree diff attributes on every git child and records a per-child
# completion stamp so a silent mid-scan termination fails closed.
mkdir -p "$work/gitwrap" "$work/git-stamps"
cat <<'EOF' > "$work/gitwrap/git"
#!/usr/bin/env bash
set -uo pipefail
export PATH="$GITLEAKS_ORIG_PATH"
stamp="$(mktemp "$GITLEAKS_GIT_STAMP_DIR/call.XXXXXX")"
printf 'running\n' > "$stamp"
rc=0
"$GITLEAKS_REAL_GIT" --attr-source="$GITLEAKS_EMPTY_TREE" -c core.attributesFile=/dev/null "$@" 2>"$stamp.err" || rc=$?
if [ -s "$stamp.err" ]; then
  cat "$stamp.err" >&2
fi
if [ "$rc" -eq 0 ] && [ ! -s "$stamp.err" ]; then
  printf 'ok\n' > "$stamp"
else
  printf 'fail:%s\n' "$rc" > "$stamp"
fi
exit "$rc"
EOF
chmod +x "$work/gitwrap/git"

rm -f "$report" "${report}.tmp"
raw="$work/raw-report.json"
orig_path="$PATH"

rc=0
(
  cd "$run_cwd"
  PATH="$work/gitwrap:$orig_path" \
  GITLEAKS_ORIG_PATH="$orig_path" \
  GITLEAKS_REAL_GIT="$real_git" \
  GITLEAKS_EMPTY_TREE="$empty_tree" \
  GITLEAKS_GIT_STAMP_DIR="$work/git-stamps" \
  "$bin_path" git \
    --no-banner --no-color \
    --platform none \
    --redact \
    --ignore-gitleaks-allow \
    --exit-code 2 \
    --config "$config" \
    --gitleaks-ignore-path "$ignore_dir" \
    --report-format json \
    --report-path "$raw" \
    --log-opts "$log_opts" \
    "$scan_repo"
) >"$work/gitleaks.out" 2>&1 || rc=$?

if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
  die "gitleaks failed to run (exit $rc); treating the scan as failed"
fi
if grep -Eq '^(panic:|fatal error:|([0-9]{1,2}:[0-9]{2}(AM|PM)|[0-9TZ:.+-]+)[[:space:]]+(ERR|FTL)([[:space:]]|$)|(ERR|FTL)([[:space:]]|$))' "$work/gitleaks.out"; then
  die "gitleaks logged a scan error; refusing to trust a potentially incomplete report"
fi

shopt -s nullglob
stamps=("$work/git-stamps"/call.*)
shopt -u nullglob
producer_count=0
for st in "${stamps[@]}"; do
  case "$st" in *.err) continue ;; esac
  producer_count=$((producer_count + 1))
  if [ "$(cat "$st" 2>/dev/null || true)" != "ok" ]; then
    die "gitleaks' git child producer did not complete cleanly; refusing to trust an incomplete scan"
  fi
done
[ "$producer_count" -gt 0 ] || die "gitleaks completed without running a git history producer"

[ -f "$raw" ] || die "gitleaks wrote no report"

rrc=0
GITLEAKS_MERGE_TREE_COMMIT="$synth_merge_commit" \
GITLEAKS_CANDIDATE_TREE_COMMIT="$synth_cand_commit" \
  python3 -B "$here/gitleaks-report.py" "$raw" || rrc=$?
if [ "$rrc" -ne 0 ] && [ "$rrc" -ne 3 ]; then
  die "could not process the gitleaks report (sanitizer exit $rrc)"
fi
cp "$raw" "${report}.tmp"
mv -f "${report}.tmp" "$report"
if [ "$rc" -eq 2 ] || [ "$rrc" -eq 3 ]; then
  echo "gitleaks-scan: FAILED: secrets detected (values redacted). Rotate anything real; allowlist known test fixtures per docs/gitleaks.md." >&2
  exit 1
fi
echo "gitleaks-scan: clean ($mode scan)"
