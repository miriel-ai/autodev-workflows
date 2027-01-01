#!/usr/bin/env bash
# Tests for scripts/gitleaks-scan.sh, gitleaks-report.py, gitleaks-config-check.py
# and install-gitleaks.sh.
#
# Usage: scripts/tests/test-gitleaks.sh
# Uses $GITLEAKS_BIN when set; otherwise installs the pinned gitleaks via
# install-gitleaks.sh (needs network), which also exercises the installer.
#
# The "secret" is gitleaks' own documented fake AWS key. It is assembled at
# runtime from two halves so this file never contains it verbatim (and so
# scanning this repo does not flag the tests). It is not a real credential.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
scripts="$(cd "$here/.." && pwd)"
scan="$scripts/gitleaks-scan.sh"
FAKE_KEY="AKIA""LALEMEL33243OLIA"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

pass=0 fail=0
ok()   { pass=$((pass + 1)); echo "ok   - $1"; }
bad()  { fail=$((fail + 1)); echo "FAIL - $1"; }
check() { # check <name> <expected-rc> <actual-rc>
  if [ "$3" -eq "$2" ]; then ok "$1"; else bad "$1 (expected rc $2, got $3)"; echo "---- output ----"; cat "$tmp/out" 2>/dev/null; echo "----------------"; fi
}

# --- gitleaks binary ---------------------------------------------------------
if [ -n "${GITLEAKS_BIN:-}" ]; then
  bin="$GITLEAKS_BIN"
else
  if bash "$scripts/install-gitleaks.sh" "$tmp/bin" >"$tmp/out" 2>&1; then
    ok "installer: pinned release downloads and passes its checksum"
  else
    bad "installer: pinned release did not install"; cat "$tmp/out"; exit 1
  fi
  bin="$tmp/bin/gitleaks"
fi
export GITLEAKS_BIN="$bin"

# --- helpers -----------------------------------------------------------------
new_repo() { # new_repo <dir>
  rm -rf "$1"; mkdir -p "$1"
  git -C "$1" init -q -b main
  git -C "$1" config user.name "Test Author"
  git -C "$1" config user.email "author@example.test"
  git -C "$1" config commit.gpgsign false
  echo "# test" > "$1/README.md"
  git -C "$1" add -A && git -C "$1" commit -q -m "initial"
}
commit() { # commit <dir> <path> <content> [msg]
  mkdir -p "$(dirname "$1/$2")"
  printf '%s\n' "$3" > "$1/$2"
  git -C "$1" add -A && git -C "$1" commit -q -m "${4:-change $2}"
}
sha() { git -C "$1" rev-parse "$2"; }
run() { # run <args...>: runs the scanner, sets rc, output in $tmp/out
  rc=0; "$scan" "$@" >"$tmp/out" 2>&1 || rc=$?
}
leak_line() { echo "aws_access_key_id = $FAKE_KEY"; }

# --- 1. clean PR and empty range pass ----------------------------------------
r="$tmp/r1"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" app.txt "hello world"
head1="$(sha "$r" HEAD)"
run --mode pr --base "$base" --head "$head1" --repo "$r" --report "$tmp/rep1.json"
check "clean PR passes" 0 "$rc"
[ "$(python3 -B -c 'import json,sys;print(len(json.load(open(sys.argv[1]))))' "$tmp/rep1.json")" = "0" ] \
  && ok "clean PR writes an empty report" || bad "clean PR report not empty"
run --mode pr --base "$head1" --head "$head1" --repo "$r" --report "$tmp/rep1e.json"
check "empty PR range (base == head) passes" 0 "$rc"

# --- 2. fake AWS key in the PR fails, redacted -------------------------------
r="$tmp/r2"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" config.txt "$(leak_line)"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep2.json"
check "PR adding the fake AWS key fails" 1 "$rc"
grep -q '"RuleID": "aws-access-token"' "$tmp/rep2.json" && ok "report preserves trusted built-in aws-access-token RuleID" || bad "report missing built-in rule id"
if grep -rqF "$FAKE_KEY" "$tmp/out" "$tmp/rep2.json"; then bad "secret value leaked into output or report"; else ok "secret value is absent from output and report"; fi
if grep -Eq '"Email"|"Author"|"Match"|"Message"|"Description"|"Tags"' "$tmp/rep2.json"; then bad "report still carries dropped metadata fields"; else ok "report drops Author/Email/Match/Message/Description/Tags"; fi
grep -Eq '^::error line=1,title=gitleaks aws-access-token::Possible secret \(aws-access-token\) in commit [0-9a-f]{12} \(path#[0-9a-f]{16}:1\)\.' "$tmp/out" \
  && ok "emits an opaque-location line annotation" || bad "no opaque-location annotation emitted"

# --- 2b. sibling credential in curl Match line is omitted from sanitized report
# Assemble the command from pieces so scanning this test file itself never flags curl-auth-user.
r="$tmp/r2b"; new_repo "$r"; base="$(sha "$r" HEAD)"
curl_cmd="cu""rl"
u_flag="-""u"
commit "$r" run.sh "$curl_cmd -H \"Authorization: Bearer $FAKE_KEY\" $u_flag demo_user:demo_placeholder_value https://example.test/api"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep2b.json"
check "curl with Authorization header and -u fails" 1 "$rc"
if grep -rqF "$FAKE_KEY" "$tmp/out" "$tmp/rep2b.json"; then bad "Authorization token leaked via Match into report"; else ok "Authorization token in sibling header is absent from sanitized report"; fi

# --- 2c. credential embedded in file path / symlink path is redacted ---------
r="$tmp/r2c"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" "keys/${FAKE_KEY}.txt" "$(leak_line)" "secret in path"
ln -s "keys/${FAKE_KEY}.txt" "$r/link-${FAKE_KEY}.txt"
git -C "$r" add -A && git -C "$r" commit -q -m "add symlink with secret path"
rm -f "$tmp/sum2c.md"
rc=0
GITHUB_STEP_SUMMARY="$tmp/sum2c.md" "$scan" --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep2c.json" >"$tmp/out" 2>&1 || rc=$?
check "PR with credential in file and symlink paths fails" 1 "$rc"
if grep -rqF "$FAKE_KEY" "$tmp/out" "$tmp/rep2c.json" "$tmp/sum2c.md"; then
  bad "credential in file/symlink path leaked into annotation, summary, or report"
else
  ok "credential in file/symlink path is absent from annotation, summary, and report"
fi
python3 -B -c '
import json, re, sys
items = json.load(open(sys.argv[1]))
assert items and all(re.fullmatch(r"path#[0-9a-f]{16}", i["File"]) for i in items), items
assert all(re.search(r":path#[0-9a-f]{16}:", i["Fingerprint"]) for i in items), items
' "$tmp/rep2c.json" && ok "report File and Fingerprint use opaque path#<sha256> digests" || bad "report path fields not opaque"

# --- 2d. custom rule metadata (id, description, tags) is redacted on CI ------
r="$tmp/r2d"; new_repo "$r"
commit "$r" .gitleaks.toml "[extend]
useDefault = true

[[rules]]
id = \"rule-${FAKE_KEY}\"
description = \"desc-${FAKE_KEY}\"
regex = '''CUSTOM_TRIGGER_[0-9]{6}'''
tags = [\"tag-${FAKE_KEY}\"]" "add custom rule"
base="$(sha "$r" HEAD)"
commit "$r" app.txt "token = CUSTOM_TRIGGER_123456" "trigger custom rule"
r2d_head="$(sha "$r" HEAD)"
rm -f "$tmp/sum2d.md"
rc=0
GITHUB_STEP_SUMMARY="$tmp/sum2d.md" "$scan" --mode pr --base "$base" --head "$r2d_head" --repo "$r" --report "$tmp/rep2d.json" >"$tmp/out" 2>&1 || rc=$?
check "custom rule match fails the scan" 1 "$rc"
if grep -rqF "$FAKE_KEY" "$tmp/out" "$tmp/rep2d.json" "$tmp/sum2d.md"; then
  bad "sensitive text in custom rule id/description/tags leaked to CI outputs"
else
  ok "custom rule id/description/tags text is absent from annotation, summary, and report"
fi
python3 -B -c '
import json, re, sys
items = json.load(open(sys.argv[1]))
head_sha = sys.argv[2]
assert {i["Commit"] for i in items} == {head_sha, "merge-tree"}, items
assert all(re.fullmatch(r"custom-rule#[0-9a-f]{16}", i["RuleID"]) for i in items), items
assert all("Description" not in i and "Tags" not in i for i in items), items
' "$tmp/rep2d.json" "$r2d_head" && ok "custom RuleID uses custom-rule#<sha256>, omits Description/Tags, and retains commit + merge-tree records" || bad "custom RuleID or snapshot records unexpected"

# --- 3. key added then removed within the PR still fails ---------------------
r="$tmp/r3"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" config.txt "$(leak_line)"
commit "$r" config.txt "removed" "remove key"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep3.json"
check "key removed in a later PR commit still fails (history is scanned)" 1 "$rc"

# --- 4. key only in base history: PR passes, full scan fails -----------------
r="$tmp/r4"; new_repo "$r"
commit "$r" old.txt "$(leak_line)"; commit "$r" old.txt "gone" "remove key"
base="$(sha "$r" HEAD)"; commit "$r" app.txt "hello"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep4.json"
check "PR range excludes secrets already in base history" 0 "$rc"
run --mode full --repo "$r" --report "$tmp/rep4f.json"
check "full scan finds the secret in old history" 1 "$rc"

# --- 5. push mode ------------------------------------------------------------
r="$tmp/r5"; new_repo "$r"; before="$(sha "$r" HEAD)"
commit "$r" config.txt "$(leak_line)"
run --mode push --base "$before" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep5.json"
check "push range containing the key fails" 1 "$rc"
run --mode push --base 0000000000000000000000000000000000000000 --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep5b.json"
check "push with an all-zero base scans all history and fails" 1 "$rc"
run --mode push --base deadbeefdeadbeefdeadbeefdeadbeefdeadbeef --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep5c.json"
check "push with an unknown base scans all history and fails" 1 "$rc"
r="$tmp/r5d"; new_repo "$r"; before="$(sha "$r" HEAD)"; commit "$r" app.txt "ok"
run --mode push --base "$before" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep5d.json"
check "clean push passes" 0 "$rc"

# --- 6. allowlisting via .gitleaks.toml (push mode reads the checked-out copy)
r="$tmp/r6"; new_repo "$r"; before="$(sha "$r" HEAD)"
commit "$r" testdata/fixture.txt "$(leak_line)"
run --mode push --base "$before" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep6a.json"
check "fixture without an allowlist fails" 1 "$rc"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
description = "gitleaks fake-AWS-key fixture"
paths = ['"'''"'testdata/.*'"'''"']' "add allowlist"
run --mode push --base "$before" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep6b.json"
check "same fixture passes once .gitleaks.toml allowlists its path" 0 "$rc"
commit "$r" src/real.txt "$(leak_line)" "key outside the allowlisted path"
run --mode push --base "$before" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep6c.json"
check "allowlist is narrow: the same key elsewhere still fails" 1 "$rc"

# --- 6b. relative [extend] path in push and full modes from outside $repo -----
r="$tmp/r6b"; new_repo "$r"; before="$(sha "$r" HEAD)"
commit "$r" config/gl.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']' "shared config"
commit "$r" .gitleaks.toml '[extend]
path = "config/gl.toml"' "extend relative path"
commit "$r" testdata/fixture.txt "$(leak_line)" "add fixture"
mkdir -p "$tmp/outside/relbin"
cp "$bin" "$tmp/outside/relbin/gitleaks"
rc=0
(cd "$tmp/outside" && "$scan" --mode push --base "$before" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep6d.json" --gitleaks "./relbin/gitleaks") >"$tmp/out" 2>&1 || rc=$?
check "push mode resolves relative [extend] path against --repo from another cwd" 0 "$rc"
rc=0
(cd "$tmp/outside" && "$scan" --mode full --repo "$r" --report "$tmp/rep6e.json" --gitleaks "./relbin/gitleaks") >"$tmp/out" 2>&1 || rc=$?
check "full mode resolves relative [extend] path against --repo from another cwd" 0 "$rc"

# --- 6c. moving an unchanged file out of an allowlisted path fails -----------
r="$tmp/r6c"; new_repo "$r"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']' "allowlist testdata only"
commit "$r" testdata/fixture.txt "$(leak_line)" "fixture on base"
base="$(sha "$r" HEAD)"
mkdir -p "$r/src"
git -C "$r" mv testdata/fixture.txt src/moved.txt
git -C "$r" commit -q -m "pure rename out of allowlisted directory"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep6f.json"
check "pure git mv of an unchanged fixture out of an allowlisted path fails" 1 "$rc"

# --- 6d. divergent rename on PR + secret edit on base fails on merge delta ---
r="$tmp/r6d"; new_repo "$r"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']' "allowlist testdata only"
commit "$r" testdata/fixture.txt "$(printf 'header = 1\nline2\nline3\nline4\nfooter = 1')" "clean fixture at M0"
git -C "$r" checkout -q -b feat
mkdir -p "$r/src"
git -C "$r" mv testdata/fixture.txt src/moved.txt
git -C "$r" commit -q -m "PR moves clean file out of allowlisted path"
div_rename_head="$(sha "$r" HEAD)"
git -C "$r" checkout -q main
m0_before="$(sha "$r" HEAD)"
commit "$r" testdata/fixture.txt "$(printf 'header = 1\nline2\nline3\nline4\n%s' "$(leak_line)")" "base adds fixture secret under allowlisted path"
div_rename_base="$(sha "$r" HEAD)"
run --mode push --base "$m0_before" --head "$div_rename_base" --repo "$r" --report "$tmp/rep6d_base.json"
check "control: base edit inside allowlisted testdata/ passes push scan" 0 "$rc"
run --mode pr --base "$div_rename_base" --head "$div_rename_head" --repo "$r" --report "$tmp/rep6d_pr.json"
check "divergent PR rename + base secret edit fails when merged destination is unallowlisted" 1 "$rc"
if grep -rqF "$FAKE_KEY" "$tmp/out" "$tmp/rep6d_pr.json"; then bad "secret leaked in merge-delta finding"; else ok "merge-delta finding redacts secret and path"; fi

# Distinct --candidate merge commit carrying a secret at an unallowlisted path also fails:
r="$tmp/r6cand"; new_repo "$r"; c_base="$(sha "$r" HEAD)"
commit "$r" app.txt "clean pr commit"; c_head="$(sha "$r" HEAD)"
git -C "$r" checkout -q -b cand_branch "$c_base"
commit "$r" app.txt "$(leak_line)" "candidate merge commit with secret"
c_cand="$(sha "$r" HEAD)"
run --mode pr --base "$c_base" --head "$c_head" --candidate "$c_cand" --repo "$r" --report "$tmp/rep6cand.json"
check "distinct --candidate merge tree containing a secret fails" 1 "$rc"

# Single-line credential update inside an existing multiline manifest (where
# kind: Secret and data: lines are unchanged on base) is detected via full-file
# changed-tree context:
r="$tmp/r6k8s"; new_repo "$r"
k8s_kind="Sec""ret"
k8s_b64="$(printf '%s' "$FAKE_KEY" | base64 | tr -d '\n')"
commit "$r" deploy/secret.yaml "$(printf 'apiVersion: v1\nkind: %s\nmetadata:\n  name: demo\ntype: Opaque\ndata:\n  api_key: ""\n' "$k8s_kind")" "clean manifest skeleton on base"
k8s_base="$(sha "$r" HEAD)"
commit "$r" deploy/secret.yaml "$(printf 'apiVersion: v1\nkind: %s\nmetadata:\n  name: demo\ntype: Opaque\ndata:\n  api_key: "%s"\n' "$k8s_kind" "$k8s_b64")" "update only the data value line"
k8s_head="$(sha "$r" HEAD)"
run --mode pr --base "$k8s_base" --head "$k8s_head" --repo "$r" --report "$tmp/rep6k8s.json"
check "single-line credential update inside existing Kubernetes Secret YAML manifest fails" 1 "$rc"
grep -q '"RuleID": "kubernetes-secret-yaml"' "$tmp/rep6k8s.json" && ok "detects kubernetes-secret-yaml using surrounding file context" || bad "missing kubernetes-secret-yaml finding"
if grep -rqE "$FAKE_KEY|$k8s_b64" "$tmp/out" "$tmp/rep6k8s.json"; then bad "k8s secret value leaked"; else ok "k8s secret value is absent from output and report"; fi

# Same-coordinate findings across PR history, merge-tree, and candidate-merge are all retained:
FAKE_KEY_B="AKIA""LALEMEL33243OLIB"
FAKE_KEY_C="AKIA""LALEMEL33243OLIC"
r="$tmp/r6samecoord"; new_repo "$r"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']' "allowlist testdata"
commit "$r" testdata/fixture.txt "$(printf 'placeholder = 00000000000000000000\nline2\nline3\nline4\nfooter')" "clean fixture"
git -C "$r" checkout -q -b feat
commit "$r" src/moved.txt "aws_access_key_id = $FAKE_KEY" "historical commit cred A at line 1"
hist_c1="$(sha "$r" HEAD)"
git -C "$r" rm -q src/moved.txt
mkdir -p "$r/src"
git -C "$r" mv testdata/fixture.txt src/moved.txt
git -C "$r" commit -q -m "replace src/moved.txt with clean moved fixture"
same_head="$(sha "$r" HEAD)"
git -C "$r" checkout -q main
commit "$r" testdata/fixture.txt "$(printf 'aws_access_key_id = %s\nline2\nline3\nline4\nfooter' "$FAKE_KEY_B")" "base puts cred B at line 1 inside testdata"
same_base="$(sha "$r" HEAD)"
git -C "$r" checkout -q -b cand_same "$same_base"
commit "$r" src/moved.txt "aws_access_key_id = $FAKE_KEY_C" "candidate merge puts cred C at line 1"
same_cand="$(sha "$r" HEAD)"
rm -f "$tmp/sum6same.md"
rc=0
GITHUB_STEP_SUMMARY="$tmp/sum6same.md" "$scan" --mode pr --base "$same_base" --head "$same_head" --candidate "$same_cand" --repo "$r" --report "$tmp/rep6same.json" >"$tmp/out" 2>&1 || rc=$?
check "same-coordinate findings across history, merge-tree and candidate-merge fail scan" 1 "$rc"
if grep -rqE "$FAKE_KEY|$FAKE_KEY_B|$FAKE_KEY_C" "$tmp/out" "$tmp/rep6same.json" "$tmp/sum6same.md"; then
  bad "one of the three distinct credentials leaked"
else
  ok "all three distinct credentials at identical coordinates are redacted"
fi
python3 -B -c '
import json, sys
items = json.load(open(sys.argv[1]))
c1 = sys.argv[2]
commits = [i["Commit"] for i in items]
assert set(commits) == {c1, "merge-tree", "candidate-merge"}, items
coords = {(i["File"], i["RuleID"], i["StartLine"], i["StartColumn"], i["EndColumn"]) for i in items}
assert len(coords) == 1, coords
' "$tmp/rep6same.json" "$hist_c1" && ok "retains separate records for history commit, merge-tree and candidate-merge at identical coordinates" || bad "dropped same-coordinate snapshot finding"

# --- 6e. .gitattributes binary/-diff cannot hide plain-text secrets ----------
r="$tmp/r6attr"; new_repo "$r"; attr_base="$(sha "$r" HEAD)"
commit "$r" .gitattributes "$(printf '*.secret binary\n*.cfg -diff')" "mark plain-text extensions binary/-diff"
commit "$r" app.secret "$(leak_line)" "plain-text secret marked binary"
attr_head="$(sha "$r" HEAD)"
run --mode pr --base "$attr_base" --head "$attr_head" --repo "$r" --report "$tmp/rep6attr_pr.json"
check "pr mode detects plain-text secret despite .gitattributes binary/-diff" 1 "$rc"
run --mode push --base "$attr_base" --head "$attr_head" --repo "$r" --report "$tmp/rep6attr_push.json"
check "push mode detects plain-text secret despite .gitattributes binary/-diff" 1 "$rc"
run --mode full --repo "$r" --report "$tmp/rep6attr_full.json"
check "full mode detects plain-text secret despite .gitattributes binary/-diff" 1 "$rc"

# --- 6f. SHA-256 object-format repositories work in pr, push and full modes --
r="$tmp/r6sha256"
rm -rf "$r"; mkdir -p "$r"
git -C "$r" init -q -b main --object-format=sha256
git -C "$r" config user.name "Test Author"
git -C "$r" config user.email "author@example.test"
git -C "$r" config commit.gpgsign false
echo "# sha256 test" > "$r/README.md"
git -C "$r" add -A && git -C "$r" commit -q -m "initial sha256"
s256_base="$(sha "$r" HEAD)"
commit "$r" clean.txt "all clear"
s256_clean="$(sha "$r" HEAD)"
run --mode pr --base "$s256_base" --head "$s256_clean" --repo "$r" --report "$tmp/rep6s256_clean.json"
check "SHA-256 repository: clean PR passes" 0 "$rc"
commit "$r" leak.txt "$(leak_line)"
s256_leak="$(sha "$r" HEAD)"
run --mode pr --base "$s256_clean" --head "$s256_leak" --repo "$r" --report "$tmp/rep6s256_leak.json"
check "SHA-256 repository: PR with fake AWS key fails" 1 "$rc"
if grep -rqF "$FAKE_KEY" "$tmp/out" "$tmp/rep6s256_leak.json"; then bad "SHA-256 report leaked secret"; else ok "SHA-256 report redacts secret"; fi
run --mode full --repo "$r" --report "$tmp/rep6s256_full.json"
check "SHA-256 repository: full scan finds secret" 1 "$rc"

# --- 7. a PR cannot allowlist its own secret ----------------------------------
r="$tmp/r7"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" testdata/fixture.txt "$(leak_line)"
leak_c1="$(sha "$r" HEAD)"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']' "allowlist my own leak"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7.json"
check "PR that adds a fixture AND its allowlist still fails" 1 "$rc"
grep -q "uses the base branch's copy" "$tmp/out" && ok "tells the author the allowlist change applies after merge" || bad "no note about base-branch config"
native_fp="testdata/fixture.txt:aws-access-token:1"
commit "$r" .gitleaksignore "$(printf '%s\n%s' "$native_fp" "${leak_c1}:${native_fp}")" "ignore my own leak by fingerprint"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7b.json"
check "PR cannot self-ignore via .gitleaksignore either" 1 "$rc"

# Fingerprint ignore, in isolation (no path allowlist), for both pr and push modes:
r="$tmp/r7d"; new_repo "$r"; m0="$(sha "$r" HEAD)"
git -C "$r" checkout -q -b feat
commit "$r" testdata/fixture.txt "$(leak_line)"
feat_head="$(sha "$r" HEAD)"
run --mode pr --base "$m0" --head "$feat_head" --repo "$r" --report "$tmp/rep7d.json"
check "control: PR fixture fails with no base .gitleaksignore" 1 "$rc"
global_fp="testdata/fixture.txt:aws-access-token:1"
commit_fp="${feat_head}:testdata/fixture.txt:aws-access-token:1"
git -C "$r" checkout -q main
commit "$r" .gitleaksignore "$global_fp" "ignore known fixture fingerprint on main"
m1="$(sha "$r" HEAD)"
run --mode pr --base "$m1" --head "$feat_head" --repo "$r" --report "$tmp/rep7e.json"
check "pr mode honors a fingerprint present in base-branch .gitleaksignore" 0 "$rc"
git -C "$r" checkout -q feat
commit "$r" .gitleaksignore "$commit_fp" "ignore that one commit finding on linear history"
run --mode push --base "$m0" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7f.json"
check "push mode honors the 4-part commit fingerprint in .gitleaksignore" 0 "$rc"

# Overlong / malformed .gitleaksignore lines (which truncate bufio.Scanner in
# gitleaks 8.30.1) are rejected in both candidate and active positions:
r="$tmp/r7long"; new_repo "$r"; lbase="$(sha "$r" HEAD)"
python3 -B -c '
import sys
secret = sys.argv[2]
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    fh.write("# " + secret + ("x" * 70000) + "\n")
    fh.write("testdata/fixture.txt:aws-access-token:1\n")
' "$r/.gitleaksignore" "$FAKE_KEY"
git -C "$r" add -A && git -C "$r" commit -q -m "add overlong .gitleaksignore"
lhead="$(sha "$r" HEAD)"
run --mode pr --base "$lbase" --head "$lhead" --repo "$r" --report "$tmp/rep7long_cand.json"
check "candidate .gitleaksignore with >64KiB line before valid entry is rejected (exit 2)" 2 "$rc"
if grep -qF "$FAKE_KEY" "$tmp/out"; then bad "overlong .gitleaksignore text leaked to output"; else ok "overlong .gitleaksignore diagnostic does not echo line text"; fi
commit "$r" app.txt "clean"
run --mode pr --base "$lhead" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7long_base.json"
check "active base .gitleaksignore with >64KiB line is rejected (exit 2)" 2 "$rc"
run --mode push --base "$lhead" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7long_push.json"
check "push mode rejects active .gitleaksignore with >64KiB line (exit 2)" 2 "$rc"

# Native line-zero fingerprint (pkcs12-file, emitted by real gitleaks 8.30.1) + CRLF/bare-CR boundaries:
r="$tmp/r7p12"; new_repo "$r"; p12_m0="$(sha "$r" HEAD)"
commit "$r" certs/bundle.p12 "dummy pkcs12 fixture" "add p12 fixture"
p12_c1="$(sha "$r" HEAD)"
"$bin" git --no-banner --no-color --redact --report-format json --report-path "$tmp/raw_p12.json" --log-opts "${p12_m0}..${p12_c1}" "$r" >/dev/null 2>&1 || true
p12_commit_fp="$(python3 -B -c 'import json,sys;print(json.load(open(sys.argv[1]))[0]["Fingerprint"])' "$tmp/raw_p12.json")"
p12_global_fp="${p12_commit_fp#*:}"
case "$p12_commit_fp" in *:0) ok "pinned gitleaks emits StartLine=0 fingerprint for pkcs12-file" ;; *) bad "unexpected pkcs12 fingerprint: $p12_commit_fp" ;; esac
commit "$r" .gitleaksignore "$p12_commit_fp" "ignore native line-0 commit fingerprint"
run --mode push --base "$p12_m0" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7p12_push.json"
check "push mode accepts native line-0 commit fingerprint from pinned gitleaks" 0 "$rc"

r="$tmp/r7p12pr"; new_repo "$r"
python3 -B -c '
import sys
# Max CRLF comment line accepted by Go bufio.ScanLines (65534 chars + \r\n = 65535 pre-LF bytes)
with open(sys.argv[1], "wb") as fh:
    fh.write(b"#" + (b"a" * 65533) + b"\r\n")
    fh.write((sys.argv[2] + "\r\n").encode("utf-8"))
' "$r/.gitleaksignore" "$p12_global_fp"
git -C "$r" add -A && git -C "$r" commit -q -m "base with max-CRLF comment + line-0 pkcs12 ignore"
p12_pr_base="$(sha "$r" HEAD)"
commit "$r" certs/bundle.p12 "dummy pkcs12 fixture" "PR adds allowlisted p12"
run --mode pr --base "$p12_pr_base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7p12_pr.json"
check "pr mode accepts max-valid CRLF .gitleaksignore and honors line-0 pkcs12 fingerprint" 0 "$rc"

# 1 byte longer CRLF (65535 chars + \r\n = 65536 pre-LF bytes) and bare-CR >64KiB lines are rejected:
for bad_cr_mode in crlf_too_long bare_cr; do
  r="$tmp/r7_$bad_cr_mode"; new_repo "$r"; cr_base="$(sha "$r" HEAD)"
  python3 -B -c '
import sys
path, mode, secret, fp = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(path, "wb") as fh:
    if mode == "crlf_too_long":
        fh.write(b"# " + secret.encode() + (b"a" * 65533) + b"\r\n")
    else:
        fh.write(((b"# " + secret.encode() + b"a" * 30 + b"\r") * 1400) + b"\n")
    fh.write((fp + "\n").encode())
' "$r/.gitleaksignore" "$bad_cr_mode" "$FAKE_KEY" "$p12_global_fp"
  git -C "$r" add -A && git -C "$r" commit -q -m "bad cr ignore ($bad_cr_mode)"
  run --mode pr --base "$cr_base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7_${bad_cr_mode}.json"
  check ".gitleaksignore ($bad_cr_mode) is rejected before truncation (exit 2)" 2 "$rc"
  if grep -qF "$FAKE_KEY" "$tmp/out"; then bad "$bad_cr_mode leaked secret in diagnostic"; else ok "$bad_cr_mode diagnostic does not echo line text"; fi
done

# Native fingerprints for Linux paths containing colons (including ERR/FTL tokens
# that appear in gitleaks' WRN log data field rather than the severity column):
r="$tmp/r7colon"; new_repo "$r"; col_m0="$(sha "$r" HEAD)"
commit "$r" "testdata/v1: ERR : FTL :fixture.txt" "$(leak_line)" "secret in colon filename with ERR/FTL tokens"
col_c1="$(sha "$r" HEAD)"
"$bin" git --no-banner --no-color --redact --report-format json --report-path "$tmp/raw_colon.json" --log-opts "${col_m0}..${col_c1}" "$r" >/dev/null 2>&1 || true
col_commit_fp="$(python3 -B -c 'import json,sys;print(json.load(open(sys.argv[1]))[0]["Fingerprint"])' "$tmp/raw_colon.json")"
col_global_fp="${col_commit_fp#*:}"
commit "$r" .gitleaksignore "$col_commit_fp" "ignore colon-path commit fingerprint"
run --mode push --base "$col_m0" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7col_push.json"
check "push mode honors native colon-path commit fingerprint despite WRN containing ERR/FTL data" 0 "$rc"

r="$tmp/r7colon_pr"; new_repo "$r"
commit "$r" .gitleaksignore "$col_global_fp" "base ignores colon-path global fingerprint"
col_pr_base="$(sha "$r" HEAD)"
commit "$r" "testdata/v1: ERR : FTL :fixture.txt" "$(leak_line)" "PR adds colon-path fixture with ERR/FTL tokens"
run --mode pr --base "$col_pr_base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7col_pr.json"
check "pr mode honors native colon-path global fingerprint despite WRN containing ERR/FTL data" 0 "$rc"

# Ambiguous colon filenames (":" and "<40-hex>:") whose native global fingerprints
# look like empty commit-specific paths are also accepted and honored:
for amb_name in ":" "0123456789abcdef0123456789abcdef01234567:"; do
  r="$tmp/r7amb"; new_repo "$r"; amb_m0="$(sha "$r" HEAD)"
  commit "$r" "$amb_name" "$(leak_line)" "ambiguous colon filename"
  amb_c1="$(sha "$r" HEAD)"
  "$bin" git --no-banner --no-color --redact --report-format json --report-path "$tmp/raw_amb.json" --log-opts "${amb_m0}..${amb_c1}" "$r" >/dev/null 2>&1 || true
  amb_commit_fp="$(python3 -B -c 'import json,sys;print(json.load(open(sys.argv[1]))[0]["Fingerprint"])' "$tmp/raw_amb.json")"
  amb_global_fp="${amb_commit_fp#*:}"
  r_pr="$tmp/r7amb_pr"; new_repo "$r_pr"
  commit "$r_pr" .gitleaksignore "$amb_global_fp" "base ignores ambiguous global fingerprint"
  amb_pr_base="$(sha "$r_pr" HEAD)"
  commit "$r_pr" "$amb_name" "$(leak_line)" "PR adds ambiguous colon filename"
  run --mode pr --base "$amb_pr_base" --head "$(sha "$r_pr" HEAD)" --repo "$r_pr" --report "$tmp/rep7amb_pr.json"
  check "pr mode accepts and honors native global fingerprint for filename '$amb_name'" 0 "$rc"
done

# --- 8. a base-branch allowlist applies to later PRs --------------------------
r="$tmp/r8"; new_repo "$r"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']' "add allowlist"
base="$(sha "$r" HEAD)"; commit "$r" testdata/fixture.txt "$(leak_line)"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep8.json"
check "PR adding a fixture under the base allowlist passes" 0 "$rc"

# --- 8b. candidate & prospective merge-tree config validation -----------------
r="$tmp/r8b"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']' "valid candidate allowlist PR"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep8b.json"
check "PR adding a valid candidate .gitleaks.toml passes" 0 "$rc"

r="$tmp/r8c"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" .gitleaks.toml "[extend]
useDefault = true
\"${FAKE_KEY}\" = \"config/gl.toml\"" "PR tries to merge disallowed key containing secret"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep8c.json"
check "PR adding candidate .gitleaks.toml with unsupported extend key is rejected (exit 2)" 2 "$rc"
if grep -qF "$FAKE_KEY" "$tmp/out"; then bad "rejected TOML key name leaked to output"; else ok "rejected TOML key name is not echoed to output"; fi

r="$tmp/r8d"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" .gitleaks.toml "\"${FAKE_KEY}\" = = 1" "PR tries to merge broken TOML containing secret"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep8d.json"
check "PR adding candidate .gitleaks.toml with invalid TOML is rejected (exit 2)" 2 "$rc"
if grep -qF "$FAKE_KEY" "$tmp/out"; then bad "malformed TOML token leaked to output"; else ok "malformed TOML diagnostic reports coordinates without echoing file text"; fi

r="$tmp/r8e"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'[unclosed-regex'"'''"']' "PR tries to merge bad gitleaks regex"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep8e.json"
check "PR adding candidate .gitleaks.toml rejected by gitleaks compiler fails (exit 2)" 2 "$rc"

r="$tmp/r8f"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" config/gl.toml '[extend]
useDefault = true'
ln -s config/gl.toml "$r/.gitleaks.toml"
git -C "$r" add -A && git -C "$r" commit -q -m "PR tries to merge symlinked .gitleaks.toml"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep8f.json"
check "PR adding symlinked candidate .gitleaks.toml is rejected (exit 2)" 2 "$rc"

r="$tmp/r8g"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" config/ign ''
ln -s config/ign "$r/.gitleaksignore"
git -C "$r" add -A && git -C "$r" commit -q -m "PR tries to merge symlinked .gitleaksignore"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep8g.json"
check "PR adding symlinked candidate .gitleaksignore is rejected (exit 2)" 2 "$rc"

# Divergent branches (Carried F7): base removes a custom rule while PR adds an
# allowlist targeting it; each side is valid alone, clean 3-way merge is invalid.
r="$tmp/r8div"; new_repo "$r"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

# section A: allowlists
# line1
# line2
# line3
# line4
# line5

# section B: custom rules
[[rules]]
id = "custom-widget-token"
description = "widget token"
regex = '"'''"'WIDGET_[A-Z0-9]{12}'"'''"'' "initial config with custom rule"
git -C "$r" checkout -q -b feat
commit "$r" .gitleaks.toml '[extend]
useDefault = true

# section A: allowlists
[[allowlists]]
description = "allow widget fixtures"
targetRules = ["custom-widget-token"]
paths = ['"'''"'testdata/.*'"'''"']
# line3
# line4
# line5

# section B: custom rules
[[rules]]
id = "custom-widget-token"
description = "widget token"
regex = '"'''"'WIDGET_[A-Z0-9]{12}'"'''"'' "PR targets custom-widget-token"
div_feat="$(sha "$r" HEAD)"
git -C "$r" checkout -q main
commit "$r" .gitleaks.toml '[extend]
useDefault = true

# section A: allowlists
# line1
# line2
# line3
# line4
# line5

# section B: custom rules' "base removes custom-widget-token"
div_base="$(sha "$r" HEAD)"
run --mode pr --base "$div_base" --head "$div_feat" --repo "$r" --report "$tmp/rep8div.json"
check "divergent PR whose prospective 3-way merged .gitleaks.toml is invalid fails (exit 2)" 2 "$rc"

# --- 9. failures & incomplete history reads never read as a pass -------------
r="$tmp/r9"; new_repo "$r"; base="$(sha "$r" HEAD)"; commit "$r" a.txt "x"; head="$(sha "$r" HEAD)"
printf '#!/bin/sh\nexit 1\n' > "$tmp/broken"; chmod +x "$tmp/broken"
run --mode pr --base "$base" --head "$head" --repo "$r" --report "$tmp/rep9.json" --gitleaks "$tmp/broken"
check "a crashing gitleaks fails the scan (exit 2)" 2 "$rc"
run --mode pr --base "$base" --head "$head" --repo "$r" --report "$tmp/rep9.json" --gitleaks "$tmp/does-not-exist"
check "missing gitleaks binary fails (exit 2)" 2 "$rc"
run --mode pr --base "not-a-sha" --head "$head" --repo "$r" --report "$tmp/rep9.json"
check "non-sha base is rejected" 2 "$rc"
run --mode pr --base "--output=/tmp/x" --head "$head" --repo "$r" --report "$tmp/rep9.json"
check "option-like base is rejected" 2 "$rc"
run --mode pr --base
check "missing option value is rejected (exit 2)" 2 "$rc"
run --mode nope --repo "$r" --report "$tmp/rep9.json"
check "unknown mode is rejected" 2 "$rc"

shallow="$tmp/shallow"; git clone -q --depth 1 "file://$r" "$shallow" 2>/dev/null
shallow_head="$(sha "$shallow" HEAD)"
run --mode pr --base "$shallow_head" --head "$shallow_head" --repo "$shallow" --report "$tmp/rep9s1.json"
check "shallow clone is rejected in pr mode even when endpoints exist (exit 2)" 2 "$rc"
run --mode push --base "" --head "$shallow_head" --repo "$shallow" --report "$tmp/rep9s2.json"
check "shallow clone is rejected in push mode (exit 2)" 2 "$rc"
run --mode full --repo "$shallow" --report "$tmp/rep9s3.json"
check "shallow clone is rejected in full mode (exit 2)" 2 "$rc"

# Unreadable mid-range git blob caught by preflight (even when removed in head)
r="$tmp/r9corrupt"; new_repo "$r"; corrupt_base="$(sha "$r" HEAD)"
commit "$r" mid.txt "unique mid-range content $(leak_line)" "mid commit"
mid_blob="$(git -C "$r" rev-parse HEAD:mid.txt)"
git -C "$r" rm -q mid.txt
commit "$r" later.txt "clean trailing commit" "head commit"
corrupt_head="$(sha "$r" HEAD)"
rm -f "$r/.git/objects/${mid_blob:0:2}/${mid_blob:2}"
rm -f "$tmp/rep9corrupt.json"
run --mode pr --base "$corrupt_base" --head "$corrupt_head" --repo "$r" --report "$tmp/rep9corrupt.json"
check "unreadable mid-range git object fails closed instead of passing (exit 2)" 2 "$rc"
[ ! -e "$tmp/rep9corrupt.json" ] && ok "no report published on incomplete git history read" || bad "report published despite corrupt history"

# Carried F2: preflight git log succeeds, THEN gitleaks' own git child terminates
# mid-scan with non-zero exit and zero stderr (where raw gitleaks 8.30.1 exits 0 with []).
r="$tmp/r9child"; new_repo "$r"; cbase="$(sha "$r" HEAD)"
commit "$r" secret.txt "$(leak_line)" "commit with secret"
chead="$(sha "$r" HEAD)"
sys_git="$(type -P git)"
mkdir -p "$tmp/flakygit"
cat <<EOF > "$tmp/flakygit/git"
#!/usr/bin/env bash
for arg in "\$@"; do
  if [ "\$arg" = "log" ]; then
    n=0
    [ -f "$tmp/flakygit/count" ] && n="\$(cat "$tmp/flakygit/count")"
    n=\$((n + 1))
    printf '%s\n' "\$n" > "$tmp/flakygit/count"
    if [ "\$n" -ge 2 ]; then
      # Simulate gitleaks' own git child dying silently after preflight succeeded.
      exit 141
    fi
    break
  fi
done
exec "$sys_git" "\$@"
EOF
chmod +x "$tmp/flakygit/git"
rm -f "$tmp/flakygit/count" "$tmp/rep9child.json"
rc=0
PATH="$tmp/flakygit:$PATH" "$scan" --mode pr --base "$cbase" --head "$chead" --repo "$r" --report "$tmp/rep9child.json" >"$tmp/out" 2>&1 || rc=$?
check "silent termination of gitleaks' own git child after preflight fails closed (exit 2)" 2 "$rc"
[ ! -e "$tmp/rep9child.json" ] && ok "no report published when gitleaks' git child terminates" || bad "report published despite terminated git child"

# Gitleaks exits 0 with [] report after completing a wrapped git producer call:
# an ERR-level log record must fail closed (exit 2, no report), whereas an
# otherwise identical WRN-level log record must pass (exit 0, [] report).
cat <<'EOF' > "$tmp/silent_err"
#!/bin/sh
set -eu
out="" lopts="" srepo=""
while [ $# -gt 0 ]; do
  case "$1" in
    --report-path) out="$2"; shift 2 ;;
    --log-opts)    lopts="$2"; shift 2 ;;
    *)             srepo="$1"; shift ;;
  esac
done
# shellcheck disable=SC2086
git -C "$srepo" log -p --binary -U0 $lopts >/dev/null
printf '5:00PM %s error="fatal: bad object" path=secret\n' "${SILENT_LOG_LEVEL:-ERR}" >&2
printf '[]' > "$out"
exit 0
EOF
chmod +x "$tmp/silent_err"
r="$tmp/r9serr"; new_repo "$r"; serr_base="$(sha "$r" HEAD)"
commit "$r" a.txt "clean change"; serr_head="$(sha "$r" HEAD)"
rm -f "$tmp/rep9serr.json" "$tmp/rep9swrn.json"
SILENT_LOG_LEVEL=ERR run --mode pr --base "$serr_base" --head "$serr_head" --repo "$r" --report "$tmp/rep9serr.json" --gitleaks "$tmp/silent_err"
check "gitleaks logging ERR with exit 0 after wrapped git producer is treated as a scan failure (exit 2)" 2 "$rc"
grep -q "gitleaks logged a scan error" "$tmp/out" && ok "ERR failure comes from the scanner error-log check" || bad "ERR failure did not hit scanner error-log check"
[ ! -e "$tmp/rep9serr.json" ] && ok "no report published when gitleaks logs ERR" || bad "report published despite gitleaks ERR"
SILENT_LOG_LEVEL=WRN run --mode pr --base "$serr_base" --head "$serr_head" --repo "$r" --report "$tmp/rep9swrn.json" --gitleaks "$tmp/silent_err"
check "gitleaks logging an otherwise identical WRN record with exit 0 passes (exit 0)" 0 "$rc"
[ -f "$tmp/rep9swrn.json" ] && [ "$(cat "$tmp/rep9swrn.json")" = "[]" ] && ok "empty report published when gitleaks logs only WRN" || bad "clean report missing on WRN"

# --- 9b. review fixes: inline allow, merge-only secrets, commit messages -----
r="$tmp/r9b"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" config.txt "$(leak_line) # gitleaks:allow"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9b.json"
check "an inline gitleaks:allow comment does not suppress a finding" 1 "$rc"

r="$tmp/r9c"; new_repo "$r"; echo base > "$r/f.txt"; git -C "$r" add -A; git -C "$r" commit -q -m base; base="$(sha "$r" HEAD)"
git -C "$r" checkout -q -b feat; commit "$r" f.txt "feature side"
git -C "$r" checkout -q main; commit "$r" f.txt "main side"
git -C "$r" checkout -q feat; git -C "$r" merge main >/dev/null 2>&1 || true
printf 'resolved\n%s\n' "$(leak_line)" > "$r/f.txt"; git -C "$r" add -A; git -C "$r" commit -q -m "merge main"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9c.json"
check "a secret that only appears in a merge-conflict resolution is found" 1 "$rc"
run --mode full --repo "$r" --report "$tmp/rep9d.json"
check "full scan also finds the merge-only secret" 1 "$rc"

r="$tmp/r9e"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" config.txt "$(leak_line)" "add key $FAKE_KEY"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9e.json"
check "commit message repeating the key: still fails" 1 "$rc"
if grep -qF "$FAKE_KEY" "$tmp/rep9e.json"; then bad "commit message leaked into the report"; else ok "report omits the commit message"; fi

# --- 9d. inherited config files, Viper case/dotted aliases, and partial reports
r="$tmp/r9f"; new_repo "$r"
commit "$r" config/gl.toml '[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']'
commit "$r" .gitleaks.toml '[extend]
path = "config/gl.toml"'
base="$(sha "$r" HEAD)"
commit "$r" testdata/fixture.txt "$(leak_line)"
commit "$r" config/gl.toml '[[allowlists]]
paths = ['"'''"'.*'"'''"']' "PR edits the inherited config"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9f.json"
check "pr mode refuses a base config that extends another file (exit 2)" 2 "$rc"
grep -q "unsupported \[extend\] setting" "$tmp/out" && ok "explains why the unsupported extend setting is refused" || bad "no explanation for refused extend setting"

# Disallowed spellings AND case/dotted-key collisions (New F1) must be refused:
for spelling in \
  '[Extend]\npath = "config/gl.toml"' \
  '[extend]\nPath = "config/gl.toml"' \
  '[EXTEND]\nURL = "https://example.test/gl.toml"' \
  '"extend.path" = "config/gl.toml"' \
  '"EXTEND.PATH" = "config/gl.toml"' \
  '[extend.useDefault]\nnested = true' \
  '[Extend]\nuseDefault = true\n[extend]\ndisabledRules = ["generic-api-key"]' \
  '[extend]\nuseDefault = true\nUseDefault = false' \
  '"extend.useDefault" = true\n[extend]\ndisabledRules = ["generic-api-key"]'
do
  r="$tmp/r9i"; new_repo "$r"; printf "$spelling\n" > "$r/.gitleaks.toml"; git -C "$r" add -A; git -C "$r" commit -q -m cfg
  base="$(sha "$r" HEAD)"; commit "$r" a.txt "x"
  run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9i.json"
  check "pr mode refuses $(printf "$spelling" | tr '\n' ' ')" 2 "$rc"
done

# Permitted configs pass on clean commits AND still detect built-in fixtures (New F1):
for accepted in \
  '[Extend]\nUseDefault = true' \
  '"extend.useDefault" = true' \
  '[extend]\nuseDefault = true\ndisabledRules = ["generic-api-key"]'
do
  r="$tmp/r9j"; new_repo "$r"; printf "$accepted\n" > "$r/.gitleaks.toml"; git -C "$r" add -A; git -C "$r" commit -q -m cfg
  base="$(sha "$r" HEAD)"; commit "$r" a.txt "x"
  run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9j.json"
  check "pr mode accepts clean PR under $(printf "$accepted" | tr '\n' ' ')" 0 "$rc"
  commit "$r" leaked.txt "$(leak_line)" "add built-in aws fixture"
  run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9j_leak.json"
  check "permitted config still detects built-in fixture under $(printf "$accepted" | tr '\n' ' ')" 1 "$rc"
done

# a symlinked .gitleaks.toml on base is refused in pr mode
r="$tmp/r9sym"; new_repo "$r"
commit "$r" config/gl.toml '[extend]
useDefault = true'
ln -s config/gl.toml "$r/.gitleaks.toml"
git -C "$r" add -A && git -C "$r" commit -q -m "symlink config"
base="$(sha "$r" HEAD)"; commit "$r" a.txt "x"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9sym.json"
check "pr mode refuses a symlinked .gitleaks.toml on base (exit 2)" 2 "$rc"

# a sanitizer that crashes or is killed must not leave a report behind
mkdir -p "$tmp/fakescripts"; cp "$scan" "$tmp/fakescripts/gitleaks-scan.sh"
printf 'import os, signal, sys\nif os.environ.get("HOW") == "kill":\n    os.kill(os.getpid(), signal.SIGKILL)\nraise MemoryError()\n' > "$tmp/fakescripts/crash.py"
r="$tmp/r9k"; new_repo "$r"; base="$(sha "$r" HEAD)"; commit "$r" config.txt "$(leak_line)"
for how in crash kill; do
  cp "$tmp/fakescripts/crash.py" "$tmp/fakescripts/gitleaks-report.py"; rm -f "$tmp/rep9k.json"
  HOW=$how bash "$tmp/fakescripts/gitleaks-scan.sh" --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9k.json" >"$tmp/out" 2>&1; check "sanitizer $how: scan exits 2" 2 "$?"
  [ ! -e "$tmp/rep9k.json" ] && ok "sanitizer $how: no report is published" || bad "report published after sanitizer $how"
done

# gitleaks can write a raw report and then exit 1 (partial scan); it must be deleted.
printf '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && out="$2"; shift; done\nprintf '"'"'[{"Secret":"%s","Message":"oops %s"}]'"'"' "$KEY" "$KEY" > "$out"\nexit 1\n' > "$tmp/partial"
chmod +x "$tmp/partial"
r="$tmp/r9h"; new_repo "$r"; base="$(sha "$r" HEAD)"; commit "$r" a.txt "x"
rm -f "$tmp/rep9h.json"
KEY="$FAKE_KEY" run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9h.json" --gitleaks "$tmp/partial"
check "partial-scan error fails the scan (exit 2)" 2 "$rc"
[ ! -e "$tmp/rep9h.json" ] && ok "the raw report is deleted after a partial-scan error" || bad "raw report left behind"

# --- 10. installer rejects a tampered download --------------------------------
case "$(uname -m)" in aarch64|arm64) arch=arm64 ;; *) arch=x64 ;; esac
mkdir -p "$tmp/fake"; echo "not a real tarball" > "$tmp/fake/gitleaks_8.30.1_linux_$arch.tar.gz"
rc=0; GITLEAKS_DOWNLOAD_BASE="file://$tmp/fake" bash "$scripts/install-gitleaks.sh" "$tmp/fakebin" >"$tmp/out" 2>&1 || rc=$?
check "installer refuses a download whose checksum does not match" 1 "$rc"
[ ! -e "$tmp/fakebin/gitleaks" ] && ok "nothing is installed on a checksum mismatch" || bad "binary installed despite mismatch"

echo
echo "${pass} passed, ${fail} failed"
[ "$fail" -eq 0 ]
