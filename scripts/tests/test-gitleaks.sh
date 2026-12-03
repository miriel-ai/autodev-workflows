#!/usr/bin/env bash
# Tests for scripts/gitleaks-scan.sh, gitleaks-report.py and install-gitleaks.sh.
#
# Usage: scripts/tests/test-gitleaks.sh
# Uses $GITLEAKS_BIN when set; otherwise installs the pinned gitleaks via
# install-gitleaks.sh (needs network), which also exercises the installer.
#
# The "secret" is gitleaks' own documented fake AWS key. It is assembled at
# runtime from two halves so this file never contains it verbatim (and so
# scanning this repo does not flag the tests). It is not a real credential.
set -uo pipefail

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

# --- 1. clean PR passes ------------------------------------------------------
r="$tmp/r1"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" app.txt "hello world"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep1.json"
check "clean PR passes" 0 "$rc"
[ "$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))))' "$tmp/rep1.json")" = "0" ] \
  && ok "clean PR writes an empty report" || bad "clean PR report not empty"

# --- 2. fake AWS key in the PR fails, redacted -------------------------------
r="$tmp/r2"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" config.txt "$(leak_line)"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep2.json"
check "PR adding the fake AWS key fails" 1 "$rc"
grep -q "aws-access-token" "$tmp/rep2.json" && ok "report names the aws-access-token rule" || bad "report missing rule id"
if grep -rqF "$FAKE_KEY" "$tmp/out" "$tmp/rep2.json"; then bad "secret value leaked into output or report"; else ok "secret value is absent from output and report"; fi
if grep -q '"Email"\|"Author"' "$tmp/rep2.json"; then bad "report still carries Author/Email"; else ok "report drops Author/Email"; fi
grep -q '^::error file=config.txt,line=1,title=gitleaks aws-access-token::' "$tmp/out" && ok "emits a file/line annotation" || bad "no annotation emitted"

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

# --- 7. a PR cannot allowlist its own secret ----------------------------------
r="$tmp/r7"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" testdata/fixture.txt "$(leak_line)"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']' "allowlist my own leak"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7.json"
check "PR that adds a fixture AND its allowlist still fails" 1 "$rc"
grep -q "uses the base branch's copy" "$tmp/out" && ok "tells the author the allowlist change applies after merge" || bad "no note about base-branch config"
fp="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))[0]["Fingerprint"])' "$tmp/rep7.json")"
commit "$r" .gitleaksignore "$fp" "ignore my own leak by fingerprint"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7b.json"
check "PR cannot self-ignore via .gitleaksignore either" 1 "$rc"
# Fingerprint ignore, in isolation (no path allowlist): scan the fixture commit, take its
# fingerprint, add it to .gitleaksignore; a push scan then passes only because of it.
r="$tmp/r7d"; new_repo "$r"; base="$(sha "$r" HEAD)"
commit "$r" testdata/fixture.txt "$(leak_line)"
run --mode push --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7d.json"
check "control: fixture fails with no .gitleaksignore and no allowlist" 1 "$rc"
fp="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))[0]["Fingerprint"])' "$tmp/rep7d.json")"
commit "$r" .gitleaksignore "$fp" "ignore that one finding"
run --mode push --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep7e.json"
check "once merged, the fingerprint in .gitleaksignore is honored" 0 "$rc"

# --- 8. a base-branch allowlist applies to later PRs --------------------------
r="$tmp/r8"; new_repo "$r"
commit "$r" .gitleaks.toml '[extend]
useDefault = true

[[allowlists]]
paths = ['"'''"'testdata/.*'"'''"']' "add allowlist"
base="$(sha "$r" HEAD)"; commit "$r" testdata/fixture.txt "$(leak_line)"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep8.json"
check "PR adding a fixture under the base allowlist passes" 0 "$rc"

# --- 9. failures never read as a pass -----------------------------------------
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
run --mode nope --repo "$r" --report "$tmp/rep9.json"
check "unknown mode is rejected" 2 "$rc"
shallow="$tmp/shallow"; git clone -q --depth 1 "file://$r" "$shallow" 2>/dev/null
run --mode pr --base "$base" --head "$head" --repo "$shallow" --report "$tmp/rep9s.json"
check "shallow clone missing the base commit fails (exit 2)" 2 "$rc"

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

# --- 9d. inherited config files and partial reports ----------------------------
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
grep -q "\[extend\] path" "$tmp/out" && ok "explains why the extend path is refused" || bad "no explanation for refused extend path"

# gitleaks reads its config case-insensitively: odd spellings must be refused too.
for spelling in '[Extend]\npath = "config/gl.toml"' '[extend]\nPath = "config/gl.toml"' '[EXTEND]\nURL = "https://example.test/gl.toml"'; do
  r="$tmp/r9i"; new_repo "$r"; printf "$spelling\n" > "$r/.gitleaks.toml"; git -C "$r" add -A; git -C "$r" commit -q -m cfg
  base="$(sha "$r" HEAD)"; commit "$r" a.txt "x"
  run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9i.json"
  check "pr mode refuses an extend key spelled $(printf "$spelling" | tr '\n' ' ')" 2 "$rc"
done
r="$tmp/r9j"; new_repo "$r"; printf '[Extend]\nUseDefault = true\n' > "$r/.gitleaks.toml"; git -C "$r" add -A; git -C "$r" commit -q -m cfg
base="$(sha "$r" HEAD)"; commit "$r" a.txt "x"
run --mode pr --base "$base" --head "$(sha "$r" HEAD)" --repo "$r" --report "$tmp/rep9j.json"
check "[Extend] useDefault alone is accepted" 0 "$rc"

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
