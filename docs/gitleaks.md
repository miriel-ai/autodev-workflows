# gitleaks secret-leak gate (MIR-2703)

An org-wide gate that fails a pull request or merge-queue group when it adds
something that looks like a secret. It uses the **free, MIT-licensed gitleaks
binary**, not GitHub Secret Protection and not `gitleaks/gitleaks-action`
(which needs a paid licence for organizations).

| Piece | Where |
|---|---|
| Reusable / required workflow | `.github/workflows/gitleaks.yml` |
| Workflow tests | `.github/workflows/gitleaks-tests.yml` |
| Pinned, checksum-verified install | `scripts/install-gitleaks.sh` |
| Scan logic | `scripts/gitleaks-scan.sh` |
| Report sanitizer and summary | `scripts/gitleaks-report.py` |
| PR-mode config check | `scripts/gitleaks-config-check.py` |
| Tests | `scripts/tests/test-gitleaks.sh`, `tests/test_gitleaks.py` |

## Releasing the workflow (one-time, by a person)

The two workflow files are installed under `.github/workflows/`. They were
moved out of the `pending-workflows/` staging directory in the MIR-2703 pull
request itself, after the workflow files had been reviewed as untrusted code
(triggers, `permissions`, action SHAs, steps). From the merged `main` commit,
push a `v1.x.y` release tag and move `v1` so callers can pin it, and only then
look up `commits/main` for the ruleset below so the ruleset SHA contains
`.github/workflows/gitleaks.yml`.

## What is scanned

| Event | Scope |
|---|---|
| `pull_request` | `base..head` per-commit history **plus** the resulting 3-way merge delta (`base -> merge_tree`, and `--candidate` merge tree when distinct), all under base-controlled suppressions with candidate policy validated before merge |
| `merge_group` | `base_sha..head_sha` per-commit history plus net merge delta under base-controlled suppressions, with candidate policy validated before merge |
| `push` to the default branch | `before..after` of the push (all history reachable from `after` when `before` is missing, all zeros or unknown) |
| `schedule` (weekly) and `workflow_dispatch` | all commits reachable from locally fetched refs (`refs/heads/*` and `refs/tags/*`, plus the triggering ref) |

Notes on scan completeness and isolation:

* **Locally fetched refs, PR refs and dangling objects:** `actions/checkout` with
  `fetch-depth: 0` fetches full branch and tag history (`refs/heads/*`,
  `refs/tags/*`), not closed or unmerged `refs/pull/*` refs on GitHub. An
  offline `git clone --mirror` fetches server-advertised refs (including
  `refs/pull/*`), while truly unreferenced / dangling server-side objects (such
  as force-pushed commits no longer reachable from any advertised ref) are not
  enumerated by client clones.
* **Tooling and provenance isolation:** `gitleaks.yml` checks out the target
  repository under `repo/` and the scan scripts under a separate sibling
  `tooling/` directory (never nested inside the target worktree), requires an
  immutable `job.workflow_sha` (no mutable `main` fallback), and verifies
  `tooling`'s `HEAD` matches `job.workflow_sha` before running any script.
* **Fail-closed history reads:** shallow clones are rejected (`exit 2`), and the
  scanner verifies both a preflight `git log -p --binary -U0` read and clean
  completion (`exit 0`, empty stderr) of the actual `git` child producer
  spawned by `gitleaks` itself (as well as rejecting any Gitleaks `ERR`/`FTL`
  log line), so an unreadable object or terminated `git` child cannot produce an
  incomplete "clean" pass.
* **Commits, merges, merge deltas and renames:** secrets added and removed
  *within* a PR are still caught because every commit in `base..head` is walked,
  for rules that match on the added lines alone. **Known gap:** a credential
  whose rule needs unchanged surrounding lines to match, and which is removed
  again before the PR tip, is not caught. The history pass sees only added
  lines, and the full-context pass sees only the final merge tree. GitHub secret
  scanning is the backstop for history, and any credential that ever reaches
  a pushed branch should be rotated regardless.
  Merge commits are diffed against their first parent (`--diff-merges=first-parent`)
  so secrets introduced in conflict resolutions are caught (consequence: merging
  the base branch into a PR branch can surface a secret already on base). Rename
  detection is disabled (`--no-renames`) so moving or copying an unchanged file
  out of an allowlisted directory scans its full contents at the new path, and
  PR mode also scans the full contents (with surrounding file context) of every
  file added, modified or type-changed between `base` and the resulting 3-way
  merge tree (plus `--candidate` when distinct) so both base edits carried into
  renamed paths and single-line credential updates inside existing multiline
  manifests (such as Kubernetes `Secret` YAML files) are detected. Because this
  post-merge pass scans the full contents of each touched file, an unrelated
  edit to a file that already contains an unallowlisted finding on `base` will
  surface that pre-existing finding until it is rotated/removed or baselined on
  the default branch (in `.gitleaks.toml` or with a
  `<repo-path>:<rule-id>:<start-line>` `.gitleaksignore` entry). All modes
  scan an isolated bare repository initialized with the
  source repository's object format (`sha1` or `sha256`) and `--attr-source`
  pinned to the empty tree (`--no-ext-diff --no-textconv`), so `.gitattributes`
  `binary`/`-diff` markings cannot hide plain-text secrets.
* **No inline self-approval:** inline `gitleaks:allow` comments are ignored
  (`--ignore-gitleaks-allow`). Use the repository allowlist below.
* **Redaction of values, paths and custom rule metadata on CI surfaces:**
  gitleaks always runs with `--redact`, and the job fails on any finding.
  `gitleaks-report.py` keeps only validated line/column/commit/date/entropy
  fields, forces `Secret` to `REDACTED`, omits `Match`, `Line`, `Author`,
  `Email`, `Message`, `Description` and `Tags`, displays only trusted built-in
  Gitleaks rule identifiers (replacing custom rule IDs with
  `custom-rule#<16-hex>`), and replaces `File`, `SymlinkFile` and the path
  segment of `Fingerprint` with deterministic opaque SHA-256 digests
  (`path#<16-hex>`) across annotations, `$GITHUB_STEP_SUMMARY` and the
  `gitleaks-report` artifact (14-day retention). `gitleaks-config-check.py`
  likewise emits only fixed diagnostic messages and integer line/column
  coordinates, never echoing config keys or token text. To inspect a commit-history
  finding locally, run `git show --stat <commit>` (and compare
  `printf '%s' "path/to/file" | sha256sum | cut -c1-16` against `path#<16-hex>`).
  In PR mode, findings from the prospective merge delta carry
  `Commit = "merge-tree"` (and `"candidate-merge"` when `--candidate` differs)
  and are retained separately alongside commit-history findings rather than
  deduplicated by coordinates; those labels are synthetic snapshot identifiers
  (not Git refs accepted by `git show`), so inspect them locally by recreating
  the merge tree (`tree=$(git merge-tree --write-tree <base> <head>) && git diff-tree -r --no-renames <base> "$tree"`)
  or fetching the PR merge ref (`git fetch origin pull/<N>/merge && git diff --stat --no-renames <base> FETCH_HEAD`).

## Allowlisting known fixtures: `.gitleaks.toml`

Put an optional `.gitleaks.toml` at the repo root. Always extend the defaults, and keep
each entry as narrow as you can:

```toml
[extend]
useDefault = true            # keep every built-in rule; only add exceptions

[[allowlists]]
description = "Fake credentials used by the parser tests"
paths = ['''tests/fixtures/.*''']          # regexes, matched against the file path

[[allowlists]]
description = "Documented placeholder"
regexes = ['''AKIAIOSFODNN7EXAMPLE''']    # regexes matched against the secret
```

Other keys (`commits`, `stopwords`, `condition`, per-rule `[[rules.allowlists]]`) are in the
[gitleaks configuration reference](https://github.com/gitleaks/gitleaks#configuration).
To silence findings by fingerprint instead of a path, add a native
`<repo-path>:<rule-id>:<start-line>` or
`<full-commit-sha>:<repo-path>:<rule-id>:<start-line>` line (obtained by running
`gitleaks git` locally; `<repo-path>` may contain colons, `<start-line>` may be
`0` for file-level rules such as `pkcs12-file`, and CI artifacts intentionally
hash `<repo-path>`) to `.gitleaksignore`. Note that a commit-prefixed
fingerprint applies only to that exact commit SHA (a non-fast-forward merge
commit or PR merge-delta check has a different SHA, so prefer narrow
`.gitleaks.toml` path/regex allowlists or `<repo-path>:<rule-id>:<start-line>`
entries for fixtures). Both active and candidate `.gitleaksignore` files are
validated completely on LF-delimited physical lines (`<= 65535` pre-LF bytes,
optional single terminal CR, no interior CR/NUL, preventing silent truncation in
Gitleaks' `bufio.Scanner`) and entry syntax before scanning.

**A PR cannot allowlist its own secret, and cannot merge a broken config.** On
`pull_request` and `merge_group` runs:

1. Active suppressions (`.gitleaks.toml` and `.gitleaksignore`) are read strictly
   from the *base* commit (non-regular files such as symlinks are refused). To
   add a fixture and its allowlist, merge a PR adding the allowlist entry first,
   then open the PR adding the fixture.
2. Candidate `.gitleaks.toml` and `.gitleaksignore` files are validated before
   merge on **both** the PR *head* commit and the prospective 3-way merge tree
   (`git merge-tree --write-tree <base> <head>`; conflicting trees fail closed).
   Each candidate must be a regular file, pass `gitleaks-config-check.py`, and
   compile cleanly in `gitleaks`. This prevents either a single PR or divergent
   base+PR edits from landing a merged config that would lock out subsequent PRs
   under an active ruleset.
3. `[extend] useDefault = true` is **required**, case-colliding TOML keys and
   mixed `[extend]` table + dotted `extend.*` keys are rejected, and only
   `useDefault` (boolean) and `disabledRules` (string list) are accepted under
   `[extend]`. External `path` and `url` extensions, or configs omitting
   `useDefault = true` (which would otherwise replace built-in rules with an
   empty rule set), are rejected (`exit 2`); keep allowlists inline in
   `.gitleaks.toml`.

If you never need an allowlist, you need no file: the defaults apply.

## Enforcement: the org repository ruleset

A ruleset with a **Require workflows to pass before merging** rule runs
`gitleaks.yml` on every `pull_request` (and `merge_group`, for repositories
using GitHub Merge Queue) targeting the default branch in every non-archived
repo. Org rulesets are an Enterprise-plan feature with no extra per-seat cost.

Important operational constraints to review before activation:

* **Active enforcement blocks direct pushes (PR-only default branches):** once
  the ruleset is `active`, GitHub rejects direct `git push` updates to matching
  default branches because no required-workflow check run exists on the pushed
  commit ahead of time (adding a `push`-triggered caller workflow runs *after* a
  push lands and **cannot** unblock a direct push rejected by the ruleset). All
  updates to the default branch must go through pull requests (or a merge queue)
  unless an explicit, narrowly scoped `bypass_actors` entry or repository
  exclusion is configured.
* **New-repository bootstrap (`do_not_enforce_on_create: true`):** the JSON
  below sets `"do_not_enforce_on_create": true` so creating the initial default
  branch in a brand-new repository is permitted (before any branch exists, no PR
  can be opened). Pair new-repo creation templates with the caller snippet at
  the top of `gitleaks.yml` (which scans `push` to the default branch and runs a
  weekly full scan) so initial bootstrap commits are scanned too.
* **Archived repos & Actions policy:** the ruleset's repository condition cannot
  filter on "archived", though archived repos receive no PRs; the org's Actions
  policy must allow `actions/checkout` and `actions/upload-artifact` (both
  pinned by SHA).
* **Immutable script pinning:** `gitleaks.yml` requires `job.workflow_sha` and
  checks out `scripts/` at that exact commit SHA (no `main` fallback). Pin the
  ruleset to a commit SHA so enforcement only changes when an admin updates the
  ruleset.

### Phase 1: evaluate (about a week)

After `.github/workflows/gitleaks.yml` is merged onto `main` (see *Installing
the workflow files* above), look up the two values the JSON needs:

```bash
gh api repos/miriel-ai/autodev-workflows --jq .id                 # repository_id (1273750732)
gh api repos/miriel-ai/autodev-workflows/commits/main --jq .sha   # merged main commit containing .github/workflows/gitleaks.yml
```

`ruleset-gitleaks.json`:

```json
{
  "name": "Require gitleaks secret scan",
  "target": "branch",
  "enforcement": "evaluate",
  "bypass_actors": [],
  "conditions": {
    "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] },
    "repository_name": { "include": ["~ALL"], "exclude": [] }
  },
  "rules": [
    {
      "type": "workflows",
      "parameters": {
        "do_not_enforce_on_create": true,
        "workflows": [
          {
            "repository_id": 1273750732,
            "path": ".github/workflows/gitleaks.yml",
            "ref": "refs/heads/main",
            "sha": "<COMMIT_SHA_FROM_ABOVE>"
          }
        ]
      }
    }
  ]
}
```

```bash
gh api -X POST /orgs/miriel-ai/rulesets --input ruleset-gitleaks.json   # note the returned "id"
```

UI equivalent: Org **Settings > Repository > Rulesets > New ruleset > New branch
ruleset**. Name `Require gitleaks secret scan`; Enforcement status **Evaluate**; Target
repositories **All repositories**; Target branches **Include default branch**; rule
**Require workflows to pass before merging** > check **Allow repositories or
branches to be created that match this ruleset** (`do_not_enforce_on_create`) >
**Add workflow** > repo `miriel-ai/autodev-workflows`, ref `main` (pinned to the
SHA above), path `.github/workflows/gitleaks.yml`.

Pre-activation checklist during the evaluate week (**Settings > Rules > Insights**):

1. **Triage findings:** rotate any real secret (in its own ticket) and merge
   narrow `.gitleaks.toml` allowlists onto default branches for legitimate test
   fixtures.
2. **Audit direct-push automation:** identify any release, sync, or mirroring
   automation that pushes directly to a default branch instead of opening PRs.
   Migrate those flows to PRs, or add narrowly scoped `bypass_actors` (specific
   GitHub App / deploy role only) or `conditions.repository_name.exclude`
   entries before activating.
3. **Check pre-existing repo configs:** fix any pre-existing `.gitleaks.toml` or
   `.gitleaksignore` on a default branch that fails `gitleaks-config-check.py` so
   PRs on that repo do not exit 2 once active.
4. **Verify live Actions execution:** confirm at least one live `pull_request`
   run (and a `merge_group` run on any merge-queue repository) executes
   `.github/workflows/gitleaks.yml` end-to-end (`job.workflow_sha` provenance
   check, scan completion, and `gitleaks-report` artifact upload), since repo
   unit tests validate the scripts and YAML statically before installation.

### Phase 2: active

Switch once findings, direct-push automation, and legacy configs from the
evaluate checklist above are resolved:

```bash
gh api -X PUT /orgs/miriel-ai/rulesets/<RULESET_ID> -f enforcement=active
```

UI: open the ruleset, set **Enforcement status** to **Active**, save.

### Rollback

Stop enforcing immediately (keeps the ruleset for later):

```bash
gh api -X PUT /orgs/miriel-ai/rulesets/<RULESET_ID> -f enforcement=disabled
```

Remove it entirely:

```bash
gh api -X DELETE /orgs/miriel-ai/rulesets/<RULESET_ID>
```

If one repo is blocked by a false positive or direct-push workflow and you
cannot wait for a PR, add that repo to the ruleset's `repository_name.exclude`
list rather than disabling the gate org-wide.

## Running the tests

```bash
scripts/tests/test-gitleaks.sh          # installs the pinned gitleaks, needs network
GITLEAKS_BIN=/path/to/gitleaks scripts/tests/test-gitleaks.sh
pytest                                  # runs the full repo suite including test_gitleaks.py
```

The "secret" in the tests is gitleaks' own documented fake AWS key, assembled
from two halves at runtime. It is not a real credential.

## Bumping gitleaks

Edit `GITLEAKS_VERSION` and both checksums in `scripts/install-gitleaks.sh` together, copying
the checksums from the release's `gitleaks_<version>_checksums.txt`, then run the tests.
