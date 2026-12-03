# gitleaks secret-leak gate (MIR-2703)

An org-wide gate that fails a pull request when it adds something that looks
like a secret. It uses the **free, MIT-licensed gitleaks binary**, not
GitHub Secret Protection and not `gitleaks/gitleaks-action` (which needs a paid
licence for organizations).

| Piece | Where |
|---|---|
| Reusable / required workflow | `.github/workflows/gitleaks.yml` (staged in `pending-workflows/`, see below) |
| Workflow tests | `.github/workflows/gitleaks-tests.yml` (staged in `pending-workflows/`) |
| Pinned, checksum-verified install | `scripts/install-gitleaks.sh` |
| Scan logic | `scripts/gitleaks-scan.sh` |
| Report sanitizer and summary | `scripts/gitleaks-report.py` |
| PR-mode config check | `scripts/gitleaks-config-check.py` |
| Tests | `scripts/tests/test-gitleaks.sh` |

## Installing the workflow files (one-time, by a person)

autodev cannot push under `.github/workflows/`, so the two workflow files are
staged in `pending-workflows/`. After this change merges, from a clone of this repo:

```bash
git switch -c add-gitleaks-workflows
git mv pending-workflows/gitleaks.yml       .github/workflows/gitleaks.yml
git mv pending-workflows/gitleaks-tests.yml .github/workflows/gitleaks-tests.yml
git commit -m "Add the gitleaks workflow and its tests (MIR-2703)"
```

Then tag a release so callers can pin it (the repo's convention is a moving `v1`
tag plus `v1.x.y`).

## What is scanned

| Event | Scope |
|---|---|
| `pull_request` | `base..head`: only the commits the PR adds |
| `push` to the default branch | `before..after` of the push (all history when `before` is missing, all zeros or unknown) |
| `schedule` (weekly) and `workflow_dispatch` | full history of every ref |

Secrets added and then removed *within* a PR are still found: every commit in the
range is scanned, not just the final tree. Merge commits are scanned too (their
diff against the first parent), so a secret that only appears in a conflict
resolution is caught. One consequence: a PR that merges the base branch into its
branch can be flagged for a secret that is already on the base branch.

Inline `gitleaks:allow` comments are **ignored** (`--ignore-gitleaks-allow`), because the code
being scanned could otherwise approve its own secret. Use the allowlist below.

gitleaks always runs with `--redact`. The job fails on any finding. The job log
shows rule, file, line and short commit only; the report artifact
(`gitleaks-report`, 14 days) has the secret forced to `REDACTED` and the commit
author name, email and commit message removed (gitleaks does not redact commit
messages, which can repeat a secret).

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
To silence one finding instead of a path, add its `Fingerprint` (from the report
artifact) as a line in `.gitleaksignore`.

**A PR cannot allowlist its own secret.** On pull requests the scan reads
`.gitleaks.toml` and `.gitleaksignore` from the PR's *base* commit. To add a fixture
and its allowlist: first merge a PR that only adds the allowlist entry, then add
the fixture. (On pushes and scheduled scans the checked-out, already-reviewed
copy is used.) The scan prints a note when a PR edits either file.

On pull requests, any `[extend]` key other than `useDefault` and `disabledRules` (so `path`
and `url`, in any letter case, since gitleaks reads its config case-insensitively) is **rejected** (exit 2 with an
explanation): gitleaks would load that file from the PR's checkout, so the PR could
edit it. Keep the allowlist inside `.gitleaks.toml` itself.

If you never need an allowlist, you need no file: the defaults apply.

## Enforcement: the org repository ruleset

A ruleset with a **Require workflows to pass before merging** rule runs
`gitleaks.yml` on every pull request in every repo. Org rulesets are an
Enterprise-plan feature with no extra per-seat cost. Evaluate mode records what
would have failed without blocking merges.

Things to know:

* The rule fires on `pull_request` events. Direct pushes and the weekly full scan
  are **not** covered by the ruleset; a repo that wants them adds a small caller
  workflow (snippet at the top of `gitleaks.yml`).
* The ruleset's repository condition cannot filter on "archived"; archived
  repos cannot receive PRs, so nothing runs there.
* The org's Actions policy must allow `actions/checkout` and `actions/upload-artifact`
  (both are pinned by SHA in the workflow).
* The scripts are fetched from this repo at the commit of the workflow file
  (`job.workflow_sha`), falling back to `main`. Pin the ruleset to a commit SHA so
  enforcement only changes when someone updates the ruleset.

### Phase 1: evaluate (about a week)

Look up the two values the JSON needs:

```bash
gh api repos/miriel-ai/autodev-workflows --jq .id     # repository_id (1273750732 at time of writing)
gh api repos/miriel-ai/autodev-workflows/commits/main --jq .sha   # a commit that contains .github/workflows/gitleaks.yml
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
        "do_not_enforce_on_create": false,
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
**Require workflows to pass before merging** > **Add workflow** > repo
`miriel-ai/autodev-workflows`, ref `main` (or the SHA), path
`.github/workflows/gitleaks.yml`.

During the week: open **Settings > Rules > Insights** for the ruleset and review
which repos and PRs would have failed. For each failure, either rotate (real
secret; own ticket) or add a narrow `.gitleaks.toml` allowlist on that repo's default
branch (a fixture or placeholder).

### Phase 2: active

Switch when the failures are only real findings being handled and allowlisted
fixtures:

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

If one repo is blocked by a false positive and you cannot wait for an allowlist
PR, add that repo to the ruleset's `repository_name.exclude` list rather than
disabling the gate org-wide.

## Running the tests

```bash
scripts/tests/test-gitleaks.sh          # installs the pinned gitleaks, needs network
GITLEAKS_BIN=/path/to/gitleaks scripts/tests/test-gitleaks.sh
```

The "secret" in the tests is gitleaks' own documented fake AWS key, assembled
from two halves at runtime. It is not a real credential.

## Bumping gitleaks

Edit `GITLEAKS_VERSION` and both checksums in `scripts/install-gitleaks.sh` together, copying
the checksums from the release's `gitleaks_<version>_checksums.txt`, then run the tests.
