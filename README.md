# autodev-workflows

Public mirror of **autodev**'s cross-org-callable reusable GitHub Actions
workflows.

autodev's CI/CD lives in a **private** repo (`miriel-ai/miriel-infra`), and
GitHub only lets a private repo's reusable workflows be called from the **same
org** — there is no setting that grants an arbitrary external org access to a
private repo's reusable workflows. So any reusable workflow that has to run in a
**customer's own CI** is published here, in a public repo, where any org can
`uses:` it.

This repo is the **single source of truth** for the workflows it holds: a public
reusable workflow is callable same-org as well as cross-org, so same-org repos
reference these public copies too and there is only ever one definition to keep
in sync.

## Workflows

### `cleanup-ecr-tags.yml`

On PR close / branch delete (reactive mode) or on a schedule (audit mode),
cancels a branch's in-progress builds and batch-deletes its ECR image tags, so
the deploy-controller's "branch is gone → tear the preview stack down" path
fires. It must run in the **calling repo's** CI: it needs `actions: write`
there (to cancel sibling build runs) plus the caller's ECR credentials, which
is why it can't move server-side.

Add it to the calling repo's own `.github/workflows/cleanup-ecr-tags.yml`:

```yaml
name: Cleanup ECR Branch Tags

on:
  pull_request:
    types: [closed]
  delete:

jobs:
  cleanup:
    permissions:
      contents: read
      id-token: write   # assume the ECR role via OIDC
      actions: write    # cancel in-progress build runs
    uses: miriel-ai/autodev-workflows/.github/workflows/cleanup-ecr-tags.yml@v1
    with:
      images_json: '[{"image":"<org>/<ecr-repo>","target_segment":"dev"}]'
      build_workflow_name: build-and-push-to-ecr.yml
      role_to_assume: ${{ vars.AUTODEV_ECR_ROLE_ARN }}
      # build_server_id: build-server-1   # default; must match the build tag prefix
      # aws_region: us-east-2             # default
```

**Authentication is GitHub OIDC only** — there is no static-key fallback. The
caller passes `role_to_assume` (the ARN of an IAM role whose trust policy lets
this repo's OIDC token mint ECR credentials) and grants the calling job
`id-token: write`. The workflow holds no secrets of its own.

`role_to_assume` can come from a repository **variable** (as an input under
`with:`, above) or from a repository **secret**. GitHub does not expose the
`secrets` context inside a caller's `with:` block, so a repo that keeps the ARN
as a secret passes it through the job's `secrets:` block instead — same name,
different block:

```yaml
    uses: miriel-ai/autodev-workflows/.github/workflows/cleanup-ecr-tags.yml@v1
    with:
      images_json: '[{"image":"<org>/<ecr-repo>","target_segment":"dev"}]'
      build_workflow_name: build-and-push-to-ecr.yml
    secrets:
      role_to_assume: ${{ secrets.AWS_ECR_ROLE_ARN }}
```

Pass one or the other; the secret takes precedence if both are set, and the
run fails up front with a clear error if neither is. (`secrets: inherit` also
works, provided the caller's secret is literally named `role_to_assume`.)

For a daily orphan sweep, add a second `schedule`-triggered job that passes
`mode: audit` (and, once a few dry runs look sane, `dry_run: false`). Audit
mode treats a branch's tags as orphaned when the branch no longer exists —
and also when the branch **does** still exist but every pull request whose
head is that branch is closed or merged, with none open. That second rule
catches branches recreated by a push during or after the merge (common with
delete-branch-on-merge), which would otherwise hold their preview alive
indefinitely. It is guarded by:

* `pr_closed_grace_hours` (default `24`): the most recent PR must have closed
  more than this many hours ago, so a just-merged PR's preview isn't yanked
  mid-review.
* A branch with **no PRs at all** keeps its tags (same as before), and any
  **open PR wins** — a branch reused by a new PR is never reaped. Only PRs
  whose head lives in the calling repo count; a fork's PR that reuses the
  branch name neither keeps nor reaps the tags.
* The repository's **default branch** and any **protected branch** are never
  reaped by this rule, whatever their PRs say. If a PR lookup fails, the
  branch is kept.
* `delete_stale_branches` (default `false`): when such a branch is reaped,
  also delete the branch itself. This needs the calling job to grant
  `contents: write` instead of `contents: read`.

The PR lookup needs the audit job's token to read pull requests, so a
private calling repo should add `pull-requests: read` to the audit job's
`permissions` (without it every lookup fails and live branches are simply
kept, as before):

```yaml
  audit:
    permissions:
      contents: read        # write, if delete_stale_branches: true
      id-token: write
      actions: write        # validated for every job, even in audit mode
      pull-requests: read
    uses: miriel-ai/autodev-workflows/.github/workflows/cleanup-ecr-tags.yml@v1
    with:
      mode: audit
      images_json: '[{"image":"<org>/<ecr-repo>","target_segment":"dev"}]'
      build_workflow_name: build-and-push-to-ecr.yml
      role_to_assume: ${{ vars.AUTODEV_ECR_ROLE_ARN }}
      # dry_run: false              # once a few dry runs look sane
      # pr_closed_grace_hours: 24   # default
```

`dry_run` (default `true`) stays report-only throughout: it lists the tags —
and, with `delete_stale_branches`, the branches — that would be reaped without
touching anything. See the workflow's input descriptions for these and the
legacy-tag knobs.

### `tolgalen-release.yml`

Cuts a **Tol Galen release** for one environment from the calling repo's own
CI, after its image build, and optionally activates it. It authenticates with
a **per-environment deploy token** (`adep_…`) minted in the autodev console on
that environment's page, stored as a secret in the calling repo. The token is
scoped to that one environment and to the acts granted at mint: a dev token
usually carries `activate`; a prod token is cut-only unless an org admin
granted `activate`, so prod CI stages the release and a person (console) or an
agent (MCP, with confirm) activates it.

```yaml
  deploy-dev:
    needs: build
    uses: miriel-ai/autodev-workflows/.github/workflows/tolgalen-release.yml@v1
    with:
      environment: widget-dev
      images: '{"frontend_tag": "${{ needs.build.outputs.web_tag }}", "backend_tag": "${{ needs.build.outputs.api_tag }}"}'
      commit: ${{ github.sha }}
      activate: true
    secrets:
      deploy_token: ${{ secrets.TOLGALEN_DEPLOY_TOKEN_DEV }}
```

Pass either `images` (a tag per slot, as the component declares its slots) or
`branch` (the control plane resolves the branch's newest built tags, or, with
`commit`, that commit's build). `api_url` names the plane the environment
lives on and defaults to the prod plane, `https://autodev.miriel.ai`; the dev
plane is `https://autodev.builds.miriel.ai`, and the workflow refuses any
other value, so the token is never sent anywhere else or over plain HTTP. A
token is valid on one plane only. The workflow calls only
`$api_url/api/deploy/...` with the token as a bearer; it holds no credentials
of its own and never prints the token. The full lane
(minting tokens, scopes, the prod rule) is documented in miriel-infra's
`docs/tolgalen-deploy-tokens.md` (miriel-internal).

### `check-dockerfile.yml`

> **Advisory.** The job runs with `continue-on-error`: a rejection is reported as an
> annotation and a failed step but does not fail the calling workflow. A Dockerfile
> parser cannot match BuildKit exactly, so the enforcing gate is a post-build check of
> the resolved base image, not this workflow.

Reports Dockerfiles whose base image is not on the allowlist.
Used by the App Builder lane (generated apps in `miriel-apps`), but it is
runtime-agnostic: it only reads Dockerfiles.

```yaml
  check-dockerfile:
    permissions:
      contents: read
    uses: miriel-ai/autodev-workflows/.github/workflows/check-dockerfile.yml@v1
    with:
      paths: "*/Dockerfile"   # globs, whitespace-separated; default "**/Dockerfile"
      # workflows_ref: v1     # where the script + policy come from; keep equal to the @ref above
```

The same check runs locally: `python check_dockerfile.py path/to/Dockerfile` (needs PyYAML).

#### Base-image policy

The allowlist is `policy/base-images.yml` (it carries a `version` field). It is a tag
allowlist: each entry names an image, a `tag_pattern` regex and an optional
`min_version` floor; `banned` entries (PHP, WordPress) only sharpen the rejection
message. Today: node >= 22.23.4, python >= 3.11 slim, nginx alpine and
`nginxinc/nginx-unprivileged` alpine. PHP is banned outright.

**Alpine release for node (MIR-2903).** Amazon Inspector's ECR scanning supports Alpine
3.22, 3.23 and 3.24 only ([supported
operating systems](https://docs.aws.amazon.com/inspector/latest/user/supported.html), "Amazon
ECR scanning"). The plain `node:26-alpine` / `node:26.14.0-alpine` tags currently resolve to
Alpine 3.25, so an image built on them comes back `UNSUPPORTED_IMAGE` and the scan gate cannot
judge it. New apps default to `node:26.14.0-alpine3.24`; the allowlist accepts that tag, any
`node:X.Y.Z-alpine3.NN` tag, and an `@sha256:` digest of it (for example the multi-arch index
`sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f`). The plain `-alpine`
tag is still accepted (running it is fine, it is only unscannable); the policy's examples and
`guidance` steer agents to the 3.24 tag. When Inspector lists Alpine 3.25, return to the plain
tag.

**Pinning.** node and python must pin the full patch version
(`node:22.23.4-alpine`); a floating tag such as `node:22-alpine3.20` fails with "pin the
patch version", because it can resolve to an old release. A reference with an
`@sha256:` digest is accepted for any listed image: the digest is the pin. The
checker cannot tell which version a digest is, so confirming the resolved base
after the build is a separate, later step. Build with `pull: true` so floating nginx
tags are current.

**Fail closed.** The checker reads a narrow Dockerfile grammar and rejects, with
a reason, anything outside it. A construct it cannot read exactly is a false
reject ("simplify your Dockerfile"), never a pass. Rejected:

- parser directives: `# syntax=`, `# escape=`, and any `# name=value` comment before the first
  instruction (the default Dockerfile frontend is the only one supported);
- heredocs and any other `<<` in `RUN`, `COPY`, `ADD`; `ONBUILD`; unknown instructions;
- anything that is not ASCII (any byte >= 0x80, including a BOM or a non-breaking space), any
  control character other than tab and LF (CR only inside CRLF), lines ending in a doubled
  backslash, and a backslash followed by spaces or tabs at the end of a line (a line
  continues only when its last byte is the backslash);
- a `FROM` that is not `FROM [--platform=<literal>] IMAGE [AS name]` with one unquoted
  `[registry/]name[:tag][@digest]` image. `--platform` takes a literal only
  (`--platform=linux/amd64`; `$BUILDPLATFORM` is rejected). The image may use `$NAME` or
  `${NAME}` only for an `ARG` declared before the first `FROM` with a plain literal
  default (no quotes, no expansions); the builder-set platform ARGs never qualify;
- `COPY`/`ADD --from=` and `RUN --mount=...from=` operands that are not a literal
  stage name, stage index or image. Every leading `--` word on `FROM`, `COPY`, `ADD` and `RUN`
  must be exactly `--lowercase-name=value`, with no space, quote or backslash in the value,
  and a word that would become such a flag once Docker removes quotes or backslashes is
  rejected too. That also rejects boolean flags such as `COPY --link` (use a plain
  `--name=value` form or drop the flag).

Every image left after parsing, `FROM` and `--from` operands alike, must be on the
allowlist. Stage references (including forward ones in `--from`) and `scratch` are
fine. The check sees ARG defaults only, so the build must not override a
base-image ARG with `--build-arg`.

#### Known limits (advisory)

This checker is an advisory pre-check, not a security boundary. A Dockerfile parser
cannot match BuildKit exactly, and review rounds 1 to 6 kept finding bypasses. The
classes found so far, one line each:

- Parser fidelity against BuildKit: line continuations, heredocs, quoting and
  backslash escapes in flags, Unicode whitespace and line separators. The fail-closed
  grammar above turns most of these into false rejects, but it is a denylist of shapes
  and cannot be proven complete.
- Untrusted `# syntax=` frontends: BuildKit runs the named image instead of its own
  parser, so any frontend can ignore every `FROM` checked here. All directives are now
  rejected, but only by this checker.
- Sequential `ARG` expansion: multi-operand `ARG` lines, defaults that reference earlier
  ARGs, builder-set platform ARGs and overrides all change what a `FROM` resolves to.
  Only plain literal defaults are accepted now.
- Mount and `--from` indices: a bare number is a stage index for `COPY`/`ADD --from` but
  an image reference for `RUN --mount=from=`.
- Digests: a digest-pinned reference is accepted as its own pin, and the checker cannot
  tell which version the digest is.

The enforcing gate is the post-build check of the resolved base image
(`scripts/check_resolved_base.py`, below), not this checker. Do not rely on it to keep a banned
image out.

#### `scripts/check_resolved_base.py` (the enforcing post-build gate, MIR-2836)

Run after `docker buildx build` (with `pull: true` and provenance on), on an image pushed
untagged by digest and before it is tagged:

```bash
docker buildx imagetools inspect "$IMAGE@$DIGEST" --format '{{json .Provenance}}' > provenance.json
docker buildx imagetools inspect "$IMAGE@$DIGEST" --format '{{json .Image}}'      > image.json
python -m pip install "pyyaml>=6"   # the checker's only dependency
python scripts/check_resolved_base.py --provenance provenance.json --image image.json
```

It reads the base images BuildKit actually resolved (every `FROM` stage and `--from` image,
from the provenance) and judges each with the same `Policy` as the pre-check, so the
build-arg and parser tricks the pre-check cannot see are caught. Every platform of the image
needs its own provenance that passes; missing provenance, provenance with no docker image,
and an unreadable platform list all fail closed. Platform keys are compared exactly as buildx
prints them (no aliasing: `linux/arm/v8` and `linux/arm64` are different platforms); a
single-platform image needs exactly one provenance. Image inputs other than docker registry
images (`pkg:oci`) fail the build, since the gate cannot judge them.

**Run it from a clone of this repo at a release tag, never from the checkout it judges**
(whoever controls the build controls the checkout). The apps-repo workflow in
`miriel-ai/miriel-infra` (`deploy/miriel-apps-scaffold/`) clones `v1` into `$RUNNER_TEMP`
and runs the script from there. It first ships in the release after v1.3.0 (which added
`check-dockerfile.yml`); a caller that clones an older `v1` finds no script and fails closed, so
release this repo and move `v1` before merging callers that depend on it.

To bump the policy: edit `policy/base-images.yml` (raise a floor, widen a
`tag_pattern`, add an image, change the examples), increment `version`, and run `pytest`. The tests derive their
node and python versions from the policy floors, so a floor bump needs no test
edits; a new image or tag shape needs a row in the `ALLOWED`/`REJECTED` tables (and
the tag matrix at the bottom) in `tests/test_check_dockerfile.py`. The change reaches
callers when the `v1` tag is moved; callers pinned to a `v1.x.y` tag keep the old
policy until they bump.

### `gitleaks.yml`

Secret-leak gate: runs the free gitleaks binary (pinned version +
checksum, always `--redact`, with values and file paths redacted on CI surfaces)
over a PR's or merge-queue group's commits, a push to the default branch, or
locally fetched branch/tag history (weekly / manual), and fails on any finding.
Meant to be required org-wide via a repository ruleset, and callable from any repo:

```yaml
jobs:
  gitleaks:
    permissions:
      contents: read
    uses: miriel-ai/autodev-workflows/.github/workflows/gitleaks.yml@v1
```

A repo can keep an optional `.gitleaks.toml` for known test fixtures. Allowlist format,
the ruleset settings (evaluate, active, rollback) and the install steps are in
[`docs/gitleaks.md`](docs/gitleaks.md).

## Versioning

Pin to the moving major tag:

```yaml
uses: miriel-ai/autodev-workflows/.github/workflows/cleanup-ecr-tags.yml@v1
```

`v1` tracks the latest `v1.x.y` release (`v1.2.0` added `tolgalen-release.yml`;
the release after it adds `check-dockerfile.yml`).
Pin a specific `v1.x.y` tag instead if you need an immutable reference.

## What is *not* here

There is no `comment-deployment-url.yml`. The PR preview comment + GitHub
Deployment record used to be a reusable workflow a caller invoked, but the
deploy-controller now renders that surface (every routed host — dashboard,
`-api`, `-anor`) and posts it **server-side via its GitHub App, for every
org**. There is nothing left for a calling repo to mirror, so the workflow has
been retired. Only workflows that *must* run in the caller's own CI (the ECR
tag cleanup, the Tol Galen release, the Dockerfile check and the gitleaks
secret scan above) live in this public repo.

## Full model

The complete same-org-vs-cross-org split — and why each workflow lands where it
does — is documented in miriel-infra's `.github/workflows/README.md`
(miriel-internal).
