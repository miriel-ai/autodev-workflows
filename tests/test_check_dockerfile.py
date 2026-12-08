"""Fixture matrix for check_dockerfile.py.

Dockerfile fixtures live in the tables below and are written to a temp dir. The allowed tests
run against the real policy/base-images.yml, so emptying or breaking the policy fails them; the
rejected and unparseable tests run the real script, so a check that always passes fails them.
Versions are derived from the policy's floors, so raising a floor needs no edits here.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

import check_dockerfile as cd

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "check_dockerfile.py"
POLICY = ROOT / "policy/base-images.yml"
SHA = "sha256:" + "a" * 64


def _floor(name):
    spec = next(i for i in yaml.safe_load(POLICY.read_text())["images"] if i["name"] == name)
    parts = [int(p) for p in spec["min_version"].split(".")]
    return parts + [0] * (3 - len(parts))


NODE_FLOOR, PY_FLOOR = _floor("node"), _floor("python")
dotted = lambda parts: ".".join(map(str, parts))  # noqa: E731
NODE = f"node:{dotted(NODE_FLOOR)}-alpine"  # exactly at the floor
NODE_NEWER = f"node:{NODE_FLOOR[0] + 2}.1.0-slim"


def below(floor):
    """The version just under a floor: one patch down, else one minor down, else the previous major."""
    major, minor, patch = floor
    if patch:
        return [major, minor, patch - 1]
    return [major, minor - 1, 99] if minor else [major - 1, 99, 99]


NODE_BELOW = f"node:{dotted(below(NODE_FLOOR))}-alpine"
PYTHON = f"python:{dotted(PY_FLOOR)}-slim"

MULTISTAGE = f"""\
# a comment, then a stage per concern
FROM --platform=linux/amd64 {NODE} AS build
WORKDIR /src
RUN npm ci \\
  # comment inside a continuation
  && npm run build

FROM build AS test
RUN npm test

FROM scratch AS assets
COPY --from=build /src/dist /dist

FROM nginx:stable-alpine-slim
COPY --from=assets /dist /usr/share/nginx/html
COPY --from=0 /src/package.json /package.json
RUN --mount=type=cache,target=/tmp,from=build true
"""

ALLOWED = {
    "node-alpine": f'FROM {NODE}\nCMD ["node", "server.js"]\n',
    "node-newer-slim": f"FROM {NODE_NEWER}\n",
    "node-alpine324-tag": 'FROM node:26.14.0-alpine3.24\nCMD ["node", "server.js"]\n',
    "node-alpine324-digest": f"FROM node:26.14.0-alpine3.24@{SHA}\nFROM docker.io/library/node@{SHA}\n",
    "node-docker-io": f"FROM docker.io/library/{NODE_NEWER}\n",
    "python-slim": f"FROM {PYTHON}\nRUN pip install flask\n",
    "python-slim-bookworm": f"FROM python:{PY_FLOOR[0]}.{PY_FLOOR[1] + 1}.1-slim-bookworm\n",
    "tab-separated": f"FROM\t{NODE}\nRUN\techo hi\n",
    "flags-with-plain-values": f"FROM {NODE}\nCOPY --chown=app:app --chmod=755 . /app\n",
    "nginx-alpine": "FROM nginx:alpine\nCOPY dist /usr/share/nginx/html\n",
    "nginx-unprivileged": "FROM nginxinc/nginx-unprivileged:1.27-alpine\n",
    "digest-is-the-pin": f"FROM node@{SHA}\nFROM node:22-alpine@{SHA}\n",
    "multistage": MULTISTAGE,
    "arg-from": f"ARG NODE_VERSION={dotted(NODE_FLOOR)}\nARG VARIANT=alpine\nFROM node:${{NODE_VERSION}}-$VARIANT AS build\nFROM {PYTHON}\n",
    "forward-stage-ref": f"FROM {NODE} AS app\nCOPY --from=builder /x /x\nFROM {NODE} AS builder\n",
    "crlf": f"FROM {NODE}\r\nRUN echo hi\r\n".encode(),
    "comment-with-equals-after-the-first-instruction": f"FROM {NODE}\n# note=value\nRUN true\n",
    "quoted-words-after-the-flags": f"FROM {NODE}\nRUN A='hello world' /bin/true\nRUN './build script.sh'\nCOPY \"my file\" /x\n",
}

# name -> (Dockerfile text, line of the rejected image, substrings the message must contain)
REJECTED = {
    "php": ("FROM php:8.2-apache\nCOPY . /var/www/html\n", 1, ["php:8.2-apache", "banned", "Allowed base images", "node"]),
    "wordpress": ("FROM wordpress:6\n", 1, ["wordpress:6", "banned"]),
    "node-old": ("FROM node:18.0.0-alpine\n", 1, ["node:18.0.0-alpine", "below the minimum"]),
    "node-below-floor": (f"FROM {NODE_BELOW}\n", 1, [NODE_BELOW, "below the minimum"]),
    "node-floating-variant": ("FROM node:22-alpine3.20\n", 1, ["pin the patch version"]),
    "node-floating-major": ("FROM node:24-slim\n", 1, ["pin the patch version"]),
    "python-floating": ("FROM python:3.12-slim\n", 1, ["pin the patch version"]),
    "node-latest": ("FROM node\n", 1, ["no tag", "latest"]),
    "other-registry": (f"FROM ghcr.io/someone/{NODE}\n", 1, ["ghcr.io/someone/node", "not an allowed base image"]),
    "disallowed-image-with-digest": (f"FROM php@{SHA}\n", 1, ["banned"]),
    "second-stage": (f"FROM {NODE} AS build\nFROM php:8.2-apache\n", 2, ["php:8.2-apache"]),
    "copy-from": (f"FROM {NODE}\nCOPY --from=php:8.2-apache /usr/local/bin/php /php\n", 2, ["php:8.2-apache"]),
    "add-from": (f"FROM {NODE}\nADD --from=php:8.2-apache /usr/local/bin/php /php\n", 2, ["php:8.2-apache"]),
    "run-mount": (f"FROM {NODE}\nRUN --mount=type=bind,from=php:8.2-apache,target=/x true\n", 2, ["php:8.2-apache"]),
    "run-mount-numeric-from-is-an-image": (f"FROM {NODE}\nRUN --mount=type=bind,from=0,target=/x true\n", 2, ["'0' is not an allowed base image"]),
    "split-flag": (f"FROM {NODE}\nCOPY --fro\\\nm=php:8.2-apache /a /b\n", 2, ["php:8.2-apache"]),
    "unknown-stage-name-is-an-image": (f"FROM {NODE}\nCOPY --from=build /a /b\n", 2, ["'build' is not an allowed base image"]),
    "arg-literal-default-php": ("ARG BASE=php:8.2-apache\nFROM ${BASE}\n", 2, ["php:8.2-apache", "banned"]),
    "stage-alias-does-not-hide-later-image": (f"FROM {NODE} AS node\nFROM php:8.2-apache AS php\nFROM php\n", 2, ["php:8.2-apache"]),
}

# name -> (Dockerfile bytes, substring of the failure message). Each shape is outside the supported
# grammar, so it must fail the file instead of passing.
UNPARSEABLE = {
    "garbage": (b"this is not a dockerfile\n", "unsupported or unknown instruction"),
    "empty": (b"", "no FROM instruction"),
    "binary": (b"FROM node\n\xff\xfe\x00bad\n", "must be ASCII"),
    "instruction-before-from": (f"RUN echo hi\nFROM {NODE}\n".encode(), "before the first FROM"),
    "onbuild": (f"FROM {NODE}\nONBUILD COPY --from=php:8.2-apache /a /b\n".encode(), "ONBUILD"),
    # parser directives
    "syntax-directive": (f"# syntax=docker/dockerfile:1\nFROM {NODE}\n".encode(), "parser directives"),
    "syntax-directive-trailing-text": (f"# syntax=evil.example/frontend:1 trailing text\nFROM {NODE}\n".encode(), "parser directives"),
    "syntax-directive-no-space": (f"#syntax=evil.example/frontend:1\nFROM {NODE}\n".encode(), "parser directives"),
    "escape-directive": (f"# escape=\x60\nFROM {NODE}\n".encode(), "parser directives"),
    "unknown-directive": (f"# note=x\n# escape=\x60\nFROM {NODE}\nCOPY --fro\x60\nm=php:8.2-apache /a /b\n".encode(), "parser directives"),
    # heredocs and << forms
    "heredoc": (f"FROM {NODE}\nRUN <<EOF\nFROM php:8.2-apache\nEOF\n".encode(), "heredocs"),
    "heredoc-spaced": (f"FROM {NODE}\nRUN cat << EOF\nx\nEOF\n".encode(), "heredocs"),
    "heredoc-copy": (f"FROM {NODE}\nCOPY <<EOF /tmp/t\nx\nEOF\n".encode(), "heredocs"),
    "heredoc-suffix": (f"FROM {NODE}\nRUN cat <<EOF-suffix\nx\nEOF-suffix\n".encode(), "heredocs"),
    "here-string": (f"FROM {NODE}\nRUN cat <<< hello\n".encode(), "heredocs"),
    "shift-operator": (f"FROM {NODE}\nRUN echo $((1<<2))\n".encode(), "heredocs"),
    "heredoc-in-quotes": (f"FROM {NODE}\nRUN echo 'x<<EOF'\nFROM php:8.2-apache\n".encode(), "heredocs"),
    # FROM shapes
    "from-no-alias": (f"FROM {NODE} AS\n".encode(), "cannot parse FROM"),
    "from-extra-tokens": (f"FROM {NODE} AS a b\n".encode(), "cannot parse FROM"),
    "from-double-quoted": (b'FROM "node:22.23.4-alpine"\n', "single unquoted"),
    "from-single-quoted": (b"FROM 'node:22.23.4-alpine'\n", "single unquoted"),
    "from-unsupported-char": (b"FROM node:${V%x}\n", "single unquoted"),
    "from-bad-flag": (f"FROM --bogus=1 {NODE}\n".encode(), "--platform"),
    "from-platform-variable": (f"FROM --platform=$BUILDPLATFORM {NODE}\n".encode(), "--platform"),
    # ARG shapes
    "arg-no-default": (b"ARG BASE\nFROM ${BASE}\n", "plain literal default"),
    "arg-quoted-default": (b'ARG BASE="node:22.23.4-alpine"\nFROM ${BASE}\n', "plain literal default"),
    "arg-default-with-expansion": (b"ARG A=x\nARG BASE=${A}\nFROM ${BASE}\n", "plain literal default"),
    "arg-after-first-from": (f"FROM {NODE} AS a\nARG V=x\nFROM node:$V\n".encode(), "plain literal default"),
    "arg-auto-platform": (f"ARG TARGETARCH=amd64\nFROM node:{dotted(NODE_FLOOR)}-$TARGETARCH\n".encode(), "plain literal default"),
    "arg-with-operator": (f"ARG V={dotted(NODE_FLOOR)}\nFROM node:${{V:-1}}\n".encode(), "variable expansion"),
    "arg-in-fallback": (b"ARG BASE=${TARGETARCH:+php:8.2-apache}\nFROM ${BASE:-node:22.23.4-alpine}\n", "variable expansion"),
    "arg-declared-twice": (b"ARG V=1\nARG V=2\nFROM node:$V\n", "declared twice"),
    "arg-unparseable-operand": (b'ARG A="x y"\nFROM node:22.23.4-alpine\n', "cannot parse ARG"),
    # flags: raw text only, no decoding
    "quoted-copy-flag-name": (f'FROM {NODE}\nCOPY --fr"om"=php:8.2-apache /a /b\n'.encode(), "supported form"),
    "quoted-mount-flag-name": (f'FROM {NODE}\nRUN --mo"unt"=type=bind,from=php:8.2-apache,target=/x true\n'.encode(), "supported form"),
    "fully-quoted-flag": (f'FROM {NODE}\nCOPY "--from=php:8.2-apache" /a /b\n'.encode(), "supported form"),
    "quoted-mount-field": (f'FROM {NODE}\nRUN --mount=type=bind,"from=php:8.2-apache",target=/x true\n'.encode(), "supported form"),
    "unterminated-flag-quote": (f'FROM {NODE}\nCOPY "--from=php:8.2-apache /a /b\n'.encode(), "supported form"),
    "from-flag-without-equals": (f"FROM {NODE}\nCOPY --from php:8.2-apache /a /b\n".encode(), "supported form"),
    "from-flag-variable": (f"FROM {NODE}\nCOPY --from=$IMG /a /b\n".encode(), "literal stage name or image"),
    # line splitting
    "escaped-escape": (f"FROM {NODE}\nRUN echo hi \\\\\nFROM php:8.2-apache\n".encode(), "doubled backslash"),
    "vertical-tab-line-split": (b"# comment\x0bFROM node:22.23.4-alpine AS php\nFROM php\n", "control character"),
    "bare-cr-line-split": (b"FROM node:22.23.4-alpine\rFROM php:8.2-apache\n", "control character"),
    "unicode-line-separator": ("# c\u2028FROM node:22.23.4-alpine AS php\nFROM php\n".encode(), "must be ASCII"),
    "utf8-bom": (f"\ufeffFROM {NODE}\n".encode(), "must be ASCII"),
    "non-ascii-in-comment": (f"FROM {NODE}\n# caf\u00e9\n".encode(), "must be ASCII"),
    "non-ascii-in-run": (f"FROM {NODE}\nRUN echo\u00a0hi\n".encode(), "must be ASCII"),
    "backslash-nbsp-continuation": (f"FROM nginx:alpine\nRUN echo hi \\\u00a0\nFROM php:8.2-apache\n".encode(), "must be ASCII"),
    "backslash-then-blanks-at-line-end": (f"FROM {NODE}\nRUN echo hi \\ \nFROM php:8.2-apache\n".encode(), "followed by spaces or tabs"),
    # flags: every leading --word must be exactly --lowercase-name=plain-value
    "escaped-copy-flag-name": (f"FROM {NODE}\nCOPY --fr\\om=php:8.2-apache /a /b\n".encode(), "supported form"),
    "escaped-mount-flag-name": (f"FROM {NODE}\nRUN --mo\\unt=type=bind,from=php:8.2-apache,target=/x true\n".encode(), "supported form"),
    "escaped-mount-field-name": (f"FROM {NODE}\nRUN --mount=type=bind,fr\\om=php:8.2-apache,target=/x true\n".encode(), "supported form"),
    "escaped-leading-dash": (f"FROM {NODE}\nCOPY \\--from=php:8.2-apache /a /b\n".encode(), "supported form"),
    "quote-in-flag-value": (f'FROM {NODE}\nCOPY --chown="a:b" . /x\n'.encode(), "supported form"),
    "uppercase-flag-name": (f"FROM {NODE}\nCOPY --FROM=php:8.2-apache /a /b\n".encode(), "supported form"),
    "flag-without-value": (f"FROM {NODE}\nCOPY --link . /x\n".encode(), "supported form"),
}


def run(*args, env=None):
    if env is None:  # plain messages, even when the suite itself runs under GitHub Actions
        env = {**os.environ, "GITHUB_ACTIONS": "false"}
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        capture_output=True, text=True, cwd=ROOT, env=env,
    )


def write(tmp_path, name, content):
    path = tmp_path / f"{name}.Dockerfile"
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return path


@pytest.mark.parametrize("name", sorted(ALLOWED))
def test_allowed_passes(tmp_path, name):
    result = run(write(tmp_path, name, ALLOWED[name]))
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


@pytest.mark.parametrize("name", sorted(REJECTED))
def test_rejected_fails_with_reason(tmp_path, name):
    text, line, needles = REJECTED[name]
    path = write(tmp_path, name, text)
    result = run(path)
    assert result.returncode == 1, result.stdout + result.stderr
    first = result.stderr.splitlines()[0]
    assert first.startswith(f"{path}:{line}: REJECTED")
    for needle in needles:
        assert needle in first


@pytest.mark.parametrize("name", sorted(UNPARSEABLE))
def test_outside_the_grammar_fails_loud(tmp_path, name):
    content, needle = UNPARSEABLE[name]
    result = run(write(tmp_path, name, content))
    assert result.returncode == 1, result.stdout + result.stderr
    assert "cannot " in result.stderr
    assert needle in result.stderr


def test_php_failure_message_names_file_line_image_and_allowed_set(tmp_path):
    path = write(tmp_path, "php", REJECTED["php"][0])
    msg = run(path).stderr.splitlines()[0]
    assert f"{path}:1:" in msg and "'php:8.2-apache'" in msg
    for allowed in ("node", "python", "nginx", "nginxinc/nginx-unprivileged"):
        assert allowed in msg


def test_one_bad_file_fails_the_batch(tmp_path):
    good = write(tmp_path, "good", ALLOWED["node-alpine"])
    bad = write(tmp_path, "bad", REJECTED["php"][0])
    result = run(good, bad)
    assert result.returncode == 1
    assert "1 of 2" in result.stderr


def test_glob_expansion_recursive(tmp_path):
    (tmp_path / "a/b").mkdir(parents=True)
    write(tmp_path / "a", "x", ALLOWED["node-alpine"])
    write(tmp_path / "a/b", "y", ALLOWED["python-slim"])
    assert run(f"{tmp_path}/**/*.Dockerfile").returncode == 0
    write(tmp_path / "a/b", "z", REJECTED["php"][0])
    assert run(f"{tmp_path}/**/*.Dockerfile").returncode == 1


def test_exact_path_wins_over_glob_syntax(tmp_path):
    odd = write(tmp_path, "service[blue]", REJECTED["php"][0])
    write(tmp_path, "serviceb", ALLOWED["node-alpine"])
    result = run(odd)
    assert result.returncode == 1
    assert "service[blue]" in result.stderr


def test_pattern_matching_nothing_is_an_error(tmp_path):
    result = run(tmp_path / "nope-*.Dockerfile")
    assert result.returncode == 2
    assert "no Dockerfile matches" in result.stderr


def test_github_actions_annotation_format(tmp_path):
    path = write(tmp_path, "php", REJECTED["php"][0])
    result = run(path, env={**os.environ, "GITHUB_ACTIONS": "true"})
    assert result.returncode == 1
    assert result.stderr.startswith("::error file=")
    assert ",line=1::" in result.stderr.splitlines()[0]


def test_github_actions_annotation_escapes_newlines_in_the_path(tmp_path):
    folder = tmp_path / "x\n::error::injected"
    folder.mkdir()
    result = run(write(folder, "php", REJECTED["php"][0]), env={**os.environ, "GITHUB_ACTIONS": "true"})
    lines = result.stderr.splitlines()
    assert result.returncode == 1
    assert "%0A" in lines[0]
    assert not any(line.startswith("::error::injected") for line in lines)


# ---------------------------------------------------------------- policy file


def test_real_policy_shape():
    data = yaml.safe_load(POLICY.read_text())
    assert isinstance(data["version"], int)
    names = {i["name"] for i in data["images"]}
    assert {"node", "python", "nginx", "nginxinc/nginx-unprivileged"} <= names
    assert "php" not in names
    assert "php" in {b["name"] for b in data["banned"]}
    policy = cd.Policy.load(POLICY)
    for name, floor, tag in (("node", NODE_FLOOR, "-alpine"), ("python", PY_FLOOR, "-slim")):
        assert policy.images[name]["floor"] is not None
        assert policy.check_ref(name, f"{dotted(floor)}{tag}", False) is None
        assert "below the minimum" in policy.check_ref(name, f"{dotted(below(floor))}{tag}", False)


def test_node_examples_default_to_the_inspector_supported_alpine():
    # MIR-2903: plain -alpine is Alpine 3.25, which Amazon Inspector cannot scan.
    spec = next(i for i in yaml.safe_load(POLICY.read_text())["images"] if i["name"] == "node")
    assert spec["examples"][0] == "26.14.0-alpine3.24"
    assert "3.25" in spec["guidance"] and "Inspector" in spec["guidance"]
    policy = cd.Policy.load(POLICY)
    assert all(policy.check_ref("node", tag, False) is None for tag in spec["examples"])


@pytest.mark.parametrize(
    "content",
    ["", "# only a comment\n", "version: 1\n", "version: 1\nimages: []\n", "images:\n  - name: node\n    tag_pattern: '.*'\n", "- just\n- a list\n"],
)
def test_empty_or_broken_policy_fails_loud(tmp_path, content):
    policy = tmp_path / "p.yml"
    policy.write_text(content)
    result = run("--policy", policy, write(tmp_path, "ok", ALLOWED["node-alpine"]))
    assert result.returncode == 2
    assert "policy" in result.stderr


@pytest.mark.parametrize("extra", ["banned: true\n", "banned: {a: 1}\n", "examples_bad"])
def test_malformed_optional_policy_fields_exit_2(tmp_path, extra):
    body = "version: 1\nimages:\n  - name: node\n    tag_pattern: '.*'\n"
    policy = tmp_path / "p.yml"
    policy.write_text(body + ("    examples: 1\n" if extra == "examples_bad" else extra))
    result = run("--policy", policy, write(tmp_path, "ok", ALLOWED["node-alpine"]))
    assert result.returncode == 2
    assert "Traceback" not in result.stderr


def test_missing_policy_fails_loud(tmp_path):
    result = run("--policy", tmp_path / "missing.yml", write(tmp_path, "ok", ALLOWED["node-alpine"]))
    assert result.returncode == 2


def test_min_version_requires_version_group(tmp_path):
    policy = tmp_path / "p.yml"
    policy.write_text("version: 1\nimages:\n  - name: node\n    tag_pattern: '.*'\n    min_version: '22'\n")
    assert run("--policy", policy, write(tmp_path, "ok", ALLOWED["node-alpine"])).returncode == 2


def test_custom_policy_replaces_the_default(tmp_path):
    policy = tmp_path / "p.yml"
    policy.write_text("version: 7\nimages:\n  - name: php\n    tag_pattern: '8\\.2\\.35-apache'\n")
    assert run("--policy", policy, write(tmp_path, "php-ok", "FROM php:8.2.35-apache\n")).returncode == 0
    assert run("--policy", policy, write(tmp_path, "php-old", REJECTED["php"][0])).returncode == 1
    assert run("--policy", policy, write(tmp_path, "node", ALLOWED["node-alpine"])).returncode == 1


# ---------------------------------------------------------------- unit: tag matrix


@pytest.fixture(scope="module")
def policy():
    return cd.Policy.load(POLICY)


@pytest.mark.parametrize(
    "ref,ok",
    [
        (NODE, True), (f"node:{dotted(NODE_FLOOR)}", True), (NODE_NEWER, True),
        (f"node:{dotted(NODE_FLOOR)}-alpine3.22", True),
        ("node:26.14.0-alpine3.24", True), ("node:26.14.0-alpine", True), ("node:26.14.0-alpine3.24-evil", False),
        ("node:26-alpine3.24", False), ("node:26.14.0-alpine3.24@" + SHA, True), ("node@" + SHA, True), (f"node:{NODE_FLOOR[0] + 1}.0.0-bookworm-slim", True),
        (NODE_BELOW, False), ("node:22", False), ("node:22.23", False), ("node:23-alpine", False),
        ("node:22.5.0-alpine", False), ("node:lts-alpine", False), (f"node:{dotted(NODE_FLOOR)}-alpine-evil", False),
        (PYTHON, True), (f"python:{PY_FLOOR[0]}.{PY_FLOOR[1] + 2}.1-slim-bookworm", True),
        ("python:3.12-slim", False), ("python:3.12.4", False), ("python:3.12.4-alpine", False), ("python:3.9.2-slim", False),
        ("nginx:alpine", True), ("nginx:1.27-alpine", True), ("docker.io/library/nginx:alpine", True),
        ("nginx:latest", False), ("nginx:1.27", False),
        ("nginxinc/nginx-unprivileged:alpine", True), ("nginxinc/nginx-unprivileged:latest", False),
        ("php:8.2.35-apache", False), ("php:8.4-cli", False), ("alpine:3.20", False), ("ubuntu:24.04", False),
    ],
)
def test_check_ref_matrix(policy, ref, ok):
    name, tag, digest = cd._split_image(ref)
    assert (policy.check_ref(name, tag, digest) is None) is ok
