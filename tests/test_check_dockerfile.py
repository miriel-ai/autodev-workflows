"""Fixture matrix for check_dockerfile.py.

Dockerfile fixtures live in the tables below and are written to a temp dir. The
allowed tests run against the real policy/base-images.yml, so emptying or
breaking the policy fails them; the rejected and unparseable tests run the real
script, so a check that always passes fails them.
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

MULTISTAGE = """\
# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM node:22.23.4-alpine AS build
RUN <<EOF
FROM php:8.2-apache
EOF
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
"""

ALLOWED = {
    "node-alpine": 'FROM node:22.23.4-alpine\nCMD ["node", "server.js"]\n',
    "node-floating-major": "FROM docker.io/library/node:24-slim\n",
    "python-slim": "FROM python:3.12-slim\nRUN pip install flask\n",
    "nginx-alpine": "FROM nginx:alpine\nCOPY dist /usr/share/nginx/html\n",
    "nginx-unprivileged": "FROM nginxinc/nginx-unprivileged:1.27-alpine\n",
    "multistage": MULTISTAGE,
    "trusted-syntax-frontends": "# syntax=docker/dockerfile:1.7-labs\n# escape=\\\nFROM node:22.23.4-alpine\n",
    "syntax-frontend-digest": "# syntax=docker/dockerfile:1@sha256:" + "b" * 64 + "\nFROM node:22.23.4-alpine\n",
    "arg-operands-in-order": "ARG PICK=node:22.23.4-alpine BASE=${PICK}\nFROM ${BASE}\n",
    "forward-stage-ref": "FROM node:22.23.4-alpine AS app\nCOPY --from=builder /x /x\nFROM node:22.23.4-alpine AS builder\n",
    "here-string": "FROM node:22.23.4-alpine\nRUN cat <<< hello\n",
    "crlf": b"FROM node:22.23.4-alpine\r\nRUN echo hi\r\n",
    "utf8-bom": b"\xef\xbb\xbfFROM node:22.23.4-alpine\n",
    "heredoc-terminator-with-trailing-space-is-data": "FROM node:22.23.4-alpine\nCOPY <<EOF /tmp/t\nEOF \nFROM php:8.2-apache\nEOF\n",
    "arg-from": "ARG NODE_VERSION=22.23.4\nARG VARIANT=alpine\nFROM node:${NODE_VERSION}-${VARIANT} AS build\nFROM python:${PY:-3.12}-slim\n",
}

# name -> (Dockerfile text, line of the rejected image, substrings the message must contain)
REJECTED = {
    "php": ("FROM php:8.2-apache\nCOPY . /var/www/html\n", 1, ["php:8.2-apache", "banned", "Allowed:", "node"]),
    "wordpress": ("FROM wordpress:6\n", 1, ["wordpress:6", "banned"]),
    "node-old": ("FROM node:18.0.0-alpine\n", 1, ["node:18.0.0-alpine", "below the minimum 22.23.4"]),
    "node-below-floor": ("FROM node:22.23.3-alpine\n", 1, ["node:22.23.3-alpine", "below the minimum 22.23.4"]),
    "node-latest": ("FROM node\n", 1, ["no tag", "latest"]),
    "other-registry": ("FROM ghcr.io/someone/node:22.23.4-alpine\n", 1, ["ghcr.io/someone/node", "not an allowed base image"]),
    "digest-only": (f"FROM node@{SHA}\n", 1, ["pinned by digest"]),
    "tag-and-digest": (f"FROM node:22.23.4-alpine@{SHA}\n", 1, ["pinned by digest", "ignores the tag"]),
    "onbuild-copy-from": ("FROM node:22.23.4-alpine AS base\nONBUILD COPY --from=php:8.2-apache /usr/local/bin/php /php\nFROM base\n", 2, ["php:8.2-apache"]),
    "quoted-mount-field": ('FROM node:22.23.4-alpine\nRUN --mount=type=bind,"from=php:8.2-apache",target=/x true\n', 2, ["php:8.2-apache"]),
    "whole-value-quoted-mount": ('FROM node:22.23.4-alpine\nRUN --mount="type=bind,from=php:8.2-apache,target=/x" true\n', 2, ["php:8.2-apache"]),
    "quoted-copy-flag-name": ('FROM node:22.23.4-alpine\nCOPY --fr"om"=php:8.2-apache /usr/local/bin/php /php\n', 2, ["php:8.2-apache"]),
    "quoted-mount-flag-name": ('FROM node:22.23.4-alpine\nRUN --mo"unt"=type=bind,from=php:8.2-apache,target=/x true\n', 2, ["php:8.2-apache"]),
    "fully-quoted-flag": ('FROM node:22.23.4-alpine\nCOPY "--from=php:8.2-apache" /a /b\n', 2, ["php:8.2-apache"]),
    "untrusted-syntax-frontend": ("# syntax=evil.example/frontend:1\nFROM node:22.23.4-alpine\n", 1, ["syntax=evil.example/frontend:1", "not trusted"]),
    "syntax-frontend-lookalike": ("# syntax=docker/dockerfile:1/../evil\nFROM node:22.23.4-alpine\n", 1, ["not trusted"]),
    "arg-operands-sequential": ("ARG PICK=node:22.23.4-alpine\nARG PICK=php:8.2-apache BASE=${PICK}\nFROM ${BASE}\n", 3, ["php:8.2-apache", "banned"]),
    "split-flag": ("FROM node:22.23.4-alpine\nCOPY --fro\\\nm=php:8.2-apache /a /b\n", 2, ["php:8.2-apache"]),
    "heredoc-in-quotes": ("FROM node:22.23.4-alpine\nRUN echo 'x<<EOF'\nFROM php:8.2-apache\nRUN <<EOF\nhi\nEOF\n", 3, ["php:8.2-apache"]),
    "directive-after-comment": ("# note=x\n# escape=\x60\nFROM node:22.23.4-alpine\nCOPY --fro\\\nm=php:8.2-apache /a /b\n", 4, ["php:8.2-apache"]),
    "second-stage": ("FROM node:22.23.4-alpine AS build\nFROM php:8.2-apache\n", 2, ["php:8.2-apache"]),
    "copy-from": ("FROM node:22.23.4-alpine\nCOPY --from=php:8.2-apache /usr/local/bin/php /php\n", 2, ["php:8.2-apache"]),
    "run-mount": ("FROM node:22.23.4-alpine\nRUN --mount=type=bind,from=php:8.2-apache,target=/x true\n", 2, ["php:8.2-apache"]),
    "arg-override-php": ("ARG BASE=php:8.2-apache\nFROM ${BASE}\n", 2, ["php:8.2-apache", "banned"]),
}

# name -> (Dockerfile bytes, substring of the failure message)
UNPARSEABLE = {
    "garbage": (b"this is not a dockerfile\n", "before the first FROM"),
    "from-no-alias": (b"FROM node:22.23.4-alpine AS\n", "cannot parse FROM"),
    "empty": (b"", "no FROM instruction"),
    "binary": (b"FROM node:22.23.4-alpine\n\xff\xfe\x00bad\n", "cannot read Dockerfile"),
    "arg-no-default": (b"ARG BASE\nFROM ${BASE}\n", "no default value"),
    "unsupported-expansion": (b"FROM node:${V%x}\n", "unsupported"),
    "bad-flag": (b"FROM --bogus=1 node:22.23.4-alpine\n", "unsupported FROM flag"),
    "auto-arg-in-fallback": (b"ARG BASE=${TARGETARCH:+php:8.2-apache}\nFROM ${BASE:-node:22.23.4-alpine}\n", "cannot resolve"),
    "auto-arg-direct": (b"ARG TARGETARCH\nFROM node:22.23.4-${TARGETARCH}\n", "sets per platform"),
    "heredoc-delimiter-suffix": (b"FROM node:22.23.4-alpine\nRUN cat <<EOF-suffix\nx\nEOF-suffix\nFROM php:8.2-apache\n", "unsupported heredoc form"),
    "heredoc-spaced": (b"FROM node:22.23.4-alpine\nRUN cat << EOF\nx\nEOF\n", "unsupported heredoc form"),
    "heredoc-mid-word": (b"FROM node:22.23.4-alpine\nRUN cat x<<EOF\nFROM php:8.2-apache\nEOF\n", "unsupported heredoc form"),
    "heredoc-unterminated": (b"FROM node:22.23.4-alpine\nRUN <<EOF\nFROM php:8.2-apache\n", "never terminated"),
    "vertical-tab-line-split": (b"# comment\x0bFROM node:22.23.4-alpine AS php\nFROM php\n", "control or line-separator"),
    "bare-cr-line-split": (b"FROM node:22.23.4-alpine\rFROM php:8.2-apache\n", "control or line-separator"),
    "unicode-line-separator": ("# c\u2028FROM node:22.23.4-alpine AS php\nFROM php\n".encode(), "control or line-separator"),
    "unterminated-flag-quote": (b'FROM node:22.23.4-alpine\nCOPY "--from=php:8.2-apache /a /b\n', "unbalanced quote"),
    "escaped-escape": (b"FROM node:22.23.4-alpine\nRUN echo hi \\\\\nFROM php:8.2-apache\n", "escaped escape character"),
    "unbalanced-mount-quote": (b'FROM node:22.23.4-alpine\nRUN --mount=type=bind,"from=php:8.2-apache,target=/x true\n', "unbalanced quote"),
    "onbuild-from": (b"FROM node:22.23.4-alpine\nONBUILD FROM php:8.2-apache\n", "ONBUILD needs a trigger"),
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
def test_unparseable_fails_loud(tmp_path, name):
    content, needle = UNPARSEABLE[name]
    result = run(write(tmp_path, name, content))
    assert result.returncode == 1, result.stdout + result.stderr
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


def test_pattern_matching_nothing_is_an_error(tmp_path):
    result = run(tmp_path / "nope-*.Dockerfile")
    assert result.returncode == 2
    assert "no Dockerfile matches" in result.stderr


def test_github_actions_annotation_escapes_newlines_in_the_path(tmp_path):
    folder = tmp_path / "x\n::error::injected"
    folder.mkdir()
    result = run(write(folder, "php", REJECTED["php"][0]), env={**os.environ, "GITHUB_ACTIONS": "true"})
    lines = result.stderr.splitlines()
    assert result.returncode == 1
    assert "%0A" in lines[0]
    assert not any(line.startswith("::error::injected") for line in lines)


def test_github_actions_annotation_format(tmp_path):
    path = write(tmp_path, "php", REJECTED["php"][0])
    result = run(path, env={**os.environ, "GITHUB_ACTIONS": "true"})
    assert result.returncode == 1
    assert result.stderr.startswith("::error file=")
    assert ",line=1::" in result.stderr.splitlines()[0]


# ---------------------------------------------------------------- policy file


def test_real_policy_shape():
    data = yaml.safe_load(POLICY.read_text())
    assert isinstance(data["version"], int)
    names = {i["name"] for i in data["images"]}
    assert {"node", "python", "nginx", "nginxinc/nginx-unprivileged"} <= names
    assert "php" not in names
    assert "php" in {b["name"] for b in data["banned"]}
    assert next(i for i in data["images"] if i["name"] == "node")["min_version"] == "22.23.4"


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


def test_custom_policy_changes_the_answer(tmp_path):
    policy = tmp_path / "p.yml"
    policy.write_text("version: 7\nimages:\n  - name: php\n    tag_pattern: '8\\.2\\.35-apache'\n")
    assert run("--policy", policy, write(tmp_path, "php", REJECTED["php"][0])).returncode == 1
    assert run("--policy", policy, write(tmp_path, "node", ALLOWED["node-alpine"])).returncode == 1


# ---------------------------------------------------------------- unit: version floor and parsing


@pytest.fixture(scope="module")
def policy():
    return cd.Policy.load(POLICY)


@pytest.mark.parametrize(
    "ref,ok",
    [
        ("node:22.23.4", True), ("node:22.23.4-alpine3.22", True), ("node:22.24.0-bookworm-slim", True),
        ("node:22", True), ("node:22.23", True), ("node:23-alpine", True),
        ("node:22.5", False), ("node:22.23.3", False), ("node:21-alpine", False),
        ("node:lts-alpine", False), ("node:22-alpine-evil", False),
        ("python:3.12-slim", True), ("python:3.13.1-slim-bookworm", True),
        ("python:3.12", False), ("python:3.12-alpine", False), ("python:3.9-slim", False),
        ("nginx:alpine", True), ("nginx:1.27-alpine", True), ("docker.io/library/nginx:alpine", True),
        ("nginx:latest", False), ("nginx:1.27", False),
        ("nginxinc/nginx-unprivileged:alpine", True), ("nginxinc/nginx-unprivileged:latest", False),
        ("php:8.2.35-apache", False), ("php:8.4-cli", False), ("alpine:3.20", False), ("ubuntu:24.04", False),
    ],
)
def test_check_ref_matrix(policy, ref, ok):
    name, tag, digest = cd._split_image(ref)
    assert (policy.check_ref(name, tag, digest) is None) is ok


def check(text, policy):
    return cd.check_text(text, policy)[0]


def test_syntax_directive_only_counts_at_the_top(policy):
    assert check("# note\n# syntax=evil/x:1\nFROM node:22.23.4-alpine\n", policy) == []


def test_policy_without_syntax_frontends_rejects_any_syntax_directive(tmp_path):
    policy = tmp_path / "p.yml"
    policy.write_text("version: 1\nimages:\n  - name: node\n    tag_pattern: '.*'\n")
    path = write(tmp_path, "s", "# syntax=docker/dockerfile:1\nFROM node:22\n")
    assert run("--policy", policy, path).returncode == 1


def test_stage_names_are_case_insensitive_and_shadow_images(policy):
    assert check("FROM node:22.23.4-alpine AS Node\nFROM node\nFROM NODE AS again\n", policy) == []


def test_arg_default_forms(policy):
    assert check("ARG V=22.23.4\nFROM node:$V-alpine\n", policy) == []
    assert check("FROM node:${V:-22.23.4}-alpine\n", policy) == []
    assert check("ARG V=18.0.0\nFROM node:$V-alpine\n", policy)[0][0] == 2
    with pytest.raises(cd.DockerfileError):
        check("FROM node:${V%x}\n", policy)
    with pytest.raises(cd.DockerfileError):
        check("FROM node:$MISSING\n", policy)


def test_line_continuation_and_comments(policy):
    assert check("# a comment\n\nFROM \\\n  php:8.2-apache \\\n  AS web\n", policy)[0][0] == 3


def test_crlf_and_backtick_escape(policy):
    assert check("FROM node:22.23.4-alpine\r\nRUN echo hi\r\n", policy) == []
    assert check("# escape=" + chr(96) + "\nFROM " + chr(96) + "\n  node:22.23.4-alpine\n", policy) == []


def test_instruction_before_from_is_rejected(policy):
    with pytest.raises(cd.DockerfileError):
        check("RUN echo hi\nFROM node:22.23.4-alpine\n", policy)
