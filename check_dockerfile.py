#!/usr/bin/env python3
"""Check Dockerfile base images against the allowlist in policy/base-images.yml.

Usage:
    check_dockerfile.py [--policy FILE] PATH_OR_GLOB [PATH_OR_GLOB ...]

Every FROM (and every COPY --from=<image> / RUN --mount=from=<image>) must name
an allowed image with an allowed tag. Exit status: 0 all clear, 1 at least one
Dockerfile rejected or unreadable, 2 usage or policy error. Nothing passes
quietly: a pattern that matches no file, an unreadable file, a file with no
FROM and an unparseable FROM are all failures.
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import sys
from pathlib import Path

import yaml

DEFAULT_POLICY = Path(__file__).resolve().parent / "policy" / "base-images.yml"

_DOCKER_HUB = ("docker.io/", "index.docker.io/", "registry-1.docker.io/")
_NAME_RE = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*")
_TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_DIGEST_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[+._-][A-Za-z][A-Za-z0-9]*)*:[0-9a-fA-F]{32,}")
_STAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*")
_VAR_RE = re.compile(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?:(:?[-+])([^}]*))?\})")
_HEREDOC_RE = re.compile(r"<<(-?)\s*([\"']?)([A-Za-z_]\w*)\2")


class PolicyError(Exception):
    """The policy file is missing, unreadable or malformed."""


class DockerfileError(Exception):
    """A Dockerfile cannot be checked; carries the line it happened on."""

    def __init__(self, line: int, message: str) -> None:
        super().__init__(message)
        self.line = line
        self.message = message


# ---------------------------------------------------------------- policy


def _version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _at_or_above_floor(version: str, floor: tuple[int, ...]) -> bool:
    """True when the newest release a (possibly partial) version can denote is >= floor.

    A tag with fewer components than the floor floats to the newest release of
    that line, so missing components count as infinitely high (22 and 22.23
    pass a 22.23.4 floor; 22.5 does not).
    """
    have = _version_tuple(version)
    for i, want in enumerate(floor):
        if i >= len(have):
            return True
        if have[i] != want:
            return have[i] > want
    return True


class Policy:
    def __init__(self, data: object, source: str) -> None:
        if not isinstance(data, dict):
            raise PolicyError(f"{source}: policy is empty or not a mapping")
        if not isinstance(data.get("version"), int) or isinstance(data.get("version"), bool):
            raise PolicyError(f"{source}: 'version' must be an integer")
        self.version = data["version"]
        images = data.get("images")
        if not isinstance(images, list) or not images:
            raise PolicyError(f"{source}: 'images' must be a non-empty list")
        self.images: dict[str, dict] = {}
        for entry in images:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise PolicyError(f"{source}: every images entry needs a string 'name'")
            name = entry["name"]
            try:
                pattern = re.compile(entry["tag_pattern"])
            except (KeyError, TypeError, re.error) as exc:
                raise PolicyError(f"{source}: image '{name}': bad 'tag_pattern': {exc}") from exc
            floor = entry.get("min_version")
            if floor is not None:
                if not isinstance(floor, str) or not re.fullmatch(r"\d+(?:\.\d+){0,2}", floor):
                    raise PolicyError(f"{source}: image '{name}': 'min_version' must be a quoted MAJOR[.MINOR[.PATCH]] string")
                if "version" not in pattern.groupindex:
                    raise PolicyError(f"{source}: image '{name}': 'min_version' needs a (?P<version>...) group in 'tag_pattern'")
                floor = _version_tuple(floor)
            if name in self.images:
                raise PolicyError(f"{source}: image '{name}' is listed twice")
            self.images[name] = {
                "pattern": pattern,
                "floor": floor,
                "floor_text": entry.get("min_version"),
                "examples": [str(e) for e in entry.get("examples") or []],
            }
        self.banned: dict[str, str] = {}
        for entry in data.get("banned") or []:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise PolicyError(f"{source}: every banned entry needs a string 'name'")
            self.banned[entry["name"]] = str(entry.get("reason") or "banned by policy")

    @classmethod
    def load(cls, path: Path) -> "Policy":
        try:
            with open(path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
        except (OSError, yaml.YAMLError, UnicodeDecodeError) as exc:
            raise PolicyError(f"cannot read policy {path}: {exc}") from exc
        return cls(data, str(path))

    def allowed_summary(self) -> str:
        parts = []
        for name, spec in self.images.items():
            text = name
            details = []
            if spec["examples"]:
                details.append("e.g. " + ", ".join(f"{name}:{t}" for t in spec["examples"]))
            if spec["floor_text"]:
                details.append(f"version >= {spec['floor_text']}")
            if details:
                text += " (" + "; ".join(details) + ")"
            parts.append(text)
        return "; ".join(parts)

    def check_ref(self, name: str, tag: str | None, has_digest: bool) -> str | None:
        """Return why the image is rejected, or None when it is allowed."""
        if name in self.banned:
            return f"'{name}' is banned: {self.banned[name]}"
        spec = self.images.get(name)
        if spec is None:
            return f"'{name}' is not an allowed base image"
        if tag is None:
            if has_digest:
                return f"'{name}' is pinned by digest only; add an allowed tag (name:tag@digest) so the version can be checked"
            return f"'{name}' has no tag (implicit :latest is not allowed)"
        match = spec["pattern"].fullmatch(tag)
        if match is None:
            return f"tag '{tag}' is not an allowed tag for '{name}'"
        if spec["floor"] is not None:
            version = match.group("version")
            if version is None or not re.fullmatch(r"\d+(?:\.\d+){0,2}", version):
                return f"tag '{tag}' does not name a version, so the minimum {spec['floor_text']} for '{name}' cannot be checked"
            if not _at_or_above_floor(version, spec["floor"]):
                return f"'{name}' version {version} is below the minimum {spec['floor_text']}"
        return None


# ---------------------------------------------------------------- Dockerfile parsing


def _split_image(ref: str) -> tuple[str, str | None, bool]:
    """Split an image reference into (normalised name, tag, has_digest)."""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
        if not _DIGEST_RE.fullmatch(digest):
            raise ValueError(f"malformed digest '{digest}'")
    tag = None
    slash = ref.rfind("/")
    colon = ref.rfind(":")
    if colon > slash:
        ref, tag = ref[:colon], ref[colon + 1 :]
        if not _TAG_RE.fullmatch(tag):
            raise ValueError(f"malformed tag '{tag}'")
    for prefix in _DOCKER_HUB:
        if ref.startswith(prefix):
            ref = ref[len(prefix) :]
            break
    if ref.startswith("library/"):
        ref = ref[len("library/") :]
    first = ref.split("/", 1)[0]
    registry = "/" in ref and ("." in first or ":" in first or first == "localhost")
    if not registry and not _NAME_RE.fullmatch(ref):
        raise ValueError(f"malformed image name '{ref}'")
    return ref, tag, digest is not None


def _substitute(text: str, args: dict[str, str], line: int) -> str:
    """Expand $VAR and the {VAR}, {VAR:-d}, {VAR-d}, {VAR:+a}, {VAR+a} forms from args."""

    def repl(m: re.Match) -> str:
        name = m.group(1) or m.group(2)
        op, word = m.group(3), m.group(4) or ""
        value = args.get(name)
        if op == "-":
            return word if value is None else value
        if op == ":-":
            return word if not value else value
        if op == "+":
            return "" if value is None else word
        if op == ":+":
            return word if value else ""
        if value is None:
            raise DockerfileError(line, f"'{m.group(0)}' cannot be resolved: ARG '{name}' has no default value (declare ARG {name}=<allowed tag> before the first FROM)")
        return value

    out = _VAR_RE.sub(repl, text)
    if "$" in out:
        raise DockerfileError(line, f"'{text}' uses a variable expansion this check does not support; write the image out or use a plain ARG default")
    return out


def _parse_arg(rest: str, known: dict[str, str], line: int) -> dict[str, str | None]:
    """Parse the operands of an ARG instruction into {name: default-or-None}."""
    result: dict[str, str | None] = {}
    tokens = re.findall(r"""(?:[^\s"']|"[^"]*"|'[^']*')+""", rest)
    if not tokens:
        raise DockerfileError(line, "ARG has no name")
    for token in tokens:
        name, eq, value = token.partition("=")
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            raise DockerfileError(line, f"cannot parse ARG '{token}'")
        if eq:
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            try:
                result[name] = _substitute(value, known, line)
            except DockerfileError:
                result[name] = None  # unusable default; a FROM that needs it fails loudly
        else:
            result[name] = None
    return result


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Return (first line number, instruction text) with continuations joined.

    Comments, blank lines and heredoc bodies are dropped; the escape parser
    directive is honoured.
    """
    lines = text.splitlines()
    escape = "\\"
    for raw in lines:
        m = re.fullmatch(r"\s*#\s*([A-Za-z]+)\s*=\s*(\S+)\s*", raw)
        if not m:
            break
        if m.group(1).lower() == "escape":
            if m.group(2) not in ("\\", "`"):
                raise DockerfileError(1, f"unsupported escape directive '{m.group(2)}'")
            escape = m.group(2)
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start = i + 1
        parts: list[str] = []
        while i < len(lines):
            piece = lines[i].rstrip()
            i += 1
            if parts and (not piece.strip() or piece.lstrip().startswith("#")):
                continue  # blank or comment line inside a continuation
            if piece.endswith(escape):
                parts.append(piece[:-1])
                continue
            parts.append(piece)
            break
        instruction = " ".join(p.strip() for p in parts)
        out.append((start, instruction))
        if instruction.split(None, 1)[0].upper() in ("RUN", "COPY", "ADD"):
            for m in _HEREDOC_RE.finditer(instruction):
                dash, word = m.group(1), m.group(3)
                while i < len(lines):
                    body = lines[i].lstrip("\t") if dash else lines[i]
                    i += 1
                    if body.rstrip() == word:
                        break
                else:
                    raise DockerfileError(start, f"heredoc <<{word} is never terminated")
    return out


def _from_refs(instr: str, rest: str, line: int) -> list[str]:
    """Image operands of a COPY --from= or RUN --mount=...from= instruction."""
    refs = []
    for token in rest.split():
        if not token.startswith("--"):
            break
        if instr == "COPY" and token.lower().startswith("--from="):
            refs.append(token.split("=", 1)[1])
        elif instr == "RUN" and token.lower().startswith("--mount="):
            for field in token.split("=", 1)[1].split(","):
                if field.lower().startswith("from="):
                    refs.append(field.split("=", 1)[1])
    return refs


def check_text(text: str, policy: Policy) -> tuple[list[tuple[int, str, str]], int]:
    """Check Dockerfile text. Returns ([(line, image, reason)], number of FROMs).

    Raises DockerfileError when the file cannot be parsed.
    """
    problems: list[tuple[int, str, str]] = []
    global_args: dict[str, str] = {}
    stage_args: dict[str, str] = {}
    stages: list[str] = []  # lowercase aliases, "" for unnamed
    seen_from = False

    def judge(line: int, raw: str, resolved: str) -> None:
        try:
            name, tag, has_digest = _split_image(resolved)
        except ValueError as exc:
            raise DockerfileError(line, f"cannot parse image '{raw}': {exc}") from exc
        reason = policy.check_ref(name, tag, has_digest)
        if reason:
            problems.append((line, raw if raw == resolved else f"{raw} -> {resolved}", reason))

    for line, instruction in _logical_lines(text):
        parts = instruction.split(None, 1)
        instr = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""
        if instr == "ARG":
            declared = _parse_arg(rest, stage_args if seen_from else global_args, line)
            for name, value in declared.items():
                if not seen_from:
                    if value is not None:
                        global_args[name] = value
                elif value is not None:
                    stage_args[name] = value
                elif name in global_args:
                    stage_args[name] = global_args[name]
            continue
        if instr == "FROM":
            tokens = rest.split()
            while tokens and tokens[0].startswith("--"):
                if not tokens[0].lower().startswith("--platform="):
                    raise DockerfileError(line, f"unsupported FROM flag '{tokens[0]}'")
                tokens.pop(0)
            if len(tokens) == 1:
                ref, alias = tokens[0], ""
            elif len(tokens) == 3 and tokens[1].upper() == "AS":
                ref, alias = tokens[0], tokens[2]
                if not _STAGE_RE.fullmatch(alias):
                    raise DockerfileError(line, f"invalid stage name '{alias}'")
            else:
                raise DockerfileError(line, f"cannot parse FROM operands '{rest}' (expected: FROM [--platform=P] image[:tag] [AS name])")
            seen_from = True
            stage_args = {}
            # An earlier stage of this file, or scratch, needs no check.
            resolved = _substitute(ref, global_args, line)
            if not resolved:
                raise DockerfileError(line, f"FROM '{ref}' resolves to an empty image name")
            if resolved.lower() != "scratch" and resolved.lower() not in stages:
                judge(line, ref, resolved)
            stages.append(alias.lower())
            continue
        if not seen_from:
            raise DockerfileError(line, f"{instr} before the first FROM (only ARG may come first)")
        if instr in ("COPY", "RUN"):
            for ref in _from_refs(instr, rest, line):
                if ref.lower() in stages or (ref.isdigit() and int(ref) < len(stages)):
                    continue
                resolved = _substitute(ref, stage_args, line)
                if resolved.lower() not in stages:
                    judge(line, ref, resolved)
    if not seen_from:
        raise DockerfileError(1, "no FROM instruction found")
    return problems, len(stages)


# ---------------------------------------------------------------- CLI


def _report(path: str, line: int, message: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        esc = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        prop = path.replace("%", "%25").replace(",", "%2C").replace(":", "%3A")
        print(f"::error file={prop},line={line}::{esc}", file=sys.stderr)
    else:
        print(f"{path}:{line}: {message}", file=sys.stderr)


def check_file(path: str, policy: Policy) -> bool:
    """Check one Dockerfile, reporting to stderr. True when it is clean."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        _report(path, 1, f"cannot read Dockerfile: {exc}")
        return False
    try:
        problems, _ = check_text(text, policy)
    except DockerfileError as exc:
        _report(path, exc.line, f"cannot check Dockerfile: {exc.message}")
        return False
    for line, image, reason in problems:
        _report(path, line, f"REJECTED base image '{image}': {reason.rstrip('.')}. Allowed base images: {policy.allowed_summary()}")
    return not problems


def expand(patterns: list[str]) -> list[str]:
    """Expand globs (** supported); a pattern matching nothing is an error."""
    files: list[str] = []
    for pattern in patterns:
        matches = sorted(m for m in glob.glob(pattern, recursive=True) if os.path.isfile(m))
        if not matches:
            raise FileNotFoundError(f"no Dockerfile matches '{pattern}'")
        files.extend(m for m in matches if m not in files)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check Dockerfile base images against the allowlist.")
    parser.add_argument("paths", nargs="+", metavar="PATH_OR_GLOB", help="Dockerfile paths or globs (** allowed)")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY, help="policy file (default: policy/base-images.yml next to this script)")
    args = parser.parse_args(argv)
    try:
        policy = Policy.load(args.policy)
        files = expand(args.paths)
    except (PolicyError, FileNotFoundError) as exc:
        print(f"check_dockerfile: {exc}", file=sys.stderr)
        return 2
    failed = sum(not check_file(path, policy) for path in files)
    if failed:
        print(f"check_dockerfile: {failed} of {len(files)} Dockerfile(s) failed (policy v{policy.version})", file=sys.stderr)
        return 1
    print(f"check_dockerfile: {len(files)} Dockerfile(s) OK (policy v{policy.version})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
