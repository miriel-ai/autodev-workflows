#!/usr/bin/env python3
"""Check Dockerfile base images against the allowlist in policy/base-images.yml.

Usage:
    check_dockerfile.py [--policy FILE] PATH_OR_GLOB [PATH_OR_GLOB ...]

The checker is fail-closed. It reads a deliberately narrow Dockerfile grammar and
rejects, with a reason, anything outside it, so a construct it cannot read exactly
is a false reject ("simplify your Dockerfile"), never a bypass:

  * parser directives (# syntax=, # escape=, any # name=value before the first instruction)
  * heredocs (any << in RUN, COPY or ADD), ONBUILD, unknown instructions
  * any non-ASCII character, any control character other than tab and LF (CR only as part of
    CRLF), and lines ending in a doubled backslash or in a backslash followed by blanks
  * any flag word on FROM/COPY/ADD/RUN that is not exactly --lowercase-name=value, with no
    whitespace, quote or backslash in the value (so COPY --link is a false reject)
  * FROM other than: FROM [--platform=<literal>] IMAGE [AS name], where IMAGE is one
    unquoted [registry/]name[:tag][@digest]; it may use $NAME or the braced form only for
    an ARG declared before the first FROM with a plain literal default
  * COPY/ADD --from= and RUN --mount=...from= operands that are not a literal stage name,
    stage index or image

Every image that survives parsing (FROM and --from operands) must be on the allowlist.
Exit status: 0 all clear, 1 a Dockerfile was rejected or could not be read, 2 usage or
policy error. A pattern matching no file is an error; nothing passes quietly.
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
_ARG_NAME_RE = re.compile(r"[A-Za-z_]\w*")
_LITERAL_RE = re.compile(r"[A-Za-z0-9._/:@+-]*")  # a plain literal ARG default
_FROM_WORD_RE = re.compile(r"[A-Za-z0-9._/:@$\{\}-]+")  # an unquoted image operand, before expansion
_VAR_RE = re.compile(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})")
_DIRECTIVE_RE = re.compile(r"\s*#\s*[A-Za-z][A-Za-z0-9_-]*\s*=")
_PLATFORM_RE = re.compile(r"--platform=[A-Za-z0-9._/-]+", re.IGNORECASE)
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_CONTROL_RE = re.compile(r"\r(?!\n)|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_FLAG_RE = re.compile(r"--[a-z][a-z-]*=[^\s\\'\"]+")
_WORDS_RE = re.compile(r"[^ \t]+")
_BLANKS = " \t"  # the only whitespace this check trims or splits on
_INSTRUCTIONS = frozenset(
    "FROM ARG RUN CMD LABEL MAINTAINER EXPOSE ENV ADD COPY ENTRYPOINT VOLUME USER WORKDIR "
    "STOPSIGNAL HEALTHCHECK SHELL".split()
)
_AUTO_ARGS = frozenset(
    f"{side}{what}" for side in ("BUILD", "TARGET") for what in ("PLATFORM", "OS", "ARCH", "VARIANT")
)  # set by the builder, so never a plain literal


class PolicyError(Exception):
    """The policy file is missing, unreadable or malformed."""


class DockerfileError(Exception):
    """A Dockerfile cannot be checked; carries the line it happened on."""

    def __init__(self, line: int, message: str) -> None:
        super().__init__(message)
        self.line = line
        self.message = message


# ---------------------------------------------------------------- policy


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
            examples = entry.get("examples")
            if examples is not None and not isinstance(examples, list):
                raise PolicyError(f"{source}: image '{name}': 'examples' must be a list")
            if name in self.images:
                raise PolicyError(f"{source}: image '{name}' is listed twice")
            self.images[name] = {
                "pattern": pattern,
                "floor_text": floor,
                "floor": tuple(int(p) for p in floor.split(".")) if floor else None,
                "examples": [str(e) for e in examples or []],
            }
        banned = data.get("banned")
        if banned is not None and not isinstance(banned, list):
            raise PolicyError(f"{source}: 'banned' must be a list")
        self.banned: dict[str, str] = {}
        for entry in banned or []:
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
            details = []
            if spec["examples"]:
                details.append("e.g. " + ", ".join(f"{name}:{t}" for t in spec["examples"]))
            if spec["floor_text"]:
                details.append(f"version >= {spec['floor_text']}")
            parts.append(name + (" (" + "; ".join(details) + ")" if details else ""))
        return "; ".join(parts)

    def check_ref(self, name: str, tag: str | None, has_digest: bool) -> str | None:
        """Return why the image is rejected, or None when it is allowed."""
        if name in self.banned:
            return f"'{name}' is banned: {self.banned[name]}"
        spec = self.images.get(name)
        if spec is None:
            return f"'{name}' is not an allowed base image"
        if has_digest:
            return None  # the digest is the pin
        if tag is None:
            return f"'{name}' has no tag (implicit :latest is not allowed)"
        match = spec["pattern"].fullmatch(tag)
        if match is None:
            hint = ""
            if spec["floor"] is not None:
                hint = " (pin the patch version" + (f", e.g. {name}:{spec['examples'][0]}" if spec["examples"] else "") + ")"
            return f"tag '{tag}' is not an allowed tag for '{name}'{hint}"
        if spec["floor"] is not None:
            version = match.group("version")
            if version is None or not re.fullmatch(r"\d+(?:\.\d+)*", version):
                return f"tag '{tag}' does not name a version, so the minimum {spec['floor_text']} for '{name}' cannot be checked"
            if tuple(int(p) for p in version.split(".")) < spec["floor"]:
                return f"'{name}' version {version} is below the minimum {spec['floor_text']}"
        return None


# ---------------------------------------------------------------- Dockerfile reading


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


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Return (first line number, instruction text) with continuations joined."""
    for regex, why in ((_NON_ASCII_RE, "Dockerfile must be ASCII"), (_CONTROL_RE, "unsupported control character")):
        bad = regex.search(text)
        if bad:
            raise DockerfileError(text.count("\n", 0, bad.start()) + 1, f"{why} (U+{ord(bad.group()):04X})")
    lines = [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip(_BLANKS)
        if not stripped:
            i += 1
            continue
        if stripped.startswith("#"):
            if not out and _DIRECTIVE_RE.match(lines[i]):
                raise DockerfileError(i + 1, "parser directives (# syntax=, # escape=, # name=value) are not supported; remove the line")
            i += 1
            continue
        start = i + 1
        parts: list[str] = []
        while i < len(lines):
            raw = lines[i]
            body = raw.rstrip(_BLANKS)
            i += 1
            if parts and (not body.strip(_BLANKS) or body.lstrip(_BLANKS).startswith("#")):
                continue  # blank or comment line inside a continuation
            if body.endswith("\\\\"):
                raise DockerfileError(i, "line ends in a doubled backslash; Docker and the shell read it differently, so it is not checked")
            if raw.endswith("\\"):
                parts.append(raw[:-1])  # an escaped newline joins the pieces with nothing in between
                continue
            if body.endswith("\\"):
                raise DockerfileError(i, "a backslash followed by spaces or tabs at the end of a line is not supported; end the line with the backslash")
            parts.append(body)
            break
        out.append((start, "".join(parts).strip(_BLANKS)))
    return out


def _parse_from(rest: str, line: int) -> tuple[str, str]:
    """Return (image operand, stage alias or '') of FROM [--platform=literal] IMAGE [AS name]."""
    tokens = _WORDS_RE.findall(rest)
    if tokens and tokens[0].startswith("--"):
        if not _PLATFORM_RE.fullmatch(tokens.pop(0)):
            raise DockerfileError(line, "FROM supports only a literal --platform=<os/arch> flag")
    if len(tokens) == 1:
        ref, alias = tokens[0], ""
    elif len(tokens) == 3 and tokens[1].upper() == "AS" and _STAGE_RE.fullmatch(tokens[2]):
        ref, alias = tokens[0], tokens[2]
    else:
        raise DockerfileError(line, f"cannot parse FROM operands '{rest}' (expected: FROM [--platform=P] image[:tag] [AS name])")
    if not _FROM_WORD_RE.fullmatch(ref):
        raise DockerfileError(line, f"FROM image '{ref}' must be a single unquoted [registry/]name[:tag][@digest]")
    return ref, alias


def _record_arg(rest: str, args: dict[str, str | None], line: int) -> None:
    """Record a global ARG: its name, and its default when that is a plain literal."""
    tokens = _WORDS_RE.findall(rest)
    if not tokens:
        raise DockerfileError(line, "ARG has no name")
    for token in tokens:
        name, eq, value = token.partition("=")
        if not _ARG_NAME_RE.fullmatch(name):
            raise DockerfileError(line, f"cannot parse ARG operand '{token}'")
        if name in args:
            raise DockerfileError(line, f"ARG {name} is declared twice before the first FROM")
        args[name] = value if eq and _LITERAL_RE.fullmatch(value) else None


def _expand(ref: str, args: dict[str, str | None], line: int) -> str:
    """Expand $NAME / the braced form from literal ARG defaults; anything else is an error."""

    def repl(m: re.Match) -> str:
        name = m.group(1) or m.group(2)
        if name in _AUTO_ARGS or args.get(name) is None:
            raise DockerfileError(line, f"FROM uses {m.group(0)}, which is not an ARG declared before the first FROM with a plain literal default")
        return args[name]  # type: ignore[return-value]

    out = _VAR_RE.sub(repl, ref)
    if "$" in out:
        raise DockerfileError(line, f"FROM image '{ref}' uses a variable expansion this check does not support; use only $NAME or the braced form")
    return out


def _flag_refs(instr: str, rest: str, line: int) -> list[str]:
    """Image or stage operands of COPY/ADD --from= and RUN --mount=...from=, read from the raw text."""
    refs: list[str] = []
    for word in _WORDS_RE.findall(rest):
        # A word that would be a flag once Docker removes quotes and backslashes must be a plain flag.
        if not re.sub(r"[\\'\"]", "", word).startswith("--"):
            break
        if not _FLAG_RE.fullmatch(word):
            raise DockerfileError(line, f"flag '{word}' is not in the supported form --name=value (lowercase name; value without spaces, quotes or backslashes)")
        key, _, value = word.partition("=")
        if instr in ("COPY", "ADD") and key == "--from":
            refs.append(value)
        elif instr == "RUN" and key == "--mount":
            refs.extend(v for k, _, v in (f.partition("=") for f in value.split(",")) if k.lower() == "from")
    return refs


def check_text(text: str, policy: Policy) -> tuple[list[tuple[int, str, str]], int]:
    """Check Dockerfile text. Returns ([(line, image, reason)], number of stages).

    Raises DockerfileError when the file is outside the supported grammar.
    """
    instructions = []
    for line, instruction in _logical_lines(text):
        head = re.fullmatch(r"([^ \t]+)(?:[ \t]+(.*))?", instruction)
        if not head:
            raise DockerfileError(line, "empty instruction")
        word, rest = head.group(1), head.group(2) or ""
        instr = word.upper()
        if instr == "ONBUILD":
            raise DockerfileError(line, "ONBUILD is not supported")
        if instr not in _INSTRUCTIONS:
            raise DockerfileError(line, f"unsupported or unknown instruction '{word}'")
        if instr in ("RUN", "COPY", "ADD") and "<<" in rest:
            raise DockerfileError(line, f"{instr} contains '<<': heredocs (and other << forms) are not supported")
        instructions.append((line, instr, rest))
    froms = [_parse_from(rest, line) for line, instr, rest in instructions if instr == "FROM"]
    if not froms:
        raise DockerfileError(1, "no FROM instruction found")
    all_stages = {alias.lower() for _, alias in froms if alias}

    problems: list[tuple[int, str, str]] = []

    def judge(line: int, raw: str, resolved: str) -> None:
        try:
            name, tag, has_digest = _split_image(resolved)
        except ValueError as exc:
            raise DockerfileError(line, f"cannot parse image '{raw}': {exc}") from exc
        reason = policy.check_ref(name, tag, has_digest)
        if reason:
            problems.append((line, raw if raw == resolved else f"{raw} -> {resolved}", reason))

    global_args: dict[str, str | None] = {}
    earlier: set[str] = set()
    seen_from = False
    for line, instr, rest in instructions:
        if instr == "ARG" and not seen_from:
            _record_arg(rest, global_args, line)
        elif instr == "FROM":
            ref, alias = _parse_from(rest, line)
            resolved = _expand(ref, global_args, line)
            if resolved.lower() != "scratch" and resolved.lower() not in earlier:
                judge(line, ref, resolved)
            seen_from = True
            if alias:
                earlier.add(alias.lower())
        elif not seen_from:
            raise DockerfileError(line, f"{instr} before the first FROM (only ARG may come first)")
        elif instr in ("COPY", "ADD", "RUN"):
            for ref in _flag_refs(instr, rest, line):
                if "$" in ref:
                    raise DockerfileError(line, f"flag operand '{ref}' must be a literal stage name or image")
                if ref.lower() in all_stages or (instr != "RUN" and ref.isdigit() and int(ref) < len(froms)):
                    continue  # a stage of this file, forward references included; an index only for COPY/ADD
                judge(line, ref, ref)
    return problems, len(froms)


# ---------------------------------------------------------------- CLI


def _report(path: str, line: int, message: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        esc = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        prop = path.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(",", "%2C").replace(":", "%3A")
        print(f"::error file={prop},line={line}::{esc}", file=sys.stderr)
    else:
        print(f"{path}:{line}: {message}", file=sys.stderr)


def check_file(path: str, policy: Policy) -> bool:
    """Check one Dockerfile, reporting to stderr. True when it is clean."""
    try:
        with open(path, "rb") as fh:
            text = fh.read().decode("latin-1")  # one char per byte, so any byte >= 0x80 is rejected as non-ASCII
    except OSError as exc:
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
    """Expand globs (** supported); an existing exact path wins; no match is an error."""
    files: list[str] = []
    for pattern in patterns:
        if os.path.isfile(pattern):
            matches = [pattern]
        else:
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
