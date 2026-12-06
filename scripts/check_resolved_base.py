#!/usr/bin/env python3
"""Post-build base-image gate: check the base images BuildKit actually resolved.

Usage:
    scripts/check_resolved_base.py [--policy FILE] --provenance FILE --image FILE

    docker buildx imagetools inspect IMAGE@DIGEST --format '{{json .Provenance}}' > provenance.json
    docker buildx imagetools inspect IMAGE@DIGEST --format '{{json .Image}}'      > image.json

The Dockerfile pre-check (check_dockerfile.py) reads text and can be fooled by what BuildKit
does with it (build args, parser quirks). This reads what the build really pulled: every docker
image in the provenance's materials / resolvedDependencies (all stages and every --from image,
not only the final stage) must satisfy the allowlist, judged by the same Policy as the
pre-check (policy/base-images.yml).

Run it from a trusted release of this repo, never from the checkout it is judging: whoever
controls the build controls the checkout.

Platforms: image.json says which platforms the image has (a platform-keyed map for a
multi-platform build, a single image config otherwise). Every one of them must have its own
provenance that passes; a valid platform never stands in for a missing or bad one.

Fail-closed: unreadable JSON, provenance with no materials, provenance that names no docker
image (a build FROM scratch only), a platform with no provenance, and any off-policy image all
fail. Exit status: 0 all clear, 1 rejected, 2 usage or policy error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, unquote

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # check_dockerfile.py lives in the repo root
import check_dockerfile as cd  # noqa: E402

_PURL = "pkg:docker/"
_PLATFORM_KEY = re.compile(r"[a-z0-9]+/[a-z0-9]+(?:/[a-z0-9]+)?")


def docker_materials(doc: object) -> tuple[bool, list[str], list[str]]:
    """Walk any provenance shape. Returns (a materials list was found, docker image purls,
    other package-URL materials). A pkg: material that is not a docker image (pkg:oci, for an
    OCI-layout named context) is an image input this gate cannot judge, so it is reported."""
    found = False
    purls: list[str] = []
    unsupported: list[str] = []

    def walk(node: object) -> None:
        nonlocal found
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("materials", "resolvedDependencies") and isinstance(value, list):
                    found = True
                    for item in value:
                        uri = item.get("uri") if isinstance(item, dict) else None
                        if isinstance(uri, str) and uri.startswith(_PURL):
                            purls.append(uri)
                        elif isinstance(uri, str) and uri.startswith("pkg:"):
                            unsupported.append(uri)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(doc)
    return found, purls, unsupported


def purl_to_ref(purl: str) -> str:
    """pkg:docker/<[registry/]name>[@tag][?digest=...&platform=...] -> name[:tag][@digest]."""
    rest = purl[len(_PURL):].split("#", 1)[0]
    rest, _, query = rest.partition("?")
    name, _, tag = rest.partition("@")
    ref = unquote(name)
    if tag:
        ref += ":" + unquote(tag)
    digest = parse_qs(query).get("digest")
    if digest:
        ref += "@" + digest[0]
    return ref


def _is_platform_map(doc: object) -> bool:
    return isinstance(doc, dict) and bool(doc) and all(isinstance(k, str) and _PLATFORM_KEY.fullmatch(k) for k in doc)


def check_one(doc: object, policy: cd.Policy) -> tuple[list[str], list[str]]:
    """One platform's provenance. Returns (problems, accepted image purls)."""
    found, purls, unsupported = docker_materials(doc)
    if not found:
        return ["no provenance materials in the build's attestation; the resolved base image cannot be read"], []
    problems: list[str] = [
        f"unsupported image input '{uri}': only docker registry images can be checked against the policy"
        for uri in sorted(set(unsupported))
    ]
    if not purls:
        problems.append("the provenance names no docker base image (a build FROM scratch only?); nothing to verify")
        return problems, []
    accepted: list[str] = []
    for purl in sorted(set(purls)):
        try:
            name, tag, has_digest = cd._split_image(purl_to_ref(purl))
        except ValueError as exc:
            problems.append(f"cannot read resolved base image '{purl}': {exc}")
            continue
        reason = policy.check_ref(name, tag, has_digest)
        if reason:
            problems.append(f"resolved base image '{name}{':' + tag if tag else ''}' rejected: {reason.rstrip('.')}")
        else:
            accepted.append(purl)
    return problems, accepted


_ARCH_ALIASES = {"x86_64": "amd64", "x86-64": "amd64", "aarch64": "arm64", "armhf": "arm", "armel": "arm"}


def normalize_platform(os_: str, arch: str, variant: str = "") -> str:
    """os/arch[/variant] in containerd's canonical form, so the same platform spelled two ways
    (linux/arm vs linux/arm/v7, linux/arm64 vs linux/arm64/v8) compares equal."""
    os_, arch, variant = os_.lower(), _ARCH_ALIASES.get(arch.lower(), arch.lower()), variant.lower()
    if variant.isdigit():
        variant = "v" + variant
    if arch == "arm" and variant == "v8":
        arch, variant = "arm64", ""
    elif arch == "arm64" and variant == "v8":
        variant = ""
    elif arch == "amd64" and variant == "v1":
        variant = ""
    elif arch == "arm" and variant == "":
        variant = "v7"
    return "/".join(p for p in (os_, arch, variant) if p)


def _normalize_key(key: str) -> str:
    parts = key.split("/")
    return normalize_platform(parts[0], parts[1], parts[2] if len(parts) > 2 else "")


def image_platforms(image: object) -> list[str]:
    """The platforms of the image: the keys of a multi-platform map, else the one image config's."""
    if _is_platform_map(image):
        return sorted({_normalize_key(k) for k in image})  # type: ignore[attr-defined]
    if isinstance(image, dict) and isinstance(image.get("os"), str) and isinstance(image.get("architecture"), str):
        variant = image.get("variant")
        return [normalize_platform(image["os"], image["architecture"], variant if isinstance(variant, str) else "")]
    raise ValueError("the image description names no platform")


def check_build(provenance: object, image: object, policy: cd.Policy) -> tuple[list[str], list[str]]:
    """Every platform of the image must have provenance that passes."""
    try:
        platforms = image_platforms(image)
    except ValueError as exc:
        return [f"cannot tell which platforms the image has: {exc}"], []
    if _is_platform_map(provenance):
        per_platform = [(_normalize_key(k), v) for k, v in provenance.items()]  # type: ignore[attr-defined]
    elif len(platforms) == 1:
        per_platform = [(platforms[0], provenance)]
    else:
        return [f"the image has {len(platforms)} platforms ({', '.join(platforms)}) but the provenance is not per platform"], []
    problems, accepted = [], []
    have = {platform for platform, _ in per_platform}
    for platform in platforms:
        if platform not in have:
            problems.append(f"{platform}: the image has this platform but no provenance for it")
    for platform, doc in per_platform:
        sub_problems, sub_accepted = check_one(doc, policy)
        problems += [f"{platform}: {p}" for p in sub_problems]
        accepted += sub_accepted
    return problems, accepted


def _report(message: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        esc = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::error::{esc}", file=sys.stderr)
    else:
        print(message, file=sys.stderr)


def _load(path: Path) -> tuple[object, str | None]:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh), None
    except (OSError, ValueError) as exc:
        return None, f"{path}: cannot read the JSON: {exc}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the resolved base images of a build against the allowlist.")
    parser.add_argument("--provenance", type=Path, required=True, help="imagetools inspect --format '{{json .Provenance}}'")
    parser.add_argument("--image", type=Path, required=True, help="imagetools inspect --format '{{json .Image}}'")
    parser.add_argument("--policy", type=Path, default=cd.DEFAULT_POLICY, help="policy file (default: policy/base-images.yml next to this script)")
    args = parser.parse_args(argv)
    try:
        policy = cd.Policy.load(args.policy)
    except cd.PolicyError as exc:
        print(f"check_resolved_base: {exc}", file=sys.stderr)
        return 2
    provenance, err1 = _load(args.provenance)
    image, err2 = _load(args.image)
    errors = [e for e in (err1, err2) if e]
    problems: list[str] = []
    accepted: list[str] = []
    if errors:
        problems = errors
    else:
        problems, accepted = check_build(provenance, image, policy)
    for problem in problems:
        _report(problem)
    for purl in accepted:
        print(f"resolved base OK: {purl}")
    if problems:
        print(f"check_resolved_base: build rejected (policy v{policy.version})", file=sys.stderr)
        return 1
    print(f"check_resolved_base: build OK (policy v{policy.version})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
