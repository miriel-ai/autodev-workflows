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
# buildx prints os/arch[/variant] as it formats them: variants and os versions may carry dots, e.g.
# linux/arm64/v8.2 or windows(10.0.17763.1)/amd64. Keys are only compared exactly, never parsed.
_PLATFORM_KEY = re.compile(r"[A-Za-z0-9][^/\s]*/[A-Za-z0-9][^/\s]*(?:/[A-Za-z0-9][^/\s]*)?")


def _predicate(doc: object) -> dict | None:
    """The SLSA predicate of one platform's provenance: imagetools wraps it as {"SLSA": predicate};
    a raw in-toto statement carries it under "predicate"."""
    if isinstance(doc, dict):
        for key in ("SLSA", "predicate"):
            if isinstance(doc.get(key), dict):
                return doc[key]
    return None


def docker_materials(doc: object) -> tuple[bool, list[str], list[str]]:
    """Read the dependency lists at the documented SLSA paths only: v1
    buildDefinition.resolvedDependencies and v0.2 materials. Anything else in the document
    (metadata, parameters) is not a resolved dependency and must not stand in for one.

    Returns (a dependency list was found, docker image purls, other package-URL materials). A pkg:
    material that is not a docker image (pkg:oci, for an OCI-layout named context) is an image
    input this gate cannot judge, so it is reported.
    """
    predicate = _predicate(doc)
    lists: list[object] = []
    if predicate is not None:
        lists.append(predicate.get("materials"))
        definition = predicate.get("buildDefinition")
        if isinstance(definition, dict):
            lists.append(definition.get("resolvedDependencies"))
    found = any(isinstance(lst, list) for lst in lists)
    purls: list[str] = []
    unsupported: list[str] = []
    for lst in lists:
        for item in lst if isinstance(lst, list) else []:
            uri = item.get("uri") if isinstance(item, dict) else None
            if isinstance(uri, str) and uri.startswith(_PURL):
                purls.append(uri)
            elif isinstance(uri, str) and uri.startswith("pkg:"):
                unsupported.append(uri)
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


def image_platforms(image: object) -> list[str] | None:
    """The platform keys of a multi-platform image (exactly as buildx prints them), or None for
    a single-platform image. Raises ValueError when the description names no platform."""
    if _is_platform_map(image):
        return sorted(image)  # type: ignore[arg-type]
    if isinstance(image, dict):
        os_, arch = image.get("os"), image.get("architecture")
        if isinstance(os_, str) and os_.strip() and isinstance(arch, str) and arch.strip():
            return None
    raise ValueError("the image description names no platform")


def check_build(provenance: object, image: object, policy: cd.Policy) -> tuple[list[str], list[str]]:
    """Every platform of the image must have provenance that passes.

    No platform-name normalisation: for a multi-platform image both documents come from the same
    buildx output, so their keys are compared exactly (linux/arm/v8 and linux/arm64 are different
    platforms, and so are arm/v6 and arm/v7). A single-platform image needs exactly one provenance,
    unkeyed or as a one-entry platform map.
    """
    try:
        platforms = image_platforms(image)
    except ValueError as exc:
        return [f"cannot tell which platforms the image has: {exc}"], []
    keyed = isinstance(provenance, dict) and any(isinstance(k, str) and _PLATFORM_KEY.fullmatch(k) for k in provenance)
    if keyed and not _is_platform_map(provenance):
        return ["the provenance mixes platform keys with other keys; refusing to guess which document covers which platform"], []
    if platforms is None:
        if keyed and len(provenance) != 1:  # type: ignore[arg-type]
            return [f"the image has one platform but the provenance has {len(provenance)} platforms"], []  # type: ignore[arg-type]
        docs = list(provenance.items()) if keyed else [("", provenance)]  # type: ignore[union-attr]
    else:
        if not keyed:
            return [f"the image has {len(platforms)} platforms ({', '.join(platforms)}) but the provenance is not per platform"], []
        docs = list(provenance.items())  # type: ignore[union-attr]
    problems, accepted = [], []
    if platforms is not None:
        for platform in platforms:
            if platform not in provenance:  # type: ignore[operator]
                problems.append(f"{platform}: the image has this platform but no provenance for it")
        for platform, _ in docs:
            if platform not in platforms:
                problems.append(f"{platform}: provenance for a platform the image does not have")
    for platform, doc in docs:
        sub_problems, sub_accepted = check_one(doc, policy)
        problems += [f"{platform + ': ' if platform else ''}{p}" for p in sub_problems]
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
