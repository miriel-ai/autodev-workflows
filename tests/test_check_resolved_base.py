"""Fixtures for check_resolved_base.py, the post-build base-image gate.

The gate reads the provenance BuildKit recorded, so it is exercised with provenance documents in
the shape 'docker buildx imagetools inspect --format {{json .Provenance}}' prints (captured from
buildx 0.39: SLSA.buildDefinition.resolvedDependencies, purls like
pkg:docker/<name>[@tag][?digest=...&platform=...]). It runs against the real
policy/base-images.yml, so emptying the policy fails the allowed cases.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

import check_dockerfile as cd
import check_resolved_base as gate

ROOT = Path(__file__).resolve().parent.parent
POLICY = cd.Policy.load(ROOT / "policy/base-images.yml")
SHA = "sha256:" + "ab" * 32


def _floor(name):
    parts = list(POLICY.images[name]["floor"])
    return parts + [0] * (3 - len(parts))


def below(floor):
    """The version just under a floor: one patch down, else one minor down, else the previous major."""
    major, minor, patch = floor
    if patch:
        return [major, minor, patch - 1]
    return [major, minor - 1, 99] if minor else [major - 1, 99, 99]


dotted = lambda parts: ".".join(map(str, parts))  # noqa: E731
# Versions come from the policy floors, so raising a floor needs no edits here.
NODE_FLOOR, PY_FLOOR = _floor("node"), _floor("python")
NODE_AT = dotted(NODE_FLOOR)
NODE_NEWER = dotted(NODE_FLOOR[:2] + [NODE_FLOOR[2] + 1])
NODE_BELOW = dotted(below(NODE_FLOOR))
PY_AT = dotted(PY_FLOOR)
PY_BELOW = dotted(below(PY_FLOOR))
AMD64, ARM64 = "linux/amd64", "linux/arm64"
IMAGE_ONE = {"architecture": "amd64", "os": "linux", "config": {}}
IMAGE_TWO = {AMD64: {"architecture": "amd64", "os": "linux"}, ARM64: {"architecture": "arm64", "os": "linux"}}


def prov(*uris):
    deps = [{"uri": u, "digest": {"sha256": "ab" * 32}} for u in uris]
    return {"SLSA": {"buildDefinition": {"resolvedDependencies": deps}}}


def run(tmp_path, provenance, image=IMAGE_ONE, policy=None):
    p, i = tmp_path / "provenance.json", tmp_path / "image.json"
    for path, doc in ((p, provenance), (i, image)):
        path.write_text(doc if isinstance(doc, str) else json.dumps(doc))
    args = ["--provenance", str(p), "--image", str(i)]
    if policy:
        args += ["--policy", str(policy)]
    return gate.main(args)


ALLOWED = [
    f"pkg:docker/node@{NODE_NEWER}-alpine?platform=linux%2Famd64",
    f"pkg:docker/node@{NODE_AT}-slim?platform=linux%2Famd64",
    f"pkg:docker/python@{PY_AT}-slim?platform=linux%2Famd64",
    "pkg:docker/nginx@alpine?platform=linux%2Famd64",
    "pkg:docker/nginxinc/nginx-unprivileged@alpine?platform=linux%2Famd64",
    f"pkg:docker/node?digest={SHA}&platform=linux%2Famd64",  # a digest pin is the pin, as in the pre-check
    f"pkg:docker/node@{NODE_NEWER}-alpine?digest={SHA}&platform=linux%2Famd64",
    f"pkg:docker/docker.io/library/node@{NODE_NEWER}-alpine",
]
REJECTED = [
    ("pkg:docker/php@8.2-apache?platform=linux%2Famd64", "banned"),
    ("pkg:docker/wordpress@6-php8.2", "banned"),
    (f"pkg:docker/node@{NODE_BELOW}-alpine?platform=linux%2Famd64", "below the minimum"),
    ("pkg:docker/node@22-alpine?platform=linux%2Famd64", "not an allowed tag"),
    ("pkg:docker/node@latest?platform=linux%2Famd64", "not an allowed tag"),
    ("pkg:docker/node?platform=linux%2Famd64", "no tag"),
    (f"pkg:docker/python@{PY_BELOW}-slim", "below the minimum"),
    ("pkg:docker/ubuntu@24.04", "not an allowed base image"),
    (f"pkg:docker/quay.io/someone/node@{NODE_NEWER}-alpine", "not an allowed base image"),
    (f"pkg:docker/ghcr.io/library/node@{NODE_NEWER}-alpine", "not an allowed base image"),
    ("pkg:docker/nginx@latest", "not an allowed tag"),
]


@pytest.mark.parametrize("uri", ALLOWED)
def test_an_allowed_resolved_base_passes(tmp_path, uri):
    assert run(tmp_path, prov(uri)) == 0


@pytest.mark.parametrize("uri,why", REJECTED)
def test_an_off_policy_resolved_base_fails(tmp_path, capsys, uri, why):
    assert run(tmp_path, prov(uri)) == 1
    assert why in capsys.readouterr().err


def test_every_stage_is_checked_not_only_the_last(tmp_path):
    assert run(tmp_path, prov("pkg:docker/php@8.2-apache", "pkg:docker/nginx@alpine")) == 1
    assert run(tmp_path, prov("pkg:docker/nginx@alpine", "pkg:docker/php@8.2-apache")) == 1


def test_the_v0_2_materials_shape_is_read_too(tmp_path):
    ok = {"SLSA": {"materials": [{"uri": f"pkg:docker/node@{NODE_NEWER}-alpine", "digest": {"sha256": "ab" * 32}}]}}
    bad = {"SLSA": {"materials": [{"uri": "pkg:docker/php@8.2-apache", "digest": {"sha256": "ab" * 32}}]}}
    assert run(tmp_path, ok) == 0
    assert run(tmp_path, bad) == 1


@pytest.mark.parametrize(
    "doc",
    [
        {},
        None,
        [],
        "",
        "not json",
        {"SLSA": {}},
        {"SLSA": {"buildDefinition": {"externalParameters": {}}}},
        {"SLSA": {"runDetails": {"metadata": {"buildkit_completeness": {"resolvedDependencies": False}}}}},
    ],
    ids=["empty-object", "null", "empty-list", "empty-file", "not-json", "slsa-empty", "no-materials", "completeness-flag"],
)
def test_missing_provenance_fails_closed(tmp_path, capsys, doc):
    assert run(tmp_path, doc if isinstance(doc, str) else json.dumps(doc)) == 1
    assert capsys.readouterr().err


def test_a_missing_file_fails_closed(tmp_path):
    img = tmp_path / "image.json"
    img.write_text(json.dumps(IMAGE_ONE))
    assert gate.main(["--provenance", str(tmp_path / "nope.json"), "--image", str(img)]) == 1


def test_provenance_with_no_docker_image_fails_closed(tmp_path, capsys):
    # A build FROM scratch resolves no base; nothing to verify, so nothing is let through.
    assert run(tmp_path, prov("https://github.com/acme/repo.git#abc")) == 1
    assert "no docker base image" in capsys.readouterr().err


# ---- platforms: every platform of the image needs its own passing provenance

GOOD, BAD = prov("pkg:docker/nginx@alpine"), prov("pkg:docker/php@8.2-apache")


def test_every_platform_with_good_provenance_passes(tmp_path):
    assert run(tmp_path, {AMD64: GOOD, ARM64: GOOD}, IMAGE_TWO) == 0


@pytest.mark.parametrize("missing", [{}, None, {"SLSA": {}}, prov("https://example.com/x")], ids=["empty", "null", "slsa-empty", "no-docker"])
def test_a_valid_platform_cannot_mask_one_without_provenance(tmp_path, capsys, missing):
    assert run(tmp_path, {AMD64: GOOD, ARM64: missing}, IMAGE_TWO) == 1
    assert ARM64 in capsys.readouterr().err


def test_a_valid_platform_cannot_mask_a_bad_one(tmp_path, capsys):
    assert run(tmp_path, {AMD64: GOOD, ARM64: BAD}, IMAGE_TWO) == 1
    assert ARM64 in capsys.readouterr().err


def test_a_platform_the_provenance_omits_entirely_fails(tmp_path, capsys):
    assert run(tmp_path, {AMD64: GOOD}, IMAGE_TWO) == 1
    assert "linux/arm64: the image has this platform but no provenance for it" in capsys.readouterr().err


def test_unkeyed_provenance_cannot_cover_a_multi_platform_image(tmp_path, capsys):
    assert run(tmp_path, GOOD, IMAGE_TWO) == 1
    assert "not per platform" in capsys.readouterr().err


def test_a_single_platform_image_accepts_keyed_provenance_too(tmp_path):
    assert run(tmp_path, {AMD64: GOOD}, IMAGE_ONE) == 0


@pytest.mark.parametrize("image", [{}, None, "", {"foo": "bar"}], ids=["empty", "null", "empty-file", "no-platform"])
def test_an_unreadable_image_description_fails_closed(tmp_path, capsys, image):
    assert run(tmp_path, GOOD, image if isinstance(image, str) else json.dumps(image)) == 1
    assert capsys.readouterr().err


# ---- the CLI contract

def test_a_bad_policy_is_a_usage_error(tmp_path):
    bad = tmp_path / "policy.yml"
    bad.write_text("images: []\n")
    assert run(tmp_path, GOOD, policy=bad) == 2
    assert run(tmp_path, GOOD, policy=tmp_path / "missing.yml") == 2


ARG_OVERRIDE = """\
ARG BASE=nginxinc/nginx-unprivileged:alpine
FROM $BASE
EXPOSE 8080
"""


def test_a_dockerfile_that_reads_clean_but_resolves_off_policy_fails_the_gate(tmp_path, capsys):
    # The text names an allowed image (an ARG default), so the Dockerfile pre-check passes it;
    # a build arg swaps the base at build time and BuildKit's provenance records what it pulled.
    problems, _ = cd.check_text(ARG_OVERRIDE, POLICY)
    assert problems == []
    assert run(tmp_path, prov("pkg:docker/php@8.2-apache?platform=linux%2Famd64")) == 1
    assert "php" in capsys.readouterr().err


def test_the_script_runs_from_any_directory_the_way_a_workflow_runs_it(tmp_path):
    # The workflow runs it from a release clone with the app checkout as the working directory.
    script = ROOT / "scripts" / "check_resolved_base.py"
    for doc, expected in ((prov("pkg:docker/nginx@alpine"), 0), (prov("pkg:docker/php@8.2-apache"), 1)):
        (tmp_path / "p.json").write_text(json.dumps(doc))
        (tmp_path / "i.json").write_text(json.dumps(IMAGE_ONE))
        done = subprocess.run(
            [sys.executable, str(script), "--provenance", "p.json", "--image", "i.json"],
            cwd=tmp_path, capture_output=True, text=True,
        )
        assert done.returncode == expected, done.stderr


# ---- platform keys are compared exactly: no aliases, no defaulted variants

ARM_V7 = {"architecture": "arm", "os": "linux", "variant": "v7"}


@pytest.mark.parametrize("key", ["linux/arm/v7", "linux/arm", "linux/anything"], ids=["variant-key", "short-key", "other-key"])
def test_a_single_platform_image_needs_exactly_one_passing_provenance(tmp_path, key):
    # One platform: the key is not compared (buildx may print linux/arm64 for an image config
    # that says variant v8), but there must be exactly one provenance and it must pass.
    assert run(tmp_path, {key: GOOD}, ARM_V7) == 0
    assert run(tmp_path, GOOD, ARM_V7) == 0  # unkeyed


def test_a_single_platform_image_rejects_a_second_platform_in_the_provenance(tmp_path):
    assert run(tmp_path, {AMD64: GOOD, ARM64: GOOD}, IMAGE_ONE) == 1
    assert run(tmp_path, {AMD64: GOOD, ARM64: BAD}, IMAGE_ONE) == 1


def test_arm_variants_are_distinct_platforms(tmp_path, capsys):
    image = {"linux/arm/v6": {}, "linux/arm/v7": {}}
    assert run(tmp_path, {"linux/arm/v6": GOOD, "linux/arm/v7": GOOD}, image) == 0
    assert run(tmp_path, {"linux/arm/v7": GOOD, "linux/arm64": GOOD}, image) == 1
    assert "linux/arm/v6: the image has this platform but no provenance for it" in capsys.readouterr().err


def test_linux_arm_v8_is_not_arm64(tmp_path, capsys):
    # 32-bit ARMv8 and AArch64 are different images; one provenance cannot cover both.
    image = {"linux/arm/v8": {}, ARM64: {}}
    assert run(tmp_path, {ARM64: GOOD}, image) == 1
    assert "linux/arm/v8: the image has this platform but no provenance for it" in capsys.readouterr().err
    assert run(tmp_path, {ARM64: GOOD, "linux/arm/v8": GOOD}, image) == 0


def test_provenance_for_a_platform_the_image_does_not_have_fails(tmp_path, capsys):
    assert run(tmp_path, {AMD64: GOOD, ARM64: GOOD, "linux/s390x": GOOD}, IMAGE_TWO) == 1
    assert "linux/s390x: provenance for a platform the image does not have" in capsys.readouterr().err


@pytest.mark.parametrize("image", [IMAGE_ONE, IMAGE_TWO], ids=["single", "multi"])
def test_a_mixed_platform_map_is_refused_not_read_as_unkeyed(tmp_path, capsys, image):
    # {"linux/arm64": <good>, "metadata": {}} must not be read as one document covering amd64.
    assert run(tmp_path, {ARM64: GOOD, "metadata": {}}, image) == 1
    assert "mixes platform keys with other keys" in capsys.readouterr().err
    assert run(tmp_path, {ARM64: GOOD, AMD64: GOOD, "metadata": {}}, image) == 1


@pytest.mark.parametrize(
    "image",
    [
        {"os": "", "architecture": ""},
        {"os": "linux", "architecture": ""},
        {"os": "", "architecture": "amd64"},
        {"os": " ", "architecture": "amd64"},
        {"os": 1, "architecture": "amd64"},
    ],
    ids=["both-empty", "empty-arch", "empty-os", "blank-os", "non-string"],
)
def test_an_image_config_with_empty_platform_fields_fails_closed(tmp_path, capsys, image):
    assert run(tmp_path, GOOD, image) == 1
    assert "names no platform" in capsys.readouterr().err


# ---- inputs the gate cannot judge

def test_an_oci_layout_image_input_is_rejected_not_ignored(tmp_path, capsys):
    # BuildKit records an OCI-layout named context as pkg:oci; ignoring it would let a second,
    # unchecked image ride along with an allowed docker base.
    doc = prov("pkg:docker/nginx@alpine", "pkg:oci/php@sha256%3A" + "ab" * 32)
    assert run(tmp_path, doc) == 1
    assert "unsupported image input 'pkg:oci/php" in capsys.readouterr().err


def test_an_oci_only_provenance_is_rejected(tmp_path):
    assert run(tmp_path, prov("pkg:oci/php@sha256%3A" + "ab" * 32)) == 1


def test_git_and_http_sources_are_not_image_inputs(tmp_path):
    assert run(tmp_path, prov("pkg:docker/nginx@alpine", "https://github.com/acme/repo.git#abc", "https://example.com/x.tgz")) == 0


def test_a_custom_dockerfile_frontend_is_rejected_so_nested_builds_cannot_hide_images(tmp_path, capsys):
    # A # syntax= frontend (the only way a Dockerfile build runs nested BuildOps) is itself a pulled
    # image, recorded as a material (captured: pkg:docker/docker/dockerfile@1) and not on the
    # allowlist, so such a build never passes.
    assert run(tmp_path, prov("pkg:docker/docker/dockerfile@1", "pkg:docker/nginx@alpine")) == 1
    assert "docker/dockerfile" in capsys.readouterr().err


@pytest.mark.parametrize("key", ["linux/arm64/v8.2", "windows(10.0.17763.1)/amd64", "linux/arm/v7"])
def test_dotted_variants_and_os_versions_are_valid_platform_keys(tmp_path, key):
    image = {key: {}, "linux/amd64": {}}
    assert run(tmp_path, {key: GOOD, AMD64: GOOD}, image) == 0
    assert run(tmp_path, {AMD64: GOOD}, image) == 1


# ---- only the documented dependency paths count

ALLOWED_ITEM = {"uri": "pkg:docker/nginx@alpine", "digest": {"sha256": "ab" * 32}}


@pytest.mark.parametrize(
    "doc",
    [
        {"SLSA": {"buildDefinition": {"resolvedDependencies": []}, "runDetails": {"metadata": {"materials": [ALLOWED_ITEM]}}}},
        {"SLSA": {"buildDefinition": {"resolvedDependencies": []}, "materials": []}, "other": {"materials": [ALLOWED_ITEM]}},
        {"SLSA": {"buildDefinition": {"externalParameters": {"materials": [ALLOWED_ITEM]}}}},
        {"SLSA": {"buildDefinition": {"internalParameters": {"resolvedDependencies": [ALLOWED_ITEM]}}}},
        {"materials": [ALLOWED_ITEM]},  # not under SLSA / predicate
        {"SLSA": {"invocation": {"parameters": {"materials": [ALLOWED_ITEM]}}}},
    ],
    ids=["metadata-materials", "sibling-key", "external-parameters", "internal-parameters", "top-level", "invocation"],
)
def test_allowed_images_in_unrelated_metadata_do_not_stand_in_for_provenance(tmp_path, capsys, doc):
    assert run(tmp_path, doc) == 1
    assert capsys.readouterr().err


def test_empty_resolved_dependencies_with_images_elsewhere_still_fails_per_platform(tmp_path):
    masked = {"SLSA": {"buildDefinition": {"resolvedDependencies": []}, "runDetails": {"metadata": {"materials": [ALLOWED_ITEM]}}}}
    assert run(tmp_path, {AMD64: GOOD, ARM64: masked}, IMAGE_TWO) == 1


def test_a_raw_in_toto_statement_predicate_is_read(tmp_path):
    statement = {"predicate": {"buildDefinition": {"resolvedDependencies": [ALLOWED_ITEM]}}}
    assert run(tmp_path, statement) == 0
