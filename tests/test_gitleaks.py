"""Tests for the gitleaks secret-scan scripts and workflows (MIR-2703)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
CONFIG_CHECK = SCRIPTS / "gitleaks-config-check.py"
REPORT_SANITIZER = SCRIPTS / "gitleaks-report.py"
SHELL_SUITE = SCRIPTS / "tests" / "test-gitleaks.sh"


def _resolve_workflow(name: str, repo_root: Path = ROOT) -> Path:
    """Return the live workflow path when installed, else the staged copy.

    Fails closed if the workflow is missing from both directories or duplicated
    across both, so pytest stays green both before and after `git mv` from
    `pending-workflows/` into `.github/workflows/`.
    """
    installed = repo_root / ".github" / "workflows" / name
    staged = repo_root / "pending-workflows" / name
    has_installed = installed.is_file()
    has_staged = staged.is_file()
    if has_installed and has_staged:
        raise AssertionError(
            f"{name} exists in both .github/workflows/ and pending-workflows/"
        )
    if has_installed:
        return installed
    if has_staged:
        return staged
    raise AssertionError(
        f"{name} not found in .github/workflows/ or pending-workflows/"
    )


def _run_py(script: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    merged_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        merged_env.update(env)
    return subprocess.run(
        [sys.executable, "-B", str(script), *args],
        capture_output=True,
        text=True,
        env=merged_env,
        check=False,
    )


def test_gitleaks_shell_suite() -> None:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        ["bash", str(SHELL_SUITE)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, f"test-gitleaks.sh failed:\n{proc.stdout}\n{proc.stderr}"


def test_config_check_handles_aliases_and_redacts_diagnostics(tmp_path: Path) -> None:
    fake_key = "AKIA" + "LALEMEL33243OLIA"
    ok_cfg = tmp_path / "ok.toml"
    ok_cfg.write_text('"extend.useDefault" = true\n"extend.disabledRules" = ["generic-api-key"]\n')
    assert _run_py(CONFIG_CHECK, str(ok_cfg)).returncode == 0

    for bad_text in (
        '"extend.path" = "other.toml"\n',
        '"EXTEND.URL" = "https://example.test/gl.toml"\n',
        '[extend]\nuseDefault = "yes"\n',
        '[extend]\nuseDefault = false\n',
        '[[allowlists]]\npaths = ["tests/.*"]\n',
        '[extend]\ndisabledRules = [123]\n',
        'extend = "not-a-table"\n',
        '[Extend]\nuseDefault = true\n[extend]\ndisabledRules = ["generic-api-key"]\n',
        '[extend]\nuseDefault = true\nUseDefault = false\n',
        '"extend.useDefault" = true\n"Extend.DisabledRules" = ["generic-api-key"]\n',
        '"extend.useDefault" = true\n[extend]\ndisabledRules = ["generic-api-key"]\n',
        f'[extend]\nuseDefault = true\n"{fake_key}" = "secret-key"\n',
    ):
        bad_cfg = tmp_path / "bad.toml"
        bad_cfg.write_text(bad_text)
        res = _run_py(CONFIG_CHECK, str(bad_cfg))
        assert res.returncode == 1, f"expected rc=1 for:\n{bad_text}\ngot {res.returncode}: {res.stderr}"
        assert fake_key not in res.stdout
        assert fake_key not in res.stderr

    broken_cfg = tmp_path / f"broken-{fake_key}.toml"
    broken_cfg.write_text(f'"{fake_key}" = = 1\n')
    res_broken = _run_py(CONFIG_CHECK, str(broken_cfg))
    assert res_broken.returncode == 2
    assert "line 1" in res_broken.stderr
    assert fake_key not in res_broken.stdout
    assert fake_key not in res_broken.stderr


def test_ignore_check_rejects_truncating_and_malformed_lines_without_disclosure(tmp_path: Path) -> None:
    fake_key = "AKIA" + "LALEMEL33243OLIA"
    ok_ign = tmp_path / "ok.gitleaksignore"
    ok_ign.write_bytes(
        b"# comment\n"
        + (b"#" + (b"a" * 65534) + b"\n")  # exact 65535 pre-LF bytes (LF)
        + (b"#" + (b"b" * 65533) + b"\r\n")  # exact 65535 pre-LF bytes (CRLF)
        + b"\r\n"
        + b"certs/bundle.p12:pkcs12-file:0\r\n"
        + b"0123456789abcdef0123456789abcdef01234567:certs/bundle.p12:pkcs12-file:0\n"
        + b"testdata/v1:fixture.txt:aws-access-token:1\n"
        + b"0123456789abcdef0123456789abcdef01234567:testdata/v1:fixture.txt:aws-access-token:1\n"
        + b"::aws-access-token:1\n"
        + b"0123456789abcdef0123456789abcdef01234567::aws-access-token:1\n"
        + b"a:b:c:aws-access-token:0\n"
        + b"testdata/fixture.txt:aws-access-token:1\n"
        + b"0123456789abcdef0123456789abcdef01234567:testdata/fixture.txt:aws-access-token:12\n"
        + (b"a" * 64)
        + b":testdata/sha256.txt:aws-access-token:3"
    )
    assert _run_py(CONFIG_CHECK, "--ignore", str(ok_ign)).returncode == 0

    for bad_ign_bytes, expected_rc in (
        (b"#" + (b"a" * 65535) + b"\ntestdata/a.txt:aws-access-token:1\n", 1),  # 65536 pre-LF bytes (LF)
        (b"#" + (b"a" * 65534) + b"\r\ntestdata/a.txt:aws-access-token:1\n", 1),  # 65536 pre-LF bytes (CRLF)
        (b"#" + (b"a" * 65535), 1),  # 65536 bytes unterminated at EOF
        ((f"# {fake_key}\r".encode() * 3000) + b"\ntestdata/a.txt:aws-access-token:1\n", 1),  # bare-CR >64KiB
        (f"# {fake_key}\rtrailing\ntestdata/a.txt:aws-access-token:1\n".encode(), 1),  # interior CR <64KiB
        (f"malformed-{fake_key}-entry\n".encode(), 1),
        (f"testdata/{fake_key}.txt:aws-access-token:01\n".encode(), 1),  # leading zero rejected
        (f"testdata/{fake_key}.txt:aws-access-token:-1\n".encode(), 1),
        (f":aws-access-token:1\n".encode(), 1),  # empty prefix before :rule:line
        (f"testdata/{fake_key}.txt::1\n".encode(), 1),  # empty rule
        (f"testdata/{fake_key}.txt:aws-access-token:1\x00\n".encode(), 2),
        (b"\xff\xfeinvalid-utf8\n", 2),
    ):
        bad_ign = tmp_path / "bad.gitleaksignore"
        bad_ign.write_bytes(bad_ign_bytes)
        res = _run_py(CONFIG_CHECK, "--ignore", str(bad_ign))
        assert res.returncode == expected_rc, (res.returncode, res.stderr)
        assert fake_key not in res.stdout
        assert fake_key not in res.stderr


def test_report_sanitizer_redacts_paths_secrets_and_custom_rule_metadata(tmp_path: Path) -> None:
    fake_key = "AKIA" + "LALEMEL33243OLIA"
    report = tmp_path / "report.json"
    summary = tmp_path / "summary.md"
    secret_file = f"dir/{fake_key}/a|b<script>.sh"
    secret_symlink = f"links/{fake_key}.sh"
    commit_sha = "0123456789abcdef0123456789abcdef01234567"
    report.write_text(
        json.dumps(
            [
                {
                    "RuleID": "curl-auth-user",
                    "Description": "curl basic auth",
                    "StartLine": 4,
                    "EndLine": 4,
                    "StartColumn": 1,
                    "EndColumn": 80,
                    "Match": f'curl -H "Authorization: Bearer {fake_key}" -u REDACTED',
                    "Secret": fake_key,
                    "Line": f"raw line {fake_key}",
                    "File": secret_file,
                    "SymlinkFile": secret_symlink,
                    "Commit": commit_sha,
                    "Entropy": 3.5,
                    "Author": "Alice",
                    "Email": "alice@example.test",
                    "Date": "2026-12-31T00:00:00Z",
                    "Message": f"oops {fake_key}",
                    "Tags": ["tag1"],
                    "Fingerprint": f"{commit_sha}:{secret_file}:curl-auth-user:4",
                },
                {
                    "RuleID": f"custom-{fake_key}",
                    "Description": f"custom desc {fake_key}",
                    "StartLine": 9,
                    "EndLine": 9,
                    "StartColumn": 1,
                    "EndColumn": 20,
                    "Secret": fake_key,
                    "File": "app.py",
                    "SymlinkFile": "",
                    "Commit": commit_sha,
                    "Date": "2026-12-31T00:00:00Z",
                    "Tags": [f"tag-{fake_key}"],
                    "Fingerprint": f"{commit_sha}:app.py:custom-{fake_key}:9",
                },
            ]
        )
    )
    res = _run_py(REPORT_SANITIZER, str(report), env={"GITHUB_STEP_SUMMARY": str(summary)})
    assert res.returncode == 3

    raw_after = report.read_text()
    summary_text = summary.read_text()
    assert fake_key not in raw_after
    assert fake_key not in res.stdout
    assert fake_key not in summary_text
    assert "a|b<script>.sh" not in raw_after
    assert "a|b<script>.sh" not in res.stdout
    assert "a|b<script>.sh" not in summary_text

    parsed = json.loads(raw_after)
    assert len(parsed) == 2

    builtin_item, custom_item = parsed
    assert builtin_item["RuleID"] == "curl-auth-user"
    assert builtin_item["Secret"] == "REDACTED"
    assert re.fullmatch(r"path#[0-9a-f]{16}", builtin_item["File"])
    assert re.fullmatch(r"path#[0-9a-f]{16}", builtin_item["SymlinkFile"])
    assert builtin_item["File"] != builtin_item["SymlinkFile"]
    assert builtin_item["Fingerprint"] == f"{commit_sha}:{builtin_item['File']}:curl-auth-user:4"

    assert re.fullmatch(r"custom-rule#[0-9a-f]{16}", custom_item["RuleID"])
    assert custom_item["Fingerprint"] == f"{commit_sha}:{custom_item['File']}:{custom_item['RuleID']}:9"

    for item in parsed:
        for forbidden in ("Match", "Line", "Author", "Email", "Message", "Description", "Tags"):
            assert forbidden not in item

    assert builtin_item["File"] in res.stdout
    assert custom_item["RuleID"] in res.stdout
    assert custom_item["RuleID"] in summary_text


def test_report_sanitizer_rejects_non_object_items(tmp_path: Path) -> None:
    report = tmp_path / "bad.json"
    report.write_text('["not-an-object"]')
    assert _run_py(REPORT_SANITIZER, str(report)).returncode == 2


def test_report_sanitizer_retains_same_coordinate_findings_across_snapshots(tmp_path: Path) -> None:
    cred_a = "AKIA" + "LALEMEL33243OLIA"
    cred_b = "AKIA" + "LALEMEL33243OLIB"
    cred_c = "AKIA" + "LALEMEL33243OLIC"
    hist_sha = "1111111111111111111111111111111111111111"
    merge_sha = "2222222222222222222222222222222222222222"
    cand_sha = "3333333333333333333333333333333333333333"
    report = tmp_path / "report.json"
    summary = tmp_path / "summary.md"
    report.write_text(
        json.dumps(
            [
                {
                    "RuleID": "aws-access-token",
                    "StartLine": 1,
                    "EndLine": 1,
                    "StartColumn": 21,
                    "EndColumn": 41,
                    "Secret": cred_a,
                    "File": "src/moved.txt",
                    "SymlinkFile": "",
                    "Commit": hist_sha,
                    "Date": "2026-12-31T00:00:00Z",
                },
                {
                    "RuleID": "aws-access-token",
                    "StartLine": 1,
                    "EndLine": 1,
                    "StartColumn": 21,
                    "EndColumn": 41,
                    "Secret": cred_b,
                    "File": "src/moved.txt",
                    "SymlinkFile": "",
                    "Commit": merge_sha,
                    "Date": "1970-01-01T00:00:00Z",
                },
                {
                    "RuleID": "aws-access-token",
                    "StartLine": 1,
                    "EndLine": 1,
                    "StartColumn": 21,
                    "EndColumn": 41,
                    "Secret": cred_c,
                    "File": "src/moved.txt",
                    "SymlinkFile": "",
                    "Commit": cand_sha,
                    "Date": "1970-01-01T00:00:00Z",
                },
            ]
        )
    )
    res = _run_py(
        REPORT_SANITIZER,
        str(report),
        env={
            "GITHUB_STEP_SUMMARY": str(summary),
            "GITLEAKS_MERGE_TREE_COMMIT": merge_sha,
            "GITLEAKS_CANDIDATE_TREE_COMMIT": cand_sha,
        },
    )
    assert res.returncode == 3
    parsed = json.loads(report.read_text())
    assert [i["Commit"] for i in parsed] == [hist_sha, "merge-tree", "candidate-merge"]
    assert len({i["Fingerprint"] for i in parsed}) == 3
    assert "Date" in parsed[0] and "Date" not in parsed[1] and "Date" not in parsed[2]
    summary_text = summary.read_text()
    assert "merge-tree" in res.stdout and "candidate-merge" in res.stdout
    assert "merge-tree" in summary_text and "candidate-merge" in summary_text
    for cred in (cred_a, cred_b, cred_c):
        assert cred not in report.read_text()
        assert cred not in res.stdout
        assert cred not in summary_text


def _assert_workflows_valid(repo_root: Path) -> None:
    sha_pin = re.compile(r"^[^@]+@[0-9a-f]{40}$")
    for wf_name in ("gitleaks.yml", "gitleaks-tests.yml"):
        wf_path = _resolve_workflow(wf_name, repo_root)
        data = yaml.safe_load(wf_path.read_text())
        for job in data["jobs"].values():
            for step in job["steps"]:
                if "uses" in step:
                    assert sha_pin.match(step["uses"]), f"unpinned action in {wf_name}: {step['uses']}"

    gl = yaml.safe_load(_resolve_workflow("gitleaks.yml", repo_root).read_text())
    triggers = gl.get("on") or gl.get(True)
    assert "pull_request" in triggers
    assert "merge_group" in triggers
    assert "push" in triggers
    assert "workflow_call" in triggers

    steps = gl["jobs"]["gitleaks"]["steps"]
    checkouts = [s for s in steps if s.get("uses", "").startswith("actions/checkout@")]
    assert len(checkouts) == 2
    assert checkouts[0]["with"]["path"] == "repo"
    assert checkouts[1]["with"]["path"] == "tooling"
    assert "main" not in str(checkouts[1]["with"]["ref"])
    assert checkouts[1]["with"]["ref"] == "${{ job.workflow_sha }}"

    scan_step = next(s for s in steps if s.get("name") == "Scan")
    assert "MG_BASE_SHA" in scan_step["env"]
    assert "MG_HEAD_SHA" in scan_step["env"]
    assert "merge_group)" in scan_step["run"]
    assert '--candidate "$PUSH_AFTER_SHA"' in scan_step["run"]
    assert '--repo "$GITHUB_WORKSPACE/repo"' in scan_step["run"]


def test_workflows_isolate_tooling_pin_actions_and_survive_install_move(tmp_path: Path) -> None:
    _assert_workflows_valid(ROOT)

    # Simulate the maintainer's `git mv pending-workflows/*.yml .github/workflows/`
    installed_dir = tmp_path / ".github" / "workflows"
    installed_dir.mkdir(parents=True)
    for wf_name in ("gitleaks.yml", "gitleaks-tests.yml"):
        shutil.copy2(_resolve_workflow(wf_name, ROOT), installed_dir / wf_name)
    _assert_workflows_valid(tmp_path)

    # Duplicated across both locations must fail closed
    dup_pending = tmp_path / "pending-workflows"
    dup_pending.mkdir()
    shutil.copy2(installed_dir / "gitleaks.yml", dup_pending / "gitleaks.yml")
    with pytest.raises(AssertionError, match="both"):
        _resolve_workflow("gitleaks.yml", tmp_path)

    # Missing from both locations must fail closed
    empty_root = tmp_path / "empty"
    empty_root.mkdir()
    with pytest.raises(AssertionError, match="not found"):
        _resolve_workflow("gitleaks.yml", empty_root)

    doc_text = (ROOT / "docs" / "gitleaks.md").read_text()
    m = re.search(r"```json\n(.*?)\n```", doc_text, re.S)
    assert m is not None
    ruleset = json.loads(m.group(1))
    assert ruleset["rules"][0]["parameters"]["do_not_enforce_on_create"] is True
