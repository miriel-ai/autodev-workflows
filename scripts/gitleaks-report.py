#!/usr/bin/env python3
"""gitleaks-report.py — sanitize a gitleaks JSON report and summarize it.

Usage: gitleaks-report.py <report.json>

Rewrites the report in place so it is safe to upload as a CI artifact:
  * every finding's Secret is forced to "REDACTED" (gitleaks --redact already
    does this; this is a second line of defence),
  * commit Author, Email and Message are dropped (a message can repeat a secret
    and gitleaks does not redact it).
Then prints one GitHub "::error" annotation per finding (rule, file, line
only, never a value) and appends a table to $GITHUB_STEP_SUMMARY when set.

Exit status: 0 when the report has no findings, 3 when it has any (sanitized),
2 when the report is missing or not a JSON list or anything goes wrong. 1 is
never returned on purpose: it is what an uncaught Python exception exits with,
so the caller can tell a crash from a sanitized report with findings.
"""
import json
import os
import sys


def esc_prop(value):
    """Escape a workflow-command property value."""
    return (
        str(value)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def esc_data(value):
    """Escape workflow-command message data."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    path = argv[1]
    try:
        with open(path, encoding="utf-8") as fh:
            findings = json.load(fh)
    except (OSError, ValueError) as exc:
        print("gitleaks-report: cannot read report %s: %s" % (path, exc), file=sys.stderr)
        return 2
    if findings is None:
        findings = []
    if not isinstance(findings, list):
        print("gitleaks-report: %s is not a JSON list" % path, file=sys.stderr)
        return 2

    for f in findings:
        f["Secret"] = "REDACTED"
        # gitleaks does not redact the commit message, which can repeat a secret.
        for key in ("Author", "Email", "Message"):
            f.pop(key, None)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(findings, fh, indent=2)
        fh.write("\n")

    for f in findings:
        print(
            "::error file=%s,line=%s,title=gitleaks %s::Possible secret (%s) in commit %s. "
            "Value redacted; see the gitleaks-report artifact."
            % (
                esc_prop(f.get("File", "")),
                esc_prop(f.get("StartLine", 1)),
                esc_prop(f.get("RuleID", "")),
                esc_data(f.get("RuleID", "")),
                esc_data(str(f.get("Commit", ""))[:12]),
            )
        )

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            if findings:
                fh.write("## gitleaks: %d finding(s)\n\n" % len(findings))
                fh.write("| Rule | File | Line | Commit |\n|---|---|---|---|\n")
                for f in findings:
                    fh.write(
                        "| %s | %s | %s | %s |\n"
                        % (
                            cell(f.get("RuleID", "")),
                            cell(f.get("File", "")),
                            cell(f.get("StartLine", "")),
                            cell(str(f.get("Commit", ""))[:12]),
                        )
                    )
                fh.write(
                    "\nValues are redacted. See docs/gitleaks.md to allowlist a known "
                    "test fixture; rotate anything real.\n"
                )
            else:
                fh.write("## gitleaks: no findings\n")
    return 3 if findings else 0


if __name__ == "__main__":
    try:
        code = main(sys.argv)
    except Exception as exc:  # report a crash as exit 2, never as a status that means "sanitized"
        print("gitleaks-report: unexpected error: %s" % type(exc).__name__, file=sys.stderr)
        code = 2
    sys.exit(code)
