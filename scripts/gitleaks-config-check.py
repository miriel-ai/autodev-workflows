#!/usr/bin/env python3
"""gitleaks-config-check.py — refuse a gitleaks config that pulls in other files.

Usage: gitleaks-config-check.py <config.toml>

Used in pull-request mode, where the config is read from the PR's base commit
so the PR cannot allowlist its own secret. A config with [extend] path (or url)
makes gitleaks load another file from the working directory, which is the PR's
checkout, so the PR could edit that file instead. Only [extend] useDefault and
disabledRules are accepted there (key and table names matched case-insensitively,
as gitleaks does); put allowlists in the config file itself.

Exit status: 0 ok, 1 the config extends a file, 2 unreadable or invalid TOML.
"""
import sys

try:
    import tomllib
except ImportError:  # Python < 3.11
    print("gitleaks-config-check: Python 3.11+ is required", file=sys.stderr)
    sys.exit(2)


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as fh:
            cfg = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        print("gitleaks-config-check: cannot read %s: %s" % (argv[1], exc), file=sys.stderr)
        return 2
    # gitleaks reads its config through a case-insensitive loader (Viper), so
    # [Extend] and PATH count as much as [extend] and path. Accept only the
    # known-safe keys instead of listing the dangerous ones.
    safe = {"usedefault", "disabledrules"}
    bad = []
    for table, value in cfg.items():
        if table.lower() == "extend" and isinstance(value, dict):
            bad.extend(k for k in value if k.lower() not in safe)
    bad = sorted(set(bad))
    if bad:
        print(
            "gitleaks-config-check: .gitleaks.toml on the base branch uses [extend] %s; "
            "that can load another file from the PR checkout, so a PR could edit it. "
            "Only useDefault and disabledRules are accepted under [extend]; inline the "
            "rules into .gitleaks.toml (see docs/gitleaks.md)." % " and ".join(bad),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
