#!/usr/bin/env python3
"""gitleaks-config-check.py — refuse a gitleaks config that pulls in other files.

Usage: gitleaks-config-check.py <config.toml>

Used in pull-request mode, where the config is read from the PR's base commit
so the PR cannot allowlist its own secret. A config with [extend] path (or url)
makes gitleaks load another file from the working directory, which is the PR's
checkout, so the PR could edit that file instead. Only [extend] useDefault and
disabledRules are accepted there; put allowlists in the config file itself.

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
    extend = cfg.get("extend") or {}
    bad = sorted(k for k in ("path", "url") if k in extend)
    if bad:
        print(
            "gitleaks-config-check: .gitleaks.toml on the base branch uses [extend] %s; "
            "that file would be loaded from the PR checkout, so a PR could edit it. "
            "Inline the rules into .gitleaks.toml (see docs/gitleaks.md)." % " and ".join(bad),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
