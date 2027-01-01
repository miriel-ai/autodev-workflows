#!/usr/bin/env python3
"""gitleaks-config-check.py — validate .gitleaks.toml and .gitleaksignore files.

Usage:
  gitleaks-config-check.py <config.toml>
  gitleaks-config-check.py --ignore <gitleaksignore>

Used to validate both active and candidate repository policy files:
  * TOML mode (<config.toml>):
      - rejects case-colliding TOML keys anywhere in the file and rejects mixing
        an [extend] table with dotted "extend.*" keys or mixed-case prefixes,
      - rejects [extend] path or url (or any [extend] key other than useDefault
        and disabledRules),
      - requires [extend] useDefault = true so built-in rules stay active.
  * Ignore mode (--ignore <gitleaksignore>):
      - splits physical lines strictly on LF (matching Go's bufio.ScanLines),
        caps pre-LF bytes at <= 65535 so Go's 65536-byte scanner buffer never
        hits ErrTooLong (including CRLF lines where CR counts toward pre-LF
        bytes and unterminated EOF lines), allows at most one terminal CR, and
        rejects interior CRs, NUL bytes, and invalid UTF-8,
      - requires every non-empty, non-# line to be a valid native gitleaks
        fingerprint (<file>:<rule-id>:<start-line> or
        <commit>:<file>:<rule-id>:<start-line>, allowing colons inside <file>
        and start-line >= 0, including 0 for file-level rules such as
        pkcs12-file).
  * Emits only fixed diagnostic messages and integer line/column coordinates on
    stderr (never raw key names, values, paths, or token text from the file).

Exit status: 0 ok, 1 policy/format violation, 2 unreadable or invalid TOML/UTF-8.
"""
import re
import sys

try:
    import tomllib
except ImportError:  # Python < 3.11
    print("gitleaks-config-check: Python 3.11+ is required", file=sys.stderr)
    sys.exit(2)

# Go bufio.NewScanner uses MaxScanTokenSize = 65536 and bufio.ScanLines splits
# strictly on '\n': any pre-'\n' byte sequence (including a trailing '\r' in
# CRLF, or an unterminated final line at EOF) longer than 65535 bytes triggers
# bufio.ErrTooLong in Gitleaks 8.30.1 and silently drops all later entries.
MAX_IGNORE_PRE_LF_BYTES = 65535
_NONNEG_INT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")


def _has_case_collision(obj: object) -> bool:
    if isinstance(obj, dict):
        lowered = [k.lower() for k in obj]
        if len(set(lowered)) != len(lowered):
            return True
        return any(_has_case_collision(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_case_collision(item) for item in obj)
    return False


def check_ignore(path: str) -> int:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        print(
            "gitleaks-config-check: cannot read .gitleaksignore file",
            file=sys.stderr,
        )
        return 2

    if not raw:
        return 0

    segments = raw.split(b"\n")
    if raw.endswith(b"\n"):
        segments = segments[:-1]

    for idx, seg in enumerate(segments, start=1):
        if len(seg) > MAX_IGNORE_PRE_LF_BYTES:
            print(
                "gitleaks-config-check: .gitleaksignore physical line %d exceeds "
                "gitleaks scanner token limit (%d pre-LF bytes max)"
                % (idx, MAX_IGNORE_PRE_LF_BYTES),
                file=sys.stderr,
            )
            return 1
        if b"\x00" in seg:
            print(
                "gitleaks-config-check: .gitleaksignore contains a NUL byte at line %d"
                % idx,
                file=sys.stderr,
            )
            return 2
        body = seg[:-1] if seg.endswith(b"\r") else seg
        if b"\r" in body:
            print(
                "gitleaks-config-check: .gitleaksignore contains an interior CR at line %d"
                % idx,
                file=sys.stderr,
            )
            return 1
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            print(
                "gitleaks-config-check: .gitleaksignore contains invalid UTF-8 at line %d"
                % idx,
                file=sys.stderr,
            )
            return 2

        stripped = text.strip()
        if not stripped or stripped.startswith("#"):
            continue

        parts_right = stripped.rsplit(":", 2)
        if len(parts_right) != 3:
            valid = False
        else:
            prefix, rule_part, line_part = parts_right
            valid = (
                bool(prefix)
                and bool(rule_part)
                and bool(_NONNEG_INT_RE.fullmatch(line_part))
            )

        if not valid:
            print(
                "gitleaks-config-check: invalid .gitleaksignore fingerprint syntax at line %d"
                % idx,
                file=sys.stderr,
            )
            return 1

    return 0


def check_toml(path: str) -> int:
    try:
        with open(path, "rb") as fh:
            cfg = tomllib.load(fh)
    except OSError:
        print(
            "gitleaks-config-check: cannot read configuration file",
            file=sys.stderr,
        )
        return 2
    except tomllib.TOMLDecodeError as exc:
        m = re.search(r"\(at line (\d+), column (\d+)\)\s*$", str(exc))
        if m:
            coord = " at line %d, column %d" % (int(m.group(1)), int(m.group(2)))
        elif str(exc).endswith("(at end of document)"):
            coord = " at end of document"
        else:
            coord = ""
        print(
            "gitleaks-config-check: invalid TOML syntax in .gitleaks.toml%s" % coord,
            file=sys.stderr,
        )
        return 2

    if _has_case_collision(cfg):
        print(
            "gitleaks-config-check: .gitleaks.toml contains case-colliding TOML keys; "
            "use a single canonical spelling per table and key (see docs/gitleaks.md).",
            file=sys.stderr,
        )
        return 1

    has_extend_table = False
    has_extend_dotted = False
    extend_head_spellings: set[str] = set()
    seen_subkeys: set[str] = set()
    invalid_extend = False
    use_default_true = False

    for table, value in cfg.items():
        head, dot, sub = table.partition(".")
        if head.lower() == "extend" and dot:
            has_extend_dotted = True
            extend_head_spellings.add(head)
            entries = [(sub, value)]
        elif table.lower() == "extend":
            has_extend_table = True
            extend_head_spellings.add(table)
            if not isinstance(value, dict):
                invalid_extend = True
                continue
            entries = list(value.items())
        else:
            continue

        for subkey, subval in entries:
            low = subkey.lower()
            if low in seen_subkeys:
                print(
                    "gitleaks-config-check: .gitleaks.toml specifies duplicate [extend] "
                    "keys across table/dotted forms; use a single canonical [extend] "
                    "table (see docs/gitleaks.md).",
                    file=sys.stderr,
                )
                return 1
            seen_subkeys.add(low)
            if low == "usedefault":
                if not isinstance(subval, bool):
                    invalid_extend = True
                elif subval is True:
                    use_default_true = True
            elif low == "disabledrules":
                if not isinstance(subval, list) or not all(
                    isinstance(x, str) for x in subval
                ):
                    invalid_extend = True
            else:
                invalid_extend = True

    if (has_extend_table and has_extend_dotted) or len(extend_head_spellings) > 1:
        print(
            "gitleaks-config-check: .gitleaks.toml mixes [extend] table/dotted forms "
            "or case spellings; use a single canonical [extend] table (see docs/gitleaks.md).",
            file=sys.stderr,
        )
        return 1

    if invalid_extend:
        print(
            "gitleaks-config-check: .gitleaks.toml uses an unsupported [extend] setting; "
            "only useDefault = true (boolean) and disabledRules (string list) are "
            "accepted under [extend] (see docs/gitleaks.md).",
            file=sys.stderr,
        )
        return 1

    if not use_default_true:
        print(
            "gitleaks-config-check: .gitleaks.toml must set [extend] useDefault = true "
            "so built-in secret detection rules stay active (see docs/gitleaks.md).",
            file=sys.stderr,
        )
        return 1

    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "--ignore":
        return check_ignore(argv[2])
    if len(argv) == 2 and not argv[1].startswith("-"):
        return check_toml(argv[1])
    print(
        "gitleaks-config-check: usage: gitleaks-config-check.py [--ignore] <path>",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
