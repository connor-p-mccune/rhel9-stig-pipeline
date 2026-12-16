#!/usr/bin/env python3
"""
scripts/compare.py

WHAT THIS DOES (plain language)
Puts the scans side by side: the baseline (before any fixes), the hardened
scan (after remediate.sh and a reboot), and, once they exist, the tailored
scan (the same hardened server scored against the STIG minus the documented
exclusions), the scan after the stig_baseline role ran on that server, and the
scan of a fresh server launched from the golden image.
It prints the table and saves the same table as Markdown in
reports/comparison.md, ready to paste into the README.

The "Change" column only compares baseline to hardened, because that is the
improvement that came from actually fixing things. The tailored number is
higher because excluded rules stop being scored, not because anything else
was fixed, so it is shown on its own and never counted as an improvement.

It reads the summary.json files that scripts/scan.sh writes, so it needs no
extra packages and works on the server or on your laptop.

USAGE:  python3 scripts/compare.py      (from anywhere inside the repo)
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
REPORTS = REPO / "reports"
OUT_FILE = REPORTS / "comparison.md"

# The two scans that must exist: (folder under reports/, column title).
BEFORE = ("baseline", "Baseline")
AFTER = ("hardened", "Hardened")

# Scans that get their own column only once they exist.
OPTIONAL = [
    ("tailored", "Tailored"),
    ("role", "After role"),
    ("from-ami", "From image"),
]

# The rows of the table: (row title, how to pull the number out of summary.json).
ROWS = [
    ("Score (out of 100)", lambda s: s["score"]),
    ("CAT I fails", lambda s: s["counts"]["CAT I"]["fail"]),
    ("CAT II fails", lambda s: s["counts"]["CAT II"]["fail"]),
    ("CAT III fails", lambda s: s["counts"]["CAT III"]["fail"]),
    ("All fails", lambda s: s["totals"]["fail"]),
]


def load(label):
    path = REPORTS / label / "summary.json"
    if not path.is_file():
        print(f"ERROR: {path.relative_to(REPO)} not found.", file=sys.stderr)
        print(f"Run ./scripts/scan.sh {label} on the server first.", file=sys.stderr)
        sys.exit(1)
    return json.loads(path.read_text(encoding="utf-8"))


def load_optional(label):
    path = REPORTS / label / "summary.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def show(value):
    """Scores get two decimals; counts are whole numbers."""
    return f"{value:.2f}" if isinstance(value, float) else str(value)


def change(before, after):
    """The difference with a + or - sign. For fails, negative is good."""
    diff = after - before
    return f"{diff:+.2f}" if isinstance(diff, float) else f"{diff:+d}"


def main():
    before, after = load(BEFORE[0]), load(AFTER[0])
    extras = [(label, title, data) for label, title in OPTIONAL
              if (data := load_optional(label)) is not None]

    header = ["", BEFORE[1], AFTER[1]] + [title for _, title, _ in extras]
    header += ["Change (baseline to hardened)"]
    table = []
    for title, get in ROWS:
        row = [title, show(get(before)), show(get(after))]
        row += [show(get(data)) for _, _, data in extras]
        row += [change(get(before), get(after))]
        table.append(row)

    # ---- print it in the terminal -------------------------------------------
    widths = [max(len(row[i]) for row in [header] + table) for i in range(len(header))]
    line = "  ".join(header[i].ljust(widths[i]) if i == 0 else header[i].rjust(widths[i])
                     for i in range(len(header)))
    print(line)
    print("-" * len(line))
    for row in table:
        print("  ".join(row[i].ljust(widths[i]) if i == 0 else row[i].rjust(widths[i])
                        for i in range(len(row))))

    # Scores are only comparable if every scan used the same STIG content.
    scans = [before, after] + [data for _, _, data in extras]
    versions = {s.get("content_version") for s in scans}
    if len(versions) > 1:
        print("\nWARNING: these scans used different scap-security-guide versions "
              f"({', '.join(sorted(str(v) for v in versions))}). The rules changed "
              "between them, so the numbers aren't a fair comparison.")

    # ---- notes under the table ------------------------------------------------
    notes = [
        f"Scan content: scap-security-guide {after.get('content_version') or 'unknown'}, "
        f"DISA STIG profile. Baseline scanned {(before.get('start_time') or '')[:10]}, "
        f"hardened scanned {(after.get('start_time') or '')[:10]}. "
        "Fewer fails is better; \"notchecked\" rules are not counted as passes.",
    ]
    for label, _, data in extras:
        if label == "tailored":
            # Rules the tailoring file unselected show up as extra "notselected"
            # rules compared with the hardened scan of the same server.
            excluded = data.get("notselected_skipped", 0) - after.get("notselected_skipped", 0)
            notes.append(
                f"Tailored: the same hardened server, scanned "
                f"{(data.get('start_time') or '')[:10]} against the STIG minus "
                f"{excluded} documented exclusions (docs/exclusions-register.md). "
                "The gap between Hardened and Tailored comes from exclusions, not fixes."
            )
        elif label == "role":
            notes.append(
                f"After role: the same server after the stig_baseline Ansible role ran on it, "
                f"scanned {(data.get('start_time') or '')[:10]} with the same tailoring file."
            )
        elif label == "from-ami":
            notes.append(
                f"From image: a fresh server launched from the golden image, scanned "
                f"{(data.get('start_time') or '')[:10]}."
            )

    # ---- save it as Markdown -------------------------------------------------
    md = [
        "| " + " | ".join(header) + " |",
        "|---|" + "---:|" * (len(header) - 1),
    ]
    md += ["| " + " | ".join(row) + " |" for row in table]
    md += [""] + [note + "\n" for note in notes]
    OUT_FILE.write_text("\n".join(md).rstrip("\n") + "\n", encoding="utf-8")
    print(f"\nMarkdown table saved to {OUT_FILE.relative_to(REPO)}")


if __name__ == "__main__":
    main()
