#!/usr/bin/env python3
"""
scripts/build-role.py

WHAT THIS DOES (plain language)
Builds the stig_baseline Ansible role's task files from the playbook that
OpenSCAP generated for the whole STIG profile (ansible/remediate-full.yml).
That playbook is one 70,000-line list of about 2,000 tasks. This script:

  1. Copies the playbook's settings (its "vars") into the role's defaults.
  2. Drops every task that belongs to a rule listed in
     ansible/excluded-rules.txt (the same list the tailoring file uses).
  3. Puts the tasks of every "package_..._installed" rule first, in
     tasks/packages.yml. Many STIG tasks only run "when package X is
     installed". Splitting by severity alone would run some of them before the
     package they need exists (for example, a CAT I rule configures libreswan,
     but a CAT II rule installs it), so on a fresh server they would quietly
     be skipped.
  4. Splits everything else by severity, keeping the original order:
     tasks/cat1.yml (high), cat2.yml (medium), cat3.yml (low), and
     unrated.yml for the few rules the STIG content gives no severity.

Each task is copied exactly as generated: same name, same tags (so
--tags / --skip-tags with a rule ID still work), same formatting.

The hand-written role files (tasks/main.yml, tasks/local.yml, meta, handlers)
are never touched.

WHEN TO RUN IT
Whenever the STIG content changes (a new scap-security-guide version): run
./scripts/remediate.sh's generate step to refresh ansible/remediate-full.yml,
then run this script, then review the git diff. Running it on unchanged
inputs produces the same files, byte for byte.

USAGE (on the server, or anywhere with Python 3 and PyYAML):
  python3 scripts/build-role.py
"""
import re
import sys
from collections import Counter, OrderedDict
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
SOURCE = REPO / "ansible" / "remediate-full.yml"
EXCLUDED = REPO / "ansible" / "excluded-rules.txt"
ROLE = REPO / "ansible" / "roles" / "stig_baseline"

# Output file for each severity tag the generated tasks carry.
SEVERITY_FILES = OrderedDict([
    ("high_severity", ("cat1.yml", "CAT I (high severity)")),
    ("medium_severity", ("cat2.yml", "CAT II (medium severity)")),
    ("low_severity", ("cat3.yml", "CAT III (low severity)")),
    ("unknown_severity", ("unrated.yml", "rules the STIG content gives no severity")),
])
PACKAGES_FILE = ("packages.yml", "packages the STIG requires (all severities), installed first")
PACKAGE_RULE = re.compile(r"^package_.+_installed$")

# Tags that describe a task but aren't its rule ID.
NOT_A_RULE_ID = re.compile(
    r"^(CCE-|CJIS-|DISA-STIG-|NIST-|PCI-DSS|HIPAA-|OSPP-|ANSSI-|BSI-|ISM-|CIS-)"
    r"|_(severity|strategy|complexity|disruption)$"
    r"|^(no_)?reboot_(needed|required)$"
    r"|^special_"
)


def fail(message):
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def read_excluded():
    if not EXCLUDED.is_file():
        fail(f"{EXCLUDED.relative_to(REPO)} not found.")
    rules = []
    for line in EXCLUDED.read_text(encoding="utf-8").splitlines():
        rule = line.split("#", 1)[0].strip()
        if rule:
            rules.append(rule)
    return rules


def split_playbook(lines):
    """Return (header_lines, vars_lines, task_chunks) from the generated playbook."""
    try:
        vars_at = lines.index("  vars:\n")
        tasks_at = lines.index("  tasks:\n")
    except ValueError:
        fail(f"{SOURCE.name} doesn't look like an OpenSCAP-generated playbook "
             "(no 'vars:' / 'tasks:' section).")
    starts = [i for i in range(tasks_at + 1, len(lines)) if lines[i].startswith("    - ")]
    if not starts:
        fail(f"no tasks found in {SOURCE.name}.")
    if any(line.strip() for line in lines[tasks_at + 1:starts[0]]):
        fail(f"unexpected text between 'tasks:' and the first task in {SOURCE.name}.")
    chunks = []
    for start, end in zip(starts, starts[1:] + [len(lines)]):
        chunk = lines[start:end]
        for line in chunk:
            if line.strip() and not line.startswith("    "):
                fail(f"unexpected indentation near line {start + 1} of {SOURCE.name}.")
        chunks.append(chunk)
    return lines[:vars_at], lines[vars_at + 1:tasks_at], chunks


def dedent(chunk, spaces):
    """Remove the playbook's indentation and trailing blank lines from a block."""
    out = [line[spaces:] if line.strip() else "\n" for line in chunk]
    while out and not out[-1].strip():
        out.pop()
    return out


def describe_task(chunk, number):
    """Find the rule ID and severity tags of one task."""
    try:
        task = yaml.safe_load("".join(chunk))[0]
    except yaml.YAMLError as err:
        fail(f"task {number} in {SOURCE.name} isn't valid YAML: {err}")
    tags = task.get("tags") or []
    rule_ids = sorted({t for t in tags if not NOT_A_RULE_ID.search(t)})
    severities = sorted({t for t in tags if t.endswith("_severity")})
    if len(rule_ids) != 1 or len(severities) != 1 or severities[0] not in SEVERITY_FILES:
        fail(f"task {number} ('{task.get('name')}') has rule tags {rule_ids} and "
             f"severity tags {severities}; expected exactly one of each.")
    return rule_ids[0], severities[0]


def write_file(path, text):
    """Write with Linux line endings on any system (works on Python 3.9)."""
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def content_version(header_lines):
    text = "".join(header_lines)
    ssg = re.search(r"Benchmark Version:\s*(\S+)", text)
    stig = re.search(r"\b(V\d+R\d+)\b", text)
    return (ssg.group(1) if ssg else "unknown"), (stig.group(1) if stig else "unknown")


def file_header(what, ssg_version, stig_version, task_count, rule_count):
    return (
        "# GENERATED FILE. Do not edit by hand.\n"
        "# Built by scripts/build-role.py from ansible/remediate-full.yml\n"
        f"# (scap-security-guide {ssg_version}, DISA STIG for RHEL 9 {stig_version}),\n"
        "# minus the rules in ansible/excluded-rules.txt. To change it, change\n"
        "# those inputs and run the script again.\n"
        f"# Contents: {what}. {task_count} tasks for {rule_count} rules.\n"
        "---\n"
    )


def main():
    if not SOURCE.is_file():
        fail(f"{SOURCE.relative_to(REPO)} not found. Generate it with ./scripts/remediate.sh first.")
    lines = SOURCE.read_text(encoding="utf-8").splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    header, var_lines, chunks = split_playbook(lines)
    ssg_version, stig_version = content_version(header)
    excluded = read_excluded()

    outputs = OrderedDict([(PACKAGES_FILE[0], [])] + [(f, []) for f, _ in SEVERITY_FILES.values()])
    rules_per_file = {name: OrderedDict() for name in outputs}
    dropped = Counter()
    all_rules = set()

    for number, chunk in enumerate(chunks, start=1):
        rule_id, severity = describe_task(chunk, number)
        all_rules.add(rule_id)
        if rule_id in excluded:
            dropped[rule_id] += 1
            continue
        target = PACKAGES_FILE[0] if PACKAGE_RULE.match(rule_id) else SEVERITY_FILES[severity][0]
        outputs[target].append(dedent(chunk, 4))
        rules_per_file[target][rule_id] = True

    # ---- write the files -------------------------------------------------------
    (ROLE / "tasks").mkdir(parents=True, exist_ok=True)
    (ROLE / "defaults").mkdir(parents=True, exist_ok=True)

    descriptions = {PACKAGES_FILE[0]: PACKAGES_FILE[1]}
    descriptions.update({f: d for f, d in SEVERITY_FILES.values()})
    for name, tasks in outputs.items():
        body = "\n".join("".join(task) for task in tasks)
        text = file_header(descriptions[name], ssg_version, stig_version,
                           len(tasks), len(rules_per_file[name])) + body
        write_file(ROLE / "tasks" / name, text)

    defaults = (
        "# GENERATED FILE. Do not edit by hand.\n"
        "# Built by scripts/build-role.py from the \"vars\" section of\n"
        f"# ansible/remediate-full.yml (scap-security-guide {ssg_version}, DISA STIG {stig_version}).\n"
        "# These are the values the STIG content uses (password length, timeouts,\n"
        "# audit settings, banner text, and so on). They are defaults, the\n"
        "# lowest-priority variables, so an organization can override any of them\n"
        "# without editing the role.\n"
        "---\n"
        + "".join(dedent(var_lines, 4)) + "\n"
    )
    write_file(ROLE / "defaults" / "main.yml", defaults)

    # ---- report -----------------------------------------------------------------
    print(f"Source: {SOURCE.relative_to(REPO)} "
          f"(scap-security-guide {ssg_version}, DISA STIG {stig_version})")
    print(f"        {len(chunks)} tasks for {len(all_rules)} rules")
    print()
    print(f"Excluded rules ({len(excluded)}, from {EXCLUDED.relative_to(REPO)}):")
    for rule in excluded:
        if dropped[rule]:
            print(f"  {rule:48s} {dropped[rule]} task(s) dropped")
        else:
            print(f"  {rule:48s} no tasks (the STIG content has no automatic fix)")
    print()
    print(f"Wrote {ROLE.relative_to(REPO)}/:")
    print(f"  defaults/main.yml       {len([l for l in var_lines if l.strip()])} settings")
    for name, tasks in outputs.items():
        print(f"  tasks/{name:16s}  {len(tasks):4d} tasks for {len(rules_per_file[name]):3d} rules")


if __name__ == "__main__":
    main()
