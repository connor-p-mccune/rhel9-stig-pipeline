#!/usr/bin/env bash
# =============================================================================
# scripts/lint.sh
#
# WHAT THIS DOES (plain language)
# Runs ansible-lint, a checker that reads Ansible code and flags mistakes and
# risky patterns (deprecated syntax, tasks that can't be re-run safely,
# missing names, and so on), over everything in ansible/.
#
# It installs ansible-lint into its own Python environment at ~/.venv-lint,
# using the exact versions in scripts/lint-requirements.txt, so it never
# touches the Ansible the server itself uses. The first run takes a minute or
# two to install; later runs reuse it.
#
# The role's generated task files are exempt from a listed set of style
# rules (see .ansible-lint and .ansible-lint-ignore). Those exempt findings
# are counted but not printed; everything else is printed, and any failure
# makes this script fail.
#
# USAGE (on the server, as ec2-user, from the repo folder):
#   ./scripts/lint.sh
#
# OUTPUT: reports/role/lint.txt (versions, the result, and any findings shown)
# =============================================================================
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO" || exit 1
VENV="$HOME/.venv-lint"
REQS="$REPO/scripts/lint-requirements.txt"
OUT_DIR="$REPO/reports/role"
OUT_FILE="$OUT_DIR/lint.txt"
STAMP="$VENV/.installed-from"

# ---- Build (or rebuild) the lint environment if the pinned versions changed --
if [ ! -x "$VENV/bin/ansible-lint" ] || ! cmp -s "$REQS" "$STAMP"; then
  echo "==> Installing ansible-lint into $VENV (first run only)"
  rm -rf "$VENV"
  python3 -m venv "$VENV" || exit 1
  "$VENV/bin/python" -m pip install --quiet --upgrade pip || exit 1
  "$VENV/bin/python" -m pip install --quiet -r "$REQS" || exit 1
  cp "$REQS" "$STAMP"
fi
export PATH="$VENV/bin:$PATH"

# ---- Run it -------------------------------------------------------------------
# --offline: use the collections already installed (apply-role.sh installs
# them) instead of downloading them again.
echo "==> Running $(ansible-lint --version 2>/dev/null | head -n 1)"
FINDINGS="$(mktemp)"
RESULT="$(mktemp)"
ansible-lint --offline --nocolor -f pep8 ansible/ > "$FINDINGS" 2> "$RESULT"
rc=$?

# Findings in generated files that .ansible-lint-ignore exempts (style only).
GENERATED='^ansible/roles/stig_baseline/(defaults/main|tasks/(packages|cat1|cat2|cat3|unrated))\.yml:.*\(warning\)$'
exempt_count="$(grep -cE "$GENERATED" "$FINDINGS")"
shown="$(grep -vE "$GENERATED" "$FINDINGS")"

mkdir -p "$OUT_DIR"
{
  echo "ansible-lint result for ansible/"
  echo "Checked: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "Version: $(ansible-lint --version 2>/dev/null | head -n 1)"
  echo
  grep -E '^(Passed|Failed):' "$RESULT"
  echo
  echo "Exempt style findings in generated role files (not shown): $exempt_count"
  echo "Other findings:"
  if [ -n "$shown" ]; then echo "$shown"; else echo "  none"; fi
} | tee "$OUT_FILE"

rm -f "$FINDINGS" "$RESULT"
echo
if [ "$rc" -eq 0 ]; then
  echo "Lint passed. Saved to reports/role/lint.txt"
else
  echo "Lint FAILED (exit code $rc). The findings above need fixing. Saved to reports/role/lint.txt"
fi
exit "$rc"
