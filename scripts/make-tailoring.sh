#!/usr/bin/env bash
# =============================================================================
# scripts/make-tailoring.sh
#
# WHAT THIS DOES (plain language)
# Builds ansible/tailoring.xml, a small file that tells the scanner "use the
# DISA STIG, but leave out these specific rules." This is how an organization
# records approved exceptions so scans report against its approved baseline.
#
# The rules come from ONE list, ansible/excluded-rules.txt. Every rule on that
# list must also have its own entry in docs/exclusions-register.md, which
# explains why it's excluded. This script refuses to build the file if any rule
# is missing from the register, so no exception can exist without a written
# reason.
#
# USAGE (as ec2-user, from the repo folder):
#   ./scripts/make-tailoring.sh
#   ./scripts/scan.sh tailored ansible/tailoring.xml
#
# The new profile is named xccdf_org.ssgproject.content_profile_stig_customized,
# which is the name scripts/scan.sh uses when it's given a tailoring file.
#
# autotailor comes from the openscap-utils package (bootstrap.sh installs it).
# It checks every rule ID against the installed STIG content, so a misspelled
# rule stops the build instead of quietly doing nothing.
# =============================================================================
set -euo pipefail

DATASTREAM=/usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml
BASE_PROFILE=xccdf_org.ssgproject.content_profile_stig
# autotailor adds the "xccdf_org.ssgproject.content_profile_" prefix itself.
NEW_PROFILE=stig_customized
TITLE="RHEL 9 STIG - Cloud Lab Tailored"

# Work from the repo's top folder no matter where this was started from.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

LIST=ansible/excluded-rules.txt
REGISTER=docs/exclusions-register.md
OUTPUT=ansible/tailoring.xml

# ---- Check that everything needed is here -----------------------------------
if ! command -v autotailor >/dev/null 2>&1; then
  echo "ERROR: autotailor not found. Run ./scripts/bootstrap.sh first (it installs openscap-utils)." >&2
  exit 1
fi
for f in "$DATASTREAM" "$LIST" "$REGISTER"; do
  if [ ! -f "$f" ]; then
    echo "ERROR: $f not found." >&2
    exit 1
  fi
done

# ---- Read the rule list -----------------------------------------------------
# Drop everything after a "#", remove spaces (and any Windows line-ending
# characters), and skip lines that end up empty.
mapfile -t RULES < <(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$LIST" | grep -v '^$' || true)

if [ "${#RULES[@]}" -eq 0 ]; then
  echo "ERROR: no rules found in $LIST." >&2
  exit 1
fi

DUPLICATES="$(printf '%s\n' "${RULES[@]}" | sort | uniq -d)"
if [ -n "$DUPLICATES" ]; then
  echo "ERROR: these rules are listed more than once in $LIST:" >&2
  echo "$DUPLICATES" >&2
  exit 1
fi

# ---- Every excluded rule needs a written reason ----------------------------
# The register gives each rule a heading line: "### <rule id>"
MISSING=()
for rule in "${RULES[@]}"; do
  if ! grep -q -E "^### ${rule}[[:space:]]*$" "$REGISTER"; then
    MISSING+=("$rule")
  fi
done
if [ "${#MISSING[@]}" -gt 0 ]; then
  echo "ERROR: these rules are in $LIST but have no entry in $REGISTER:" >&2
  printf '  %s\n' "${MISSING[@]}" >&2
  echo "Add a \"### <rule id>\" section for each one explaining why, then run this again." >&2
  exit 1
fi

# ---- Build the tailoring file -----------------------------------------------
UNSELECT_ARGS=()
for rule in "${RULES[@]}"; do
  UNSELECT_ARGS+=(--unselect "$rule")
done

echo "==> Building $OUTPUT"
echo "    base profile: $BASE_PROFILE"
echo "    excluding:    ${#RULES[@]} rule(s) from $LIST"

autotailor \
  --title "$TITLE" \
  --new-profile-id "$NEW_PROFILE" \
  "${UNSELECT_ARGS[@]}" \
  --output "$OUTPUT" \
  "$DATASTREAM" "$BASE_PROFILE"

# ---- Double-check the result -------------------------------------------------
UNSELECTED_COUNT="$(grep -o 'selected="false"' "$OUTPUT" | wc -l)"
if [ "$UNSELECTED_COUNT" -ne "${#RULES[@]}" ]; then
  echo "ERROR: expected ${#RULES[@]} excluded rules in $OUTPUT but found $UNSELECTED_COUNT." >&2
  exit 1
fi

echo
echo "==> Done. $OUTPUT excludes $UNSELECTED_COUNT rule(s). By bucket:"
for bucket in A B C D; do
  count="$(grep -c -E "^[a-z0-9_]+[[:space:]]+#[[:space:]]*${bucket}[[:space:]]" "$LIST" || true)"
  echo "    $bucket: $count"
done
echo
echo "Next: ./scripts/scan.sh tailored $OUTPUT"
