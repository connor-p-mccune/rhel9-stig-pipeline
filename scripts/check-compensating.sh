#!/usr/bin/env bash
# =============================================================================
# scripts/check-compensating.sh
#
# WHAT THIS DOES (plain language)
# docs/exclusions-register.md claims that other safeguards reduce the risk of
# each rule left out of the STIG (for example "SSH accepts keys only"). This
# script records the actual settings those claims depend on, so the register
# points at evidence instead of asking to be believed.
#
# It only READS settings. It changes nothing.
#
# USAGE (as ec2-user, from the repo folder, after the tailored scan):
#   ./scripts/check-compensating.sh
#
# OUTPUT
#   reports/tailored/compensating-controls.txt   (also printed on screen)
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 1

OUT_DIR=reports/tailored
OUT_FILE="$OUT_DIR/compensating-controls.txt"
mkdir -p "$OUT_DIR"

# Print a heading, then run the command. A failed check is written down
# instead of stopping the script, because a missing setting is itself a finding.
check() {
  local title="$1"
  shift
  echo
  echo "== $title"
  echo "\$ $*"
  bash -c "$*" 2>&1 || echo "(command exited with code $?)"
}

{
  echo "Compensating control evidence"
  echo "Collected: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "Kernel:    $(uname -r)"
  echo "See docs/exclusions-register.md for what each check supports."

  check "STIG content and scanner versions" \
    "rpm -q scap-security-guide openscap-scanner"

  check "SSH settings the server is actually using (key-only login, no root login)" \
    "sudo sshd -T | grep -E '^(passwordauthentication|pubkeyauthentication|permitrootlogin|permitemptypasswords|clientaliveinterval) '"

  check "System-wide crypto policy (supports sysctl_crypto_fips_enabled)" \
    "update-crypto-policies --show"

  check "Kernel FIPS mode (1 = on; expected 0, see sysctl_crypto_fips_enabled)" \
    "cat /proc/sys/crypto/fips_enabled"

  check "SELinux mode and policy" \
    "sestatus | grep -E '^(SELinux status|Loaded policy name|Current mode)'"

  check "SELinux user of the admin session (see selinux_context_elevation_for_sudo)" \
    "id -Z"

  check "Filesystems (one root filesystem, no separate partitions)" \
    "df -hT -x tmpfs -x devtmpfs"

  check "auditd disk space settings (supports partition_for_var_log_audit)" \
    "sudo grep -E '^[[:space:]]*(space_left|space_left_action|admin_space_left|admin_space_left_action|disk_full_action|disk_error_action)[[:space:]]*=' /etc/audit/auditd.conf"

  check "Audit rules that watch sudo and sudoers (supports sudo_remove_nopasswd)" \
    "sudo auditctl -l | grep -E 'sudo'"

  check "Accounts with a login shell (supports accounts_authorized_local_users)" \
    "awk -F: '\$7 !~ /(nologin|false|sync|shutdown|halt)\$/ {print \$1, \"uid=\" \$3, \"shell=\" \$7}' /etc/passwd"

  check "ec2-user groups" \
    "id ec2-user"

  check "ec2-user sudo rule (the NOPASSWD exception itself)" \
    "sudo grep -rh '^ec2-user' /etc/sudoers /etc/sudoers.d/"

  check "fapolicyd (installed, deliberately not running)" \
    "rpm -q fapolicyd; systemctl is-enabled fapolicyd; systemctl is-active fapolicyd"

  check "User namespaces (see sysctl_user_max_user_namespaces_no_remediation)" \
    "sysctl user.max_user_namespaces"

  check "DNS resolvers (see network_configure_name_resolution)" \
    "grep '^nameserver' /etc/resolv.conf"

  check "Remote log destination (rsyslog_remote_loghost passes on paper only)" \
    "sudo grep -E '^[*][.][*]' /etc/rsyslog.conf"

  check "AIDE file integrity checker" \
    "rpm -q aide"
} | tee "$OUT_FILE"

echo
echo "Saved to $OUT_FILE"
