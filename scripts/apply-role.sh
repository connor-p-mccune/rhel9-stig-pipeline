#!/usr/bin/env bash
# =============================================================================
# scripts/apply-role.sh
#
# WHAT THIS DOES (plain language)
# Applies the stig_baseline Ansible role (ansible/site.yml) to this server
# TWICE, then checks that the second run changed nothing. "changed=0" on the
# second run means the role is idempotent: running it again is safe and
# leaves an already-hardened server alone. That's what lets the same role
# build the golden image and re-check servers later.
#
# WHY IT RUNS IN THE BACKGROUND
# The hardened server ends an SSH session after about 15 minutes without
# keyboard input (STIG rule logind_session_timeout), and everything started
# from that session ends with it, even with nohup. The two runs take about an
# hour, so this script hands them to systemd as a one-off background service
# (systemd-run). The service keeps going if your SSH session closes. This
# window just shows the progress.
#
# USAGE (on the server, as ec2-user, from the repo folder):
#   ./scripts/apply-role.sh            start both runs and watch them
#   ./scripts/apply-role.sh --follow   watch again (after your session closed)
#   ./scripts/apply-role.sh --summary  show the result again
# Ctrl+C only stops the watching. The runs keep going.
#
# OUTPUT (reports/role/):
#   role-run-1.log, role-run-2.log   full Ansible output of each run
#   idempotency.txt                  both recap lines, and anything that
#                                    changed or failed on the second run
# =============================================================================
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO/reports/role"
SUMMARY="$OUT_DIR/idempotency.txt"
UNIT=stig-role-apply

header() {
  echo
  echo "=================================================================="
  echo " $1"
  echo "=================================================================="
}

# -----------------------------------------------------------------------------
# Read an Ansible log: the recap line, and the tasks that changed or failed.
# -----------------------------------------------------------------------------
recap_line() {
  grep -A1 '^PLAY RECAP' "$1" 2>/dev/null | tail -n 1 | sed 's/[[:space:]]\+/ /g'
}

recap_value() {   # recap_value <log> <changed|failed|ignored|ok>  (empty if no recap)
  recap_line "$1" | grep -o "$2=[0-9]*" | cut -d= -f2 || true
}

tasks_with() {    # tasks_with <log> <changed|failed>
  # Each task's output starts with a "TASK [role : name] ****" line. A task
  # counts once, even if it reported on several loop items.
  local pattern
  if [ "$2" = changed ]; then pattern='^changed: \['; else pattern='^(fatal|failed): \['; fi
  awk -v pat="$pattern" '
    /^TASK \[/ { t = $0; sub(/^TASK \[/, "", t); sub(/\] \**$/, "", t); next }
    $0 ~ pat   { if (!(t in seen)) { seen[t] = 1; print "  - " t } }
  ' "$1" 2>/dev/null || true
}

# -----------------------------------------------------------------------------
# --run: the part systemd runs in the background. Not meant to be run by hand.
# -----------------------------------------------------------------------------
run_both() {
  mkdir -p "$OUT_DIR"
  rm -f "$OUT_DIR"/role-run-1.log "$OUT_DIR"/role-run-2.log "$SUMMARY"
  cd "$REPO/ansible"
  export ANSIBLE_CONFIG="$REPO/ansible/ansible.cfg" ANSIBLE_NOCOLOR=1 PYTHONUNBUFFERED=1

  local n
  for n in 1 2; do
    {
      echo "### Role run $n of 2, started $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
      ansible-playbook site.yml || echo "### ansible-playbook exited with code $?"
      echo "### Role run $n of 2, finished $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    } > "$OUT_DIR/role-run-$n.log" 2>&1
  done

  # Write the summary. From here on a missing value shouldn't stop the script.
  set +e
  local log1="$OUT_DIR/role-run-1.log" log2="$OUT_DIR/role-run-2.log"
  local changed2 failed_any
  changed2="$(recap_value "$log2" changed)"
  failed_any="$(grep -cE '^(fatal|failed): \[' "$log1" "$log2" | awk -F: '{s += $NF} END {print s + 0}')"
  {
    echo "stig_baseline role: idempotency check"
    echo "Finished: $(date -u '+%Y-%m-%d %H:%M UTC')"
    echo "Content:  $(rpm -q scap-security-guide)"
    echo
    echo "Run 1 recap: $(recap_line "$log1")"
    echo "Run 2 recap: $(recap_line "$log2")"
    echo
    if [ -z "$changed2" ]; then
      echo "RESULT: UNKNOWN. Run 2 has no PLAY RECAP line; it didn't finish. See role-run-2.log."
    elif [ "$changed2" -eq 0 ]; then
      echo "RESULT: PASS. The second run changed nothing (changed=0), so the role is idempotent."
    else
      echo "RESULT: NOT YET IDEMPOTENT. $changed2 task(s) changed something on the second run:"
      tasks_with "$log2" changed
    fi
    echo
    echo "Tasks that changed something on run 1 (the actual hardening work):"
    tasks_with "$log1" changed | head -n 200
    echo
    if [ "$failed_any" -gt 0 ]; then
      echo "Tasks that FAILED (and were ignored so the run could continue):"
      echo " Run 1:"; tasks_with "$log1" failed
      echo " Run 2:"; tasks_with "$log2" failed
    else
      echo "No task failed on either run."
    fi
  } > "$SUMMARY"
}

# -----------------------------------------------------------------------------
# After the runs: make sure you can still get in (same checks as
# remediate.sh). The role shouldn't change SSH or sudo on this server, but
# this proves it before you log out.
# -----------------------------------------------------------------------------
access_checks() {
  header "Login safety checks"
  if sudo -n true 2>/dev/null; then
    echo "[OK]   sudo still works for ec2-user."
  else
    echo "[WARN] sudo now asks for a password. Use the ec2-user password you set during remediation."
  fi

  if sudo sshd -t; then
    echo "[OK]   SSH configuration is valid."
  else
    echo "[STOP] The SSH configuration has an error (shown above). Don't log out or reboot."
    echo "       Paste the error into your notes and fix it from this window first."
    return 1
  fi

  local key_types any_ok=false ktype comment want w ok
  key_types="$(sudo sshd -T | awk '/^pubkeyacceptedalgorithms /{print $2}')"
  while read -r ktype _ comment; do
    [[ -z "$ktype" || "$ktype" == \#* ]] && continue
    if [ "$ktype" = "ssh-rsa" ]; then want="rsa-sha2-512 rsa-sha2-256"; else want="$ktype"; fi
    ok=false
    for w in $want; do [[ ",$key_types," == *",$w,"* ]] && ok=true; done
    if $ok; then
      echo "[OK]   SSH accepts your $ktype key (${comment:-no label})."
      any_ok=true
    fi
  done < <(tr -d '\r' < "$HOME/.ssh/authorized_keys")
  if ! $any_ok; then
    echo "[STOP] SSH won't accept any of your login keys. Don't log out or reboot."
    return 1
  fi

  # Restart SSH so any change takes effect now. Open sessions stay connected.
  sudo systemctl restart sshd
  echo "[OK]   SSH restarted. This window stays connected."
  echo
  echo "Before logging out, prove a fresh login works from a SECOND PowerShell window:"
  echo "  ssh -o ServerAliveInterval=60 -i \$env:USERPROFILE\\.ssh\\stig-lab-rsa ec2-user@<server IP>"
}

show_summary() {
  if [ ! -f "$SUMMARY" ]; then
    echo "No result yet: $SUMMARY doesn't exist."
    echo "If the runs aren't going (./scripts/apply-role.sh --follow says so), see:"
    echo "  journalctl -u $UNIT --no-pager | tail -n 50"
    return 1
  fi
  header "Result"
  cat "$SUMMARY"
  access_checks || true
  echo
  echo "Next: ./scripts/scan.sh role ansible/tailoring.xml"
}

# -----------------------------------------------------------------------------
# Watch the background runs until they finish.
# -----------------------------------------------------------------------------
follow() {
  local lines="${1:-20}" pid   # lines: how much of the log to show first ("+1" = all)
  if ! systemctl is-active --quiet "$UNIT"; then
    echo "The role runs aren't going right now."
    show_summary
    return
  fi
  pid="$(systemctl show -p MainPID --value "$UNIT")"
  header "Watching the role runs (Ctrl+C stops watching; the runs keep going)"
  echo "Started: $(systemctl show -p ActiveEnterTimestamp --value "$UNIT")"
  echo "Each run takes about 20-40 minutes. If your SSH session closes, log back in and run:"
  echo "  cd ~/rhel9-stig-pipeline && ./scripts/apply-role.sh --follow"
  echo
  tail -n "$lines" -F --pid="$pid" "$OUT_DIR/role-run-1.log" "$OUT_DIR/role-run-2.log" 2>/dev/null || true
  # The service has ended. Give the summary file a moment, then show it.
  sleep 2
  show_summary
}

# -----------------------------------------------------------------------------
# Start: check prerequisites, then hand the runs to systemd.
# -----------------------------------------------------------------------------
start() {
  if [ "$(id -u)" -eq 0 ]; then
    echo "ERROR: run this as ec2-user, not root (no sudo in front)." >&2
    exit 1
  fi
  if systemctl is-active --quiet "$UNIT"; then
    echo "The role runs are already going. Watching them instead."
    follow 20
    return
  fi
  if ! sudo -n true 2>/dev/null; then
    echo "ERROR: ec2-user can't use sudo without a password, which the role needs." >&2
    exit 1
  fi

  header "Installing the Ansible collections the role needs"
  ansible-galaxy collection install -r "$REPO/ansible/requirements.yml"

  header "Checking the role before running it"
  (cd "$REPO/ansible" && ANSIBLE_CONFIG="$REPO/ansible/ansible.cfg" ansible-playbook site.yml --syntax-check)

  mkdir -p "$OUT_DIR"
  rm -f "$OUT_DIR"/role-run-1.log "$OUT_DIR"/role-run-2.log "$SUMMARY"

  header "Starting both runs in the background"
  # --uid/--gid: run as ec2-user, exactly like running it by hand (the role's
  #              tasks use sudo through "become: true").
  # --collect:   clean up the one-off service when it ends, even on failure.
  # /bin/bash ...: the script lives in a home folder, which SELinux doesn't let
  #              services execute directly, so bash runs it instead.
  sudo systemd-run --unit="$UNIT" --collect \
    --uid="$(id -un)" --gid="$(id -gn)" \
    --working-directory="$REPO" \
    --setenv=HOME="$HOME" \
    --setenv=LANG="${LANG:-C.UTF-8}" \
    --setenv=PATH="/usr/local/bin:/usr/bin:/usr/local/sbin:/usr/sbin" \
    /bin/bash "$REPO/scripts/apply-role.sh" --run
  sleep 3
  follow +1
}

case "${1:-}" in
  "")        start ;;
  --follow)  follow 20 ;;
  --summary) show_summary ;;
  --run)     run_both ;;
  *)         echo "Usage: $0 [--follow | --summary]" >&2; exit 2 ;;
esac
