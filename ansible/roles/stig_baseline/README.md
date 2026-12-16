# stig_baseline

Applies the DISA STIG for Red Hat Enterprise Linux 9 (V2R10, from scap-security-guide 0.1.83) to the machine Ansible runs on, minus the rules documented in [`docs/exclusions-register.md`](../../../docs/exclusions-register.md).

## How it's built

Most of this role is **generated**, not hand-written. `scripts/build-role.py` takes the playbook OpenSCAP generates for the whole STIG profile (`ansible/remediate-full.yml`), drops every task for a rule in `ansible/excluded-rules.txt`, and splits the rest into files. Each task is copied exactly as generated, with its rule ID and severity tags, so every change the role makes traces back to a STIG rule.

| File | What's in it | Made by |
|---|---|---|
| `tasks/main.yml` | The order the files run in, and their tags | Hand |
| `tasks/packages.yml` | Every `package_..._installed` rule, run first | Generated |
| `tasks/cat1.yml` | CAT I (high severity) rules | Generated |
| `tasks/cat2.yml` | CAT II (medium severity) rules | Generated |
| `tasks/cat3.yml` | CAT III (low severity) rules | Generated |
| `tasks/unrated.yml` | The 4 rules the STIG content gives no severity | Generated |
| `tasks/local.yml` | Fixes for rules whose STIG content has no Ansible fix (`use_pam_wheel_for_su`) | Hand |
| `defaults/main.yml` | The STIG's settings (password length, timeouts, audit settings, banner text) | Generated |
| `meta/main.yml`, `handlers/main.yml` | Role information; no handlers are used | Hand |

**Why packages go first:** many STIG tasks only run "when package X is installed". Split by severity alone, a CAT I task that configures libreswan would run before the CAT II task that installs it, and on a fresh server it would quietly be skipped.

**When the STIG content updates:** regenerate `ansible/remediate-full.yml`, run `python3 scripts/build-role.py`, and review the diff. The same inputs always give byte-identical output.

## Running it

From the repo, on the server, as `ec2-user`:

```bash
./scripts/apply-role.sh    # runs the role twice and checks the 2nd run changed nothing
./scripts/lint.sh          # ansible-lint
```

To run only part of it (from `ansible/`, so `ansible.cfg` is used):

```bash
ansible-playbook site.yml --tags cat1                  # CAT I only
ansible-playbook site.yml --tags high_severity         # CAT I, including CAT I package rules
ansible-playbook site.yml --tags sshd_set_idle_timeout # one rule
ansible-playbook site.yml --skip-tags cat3             # everything but CAT III
```

## Requirements

- RHEL 9 with ansible-core 2.14 or later
- The collections in `ansible/requirements.yml` (`ansible.posix` 1.6.2, `community.general` 9.5.13)
- Run as root (`become: true` in `ansible/site.yml`)
