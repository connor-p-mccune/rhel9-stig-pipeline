# Exclusions Register: RHEL 9 DISA STIG

This is the written record of every STIG rule this project deliberately does not apply, why, what reduces the risk instead, and how a real deployment would close it.

- **Content:** scap-security-guide 0.1.83 (DISA STIG for RHEL 9, V2R10), profile `xccdf_org.ssgproject.content_profile_stig`
- **System:** single-purpose lab server on AWS, built from Red Hat's RHEL 9.8 image (`RHEL-9.8.0_HVM-20260908-x86_64-0-Hourly2-GP3`), no applications or data on it
- **Based on:** `reports/hardened/results.xml` (23 rules still failing after remediation)
- **Last reviewed:** 2026-12-14. Review again whenever the STIG content version changes.
- **Risk accepted by:** the system owner. In a real organization this decision belongs to the Authorizing Official.

## How this register is enforced

1. `ansible/excluded-rules.txt` is the one list of excluded rules, with a bucket letter for each.
2. `scripts/make-tailoring.sh` reads that list and builds `ansible/tailoring.xml` with `autotailor`. It refuses to build if any rule on the list has no entry in this file.
3. `./scripts/scan.sh tailored ansible/tailoring.xml` scores the same hardened server against the STIG minus these exclusions. That's the "tailored" number in `reports/comparison.md`.
4. `scripts/check-compensating.sh` records the settings that the compensating controls below depend on, in `reports/tailored/compensating-controls.txt`.

Excluding a rule does not make it pass. The scanner stops scoring it, and this file explains why. The baseline, hardened, and tailored numbers are all reported so nobody has to take the tailored score on faith.

## Summary

| Bucket | Meaning | Count | Rules |
|---|---|---:|---|
| A | Cannot be fixed after installation | 7 | `sysctl_crypto_fips_enabled`, `partition_for_home`, `partition_for_tmp`, `partition_for_var`, `partition_for_var_log`, `partition_for_var_log_audit`, `partition_for_var_tmp` |
| B | Breaks this environment | 5 | `sudo_remove_nopasswd`, `service_fapolicyd_enabled`, `fapolicy_default_deny`, `selinux_context_elevation_for_sudo`, `sysctl_user_max_user_namespaces_no_remediation` |
| C | Needs infrastructure this lab doesn't have | 5 | `grub2_password`, `grub2_admin_username`, `accounts_authorized_local_users`, `network_configure_name_resolution`, `sssd_enable_certmap` |
| D | Not applicable | 0 | None. The scanner already marks 38 rules "notapplicable" on its own (software that isn't installed, hardware a cloud server doesn't have) and leaves them out of the score, so they need no exception. |
| **Total** | | **17** | 3 CAT I, 9 CAT II, 5 CAT III |

The other 6 failing rules are **open findings**, not exceptions. They can be fixed and will be (see [Open findings](#open-findings-not-exceptions)).

---

## Bucket A: cannot be fixed after installation

### sysctl_crypto_fips_enabled

- **Severity:** CAT I
- **STIG ID:** RHEL-09-671010 (V-258230)
- **Bucket:** A
- **What the rule wants:** The kernel running in FIPS mode, so only FIPS 140-validated cryptography is used.
- **Why it's not applied here:** On RHEL 9, FIPS mode has to be on from the moment of installation (the installer booted with `fips=1`) so that every key is generated with approved algorithms. Red Hat doesn't support switching an installed system to FIPS mode, and the STIG content has no automatic fix. It calls a failure on an installed system a permanent finding. This server comes from Red Hat's standard AWS image, which isn't installed in FIPS mode.
- **Compensating control:** The system-wide crypto policy is `FIPS` (`configure_crypto_policy` passes; recorded in `reports/tailored/compensating-controls.txt`), so OpenSSL, SSH, and the other system libraries only allow FIPS-approved algorithms and key sizes. SSH ciphers and MACs follow that policy (`harden_sshd_ciphers_openssh_conf_crypto_policy` passes), and AIDE uses FIPS-approved hashes (`aide_use_fips_hashes` passes). What's still missing is the crypto modules running in their validated mode, with self-tests and the kernel refusing anything unapproved.
- **Correct fix in a real deployment:** Build the image from an installation booted with `fips=1`, for example with Red Hat Image Builder (FIPS enabled in the blueprint) or a Kickstart install, then run this pipeline on top of it.
- **Accepted risk:** Medium. Algorithms are already restricted, but any system handling controlled unclassified information must use validated modules. That's acceptable here only because the lab holds no data.

### About the six partition rules

The STIG wants several directories on their own partitions, so that one of them filling up can't fill the whole disk, and so each can be mounted with restrictions such as `nodev`, `nosuid`, and `noexec`. Red Hat's AWS image puts everything on a single root filesystem. The disk layout is decided when the image is created, and moving a directory onto a new partition means repartitioning the disk the running system lives on. The STIG content only offers install-time fixes for these rules (a Kickstart snippet and an Image Builder blueprint), with no fix for a running system.

There's a hidden cost: the mount-option rules for these paths (for example `mount_option_tmp_nodev`) come back "notapplicable" because there's no separate mount to check. Those protections are lost too, not just the partition itself.

The correct fix for all six is the same: define the partitions (or LVM volumes) at install time with Kickstart `logvol` lines or Image Builder `[[customizations.filesystem]]` entries, so every image starts with the right layout.

### partition_for_home

- **Severity:** CAT III
- **STIG ID:** RHEL-09-231010 (V-257843)
- **Bucket:** A
- **What the rule wants:** `/home` on its own partition.
- **Why it's not applied here:** Can't repartition the running disk (see above).
- **Compensating control:** The only account with a home directory is `ec2-user`, used only for administration. No user data is stored here.
- **Correct fix in a real deployment:** Install-time partitioning (see above).
- **Accepted risk:** Low. There are no regular users to fill `/home` or store files there.

### partition_for_tmp

- **Severity:** CAT III
- **STIG ID:** RHEL-09-231015 (V-257844)
- **Bucket:** A
- **What the rule wants:** `/tmp` on its own partition, so it can be mounted `noexec` and anything dropped there can't be run.
- **Why it's not applied here:** Can't repartition the running disk (see above).
- **Compensating control:** SELinux is enforcing with the targeted policy (`selinux_state`, `selinux_policytype` pass), which confines system services. The only login is the administrator, over key-only SSH from one IP address.
- **Correct fix in a real deployment:** Install-time partitioning. For `/tmp` specifically, mounting it as `tmpfs` with systemd's `tmp.mount` is also possible after install. It wasn't tested here.
- **Accepted risk:** Low. No service on this server accepts uploads that could land in `/tmp`.

### partition_for_var

- **Severity:** CAT III
- **STIG ID:** RHEL-09-231020 (V-257845)
- **Bucket:** A
- **What the rule wants:** `/var` on its own partition, so logs, caches, and package data can't fill the root filesystem.
- **Why it's not applied here:** Can't repartition the running disk (see above).
- **Compensating control:** The server runs no applications that write to `/var` heavily, and its 20 GB disk was sized with room to spare.
- **Correct fix in a real deployment:** Install-time partitioning (see above).
- **Accepted risk:** Low. Growth in `/var` is small and predictable on this server.

### partition_for_var_log

- **Severity:** CAT III
- **STIG ID:** RHEL-09-231025 (V-257846)
- **Bucket:** A
- **What the rule wants:** `/var/log` on its own partition, so logs can't fill the root filesystem.
- **Why it's not applied here:** Can't repartition the running disk (see above).
- **Compensating control:** No applications write logs here, and the 20 GB disk was sized with room for logs.
- **Correct fix in a real deployment:** Install-time partitioning (see above).
- **Accepted risk:** Low. Log volume on this server is small.

### partition_for_var_log_audit

- **Severity:** CAT III
- **STIG ID:** RHEL-09-231030 (V-257847)
- **Bucket:** A
- **What the rule wants:** `/var/log/audit` on its own partition, so nothing else can fill the space audit logs need, and auditd can track that space accurately.
- **Why it's not applied here:** Can't repartition the running disk (see above).
- **Compensating control:** auditd is set to warn when space runs low and to take action when the disk is nearly full, full, or failing (`auditd_data_retention_space_left_action`, `auditd_data_retention_admin_space_left_action`, `auditd_data_disk_full_action_stig`, and `auditd_data_disk_error_action_stig` all pass). The actual settings are recorded in `reports/tailored/compensating-controls.txt`.
- **Correct fix in a real deployment:** Install-time partitioning. On AWS, a second EBS volume mounted at `/var/log/audit` is a common way to do this.
- **Accepted risk:** Medium. The audit trail is the evidence everything else relies on, and a shared disk means something unrelated could fill it.

### partition_for_var_tmp

- **Severity:** CAT II
- **STIG ID:** RHEL-09-231035 (V-257848)
- **Bucket:** A
- **What the rule wants:** `/var/tmp` on its own partition. It's world-writable like `/tmp`, but its files survive reboots.
- **Why it's not applied here:** Can't repartition the running disk (see above).
- **Compensating control:** Same as `partition_for_tmp`: SELinux enforcing, and only the administrator can log in.
- **Correct fix in a real deployment:** Install-time partitioning (see above).
- **Accepted risk:** Low. No service on this server writes untrusted files to `/var/tmp`.

---

## Bucket B: breaks this environment

### sudo_remove_nopasswd

- **Severity:** CAT II
- **STIG ID:** RHEL-09-611085 (V-258106)
- **Bucket:** B
- **What the rule wants:** Every use of `sudo` asks for the user's password (no `NOPASSWD` entries in sudoers).
- **Why it's not applied here:** Red Hat's AWS image is built for key-only login. `ec2-user` logs in with an SSH key, has no password by default, and gets passwordless sudo from cloud-init as its only way to become root. Removing `NOPASSWD` makes sudo ask for a password the account was never meant to have, and every server launched from the golden image would start with no working way to root. (A password was set on `ec2-user` on the test server only, as a recovery path during remediation.)
- **Compensating control:** SSH accepts keys only (`PasswordAuthentication no`) and only from one IP address, enforced by the AWS security group. Root can't log in over SSH (`sshd_disable_root_login` passes). Every use of sudo and every change to sudoers is audited (`audit_rules_privileged_commands_sudo`, `audit_rules_sudoers`, `audit_rules_sudoers_d` pass). Idle sessions end after 10 minutes (`accounts_tmout` passes).
- **Correct fix in a real deployment:** Named administrator accounts with real passwords, or centrally managed identities through Red Hat IdM or Active Directory, with sudo granted to an admin group that must re-enter a password. Disable `ec2-user` after first boot and use a managed break-glass path such as AWS Systems Manager Session Manager.
- **Accepted risk:** Medium. Anyone holding the private key who connects from the allowed IP becomes root with no second check.

### service_fapolicyd_enabled

- **Severity:** CAT II
- **STIG ID:** RHEL-09-433015 (V-258090)
- **Bucket:** B
- **What the rule wants:** fapolicyd running, so only trusted programs are allowed to run (application allow-listing).
- **Why it's not applied here:** With its default deny rule (next entry), fapolicyd blocks Python files that didn't come from an installed RPM package. That includes Ansible's add-on collections in `~/.ansible` and this project's own `parse_results.py` and `compare.py`. Turning it on would break the remediation run partway through and every scan after it. The package is installed (`package_fapolicyd_installed` passes) but not running.
- **Compensating control:** SELinux is enforcing with the targeted policy and confines system services. AIDE is installed with a baseline database and watches system files for changes (`aide_build_database`, `aide_check_audit_tools` pass). The only login is the administrator, from one IP.
- **Correct fix in a real deployment:** Build the allow list first. Add the Ansible collections and project scripts to fapolicyd's trust database (`fapolicyd-cli --file add`) or package them as RPMs, run fapolicyd in permissive mode to see what it would block, then enable it as the last step of the image build.
- **Accepted risk:** Medium. Without allow-listing, any program a logged-in user places on the server can run.

### fapolicy_default_deny

- **Severity:** CAT II
- **STIG ID:** RHEL-09-433016 (V-270180)
- **Bucket:** B
- **What the rule wants:** fapolicyd's policy set to deny everything except what's explicitly allowed.
- **Why it's not applied here:** The default deny is the part that blocks the hardening tools (see `service_fapolicyd_enabled`). Turning it on without an allow list breaks the pipeline itself.
- **Compensating control:** Same as `service_fapolicyd_enabled`.
- **Correct fix in a real deployment:** Same as `service_fapolicyd_enabled`: build and test the allow list, then enable the deny-all policy last.
- **Accepted risk:** Medium. Same as `service_fapolicyd_enabled`.

### selinux_context_elevation_for_sudo

- **Severity:** CAT II
- **STIG ID:** RHEL-09-431016 (V-272496)
- **Bucket:** B
- **What the rule wants:** When an administrator uses sudo, SELinux switches them into its administrator role (`sysadm_r` / `sysadm_t`) instead of leaving them unconfined.
- **Why it's not applied here:** That only works if the admin account is mapped to a confined SELinux user, such as `staff_u`, that's allowed to take that role. `ec2-user` runs as `unconfined_u`. Adding the sudo rule without remapping the account makes sudo fail with an invalid SELinux context, and remapping the only admin account on a remote server with no console risks losing root access. The STIG content has no automatic fix.
- **Compensating control:** SELinux is still enforcing and confines every system service. Every use of sudo is audited.
- **Correct fix in a real deployment:** Create named admin accounts mapped to `staff_u` (`semanage login`), add the sudo rule with `TYPE=sysadm_t ROLE=sysadm_r` for the admin group, and test it on a throwaway server before building it into the image.
- **Accepted risk:** Low. Admin sessions run unconfined, which is RHEL's default behavior.

### sysctl_user_max_user_namespaces_no_remediation

- **Severity:** CAT II
- **STIG ID:** RHEL-09-213105 (V-257816)
- **Bucket:** B
- **What the rule wants:** User namespaces turned off (`user.max_user_namespaces = 0`).
- **Why it's not applied here:** Rootless containers (Podman) and some application sandboxes depend on user namespaces. The STIG content ships this rule without a fix on purpose and notes that container hosts are expected to leave namespaces on. The golden image is meant to be a starting point for future workloads, so this is a decision for each workload, not something to build into the base image.
- **Compensating control:** The only local account is the administrator. There are no untrusted local users who could use namespaces to reach kernel bugs.
- **Correct fix in a real deployment:** Set `user.max_user_namespaces = 0` in `/etc/sysctl.d/` on every server that won't run containers, as part of that workload's configuration. Container hosts keep namespaces on, and that's documented for those systems.
- **Accepted risk:** Low. The main risk is a local user using namespaces to reach kernel bugs, and the only local user is the administrator.

---

## Bucket C: needs infrastructure this lab doesn't have

### grub2_password

- **Severity:** CAT I
- **STIG ID:** RHEL-09-212010 (V-257787)
- **Bucket:** C
- **What the rule wants:** A password required to edit boot entries or open the GRUB command line, so someone at the console can't boot into single-user mode and skip the login.
- **Why it's not applied here:** It means choosing a password and storing its hash in the image. The STIG content has no automatic fix, on purpose, to avoid hard-coded passwords; it says this has to be done during provisioning. This lab has no secrets store to generate and keep a per-image password.
- **Compensating control:** An EC2 server has no physical console. The boot menu can only be reached through the EC2 serial console, which is off unless it's turned on for the AWS account (status recorded in `reports/tailored/aws-serial-console-status.json`). Anyone with the AWS permissions to turn it on, or to stop the server and attach its disk elsewhere, already has full control regardless of a GRUB password.
- **Correct fix in a real deployment:** During the image build, generate a unique GRUB password from a secrets store (such as AWS Secrets Manager), set it with `grub2-setpassword`, and set a non-default superuser name. Keep the serial console turned off by account policy.
- **Accepted risk:** Low. The attack this prevents needs console access that AWS only gives to account administrators.

### grub2_admin_username

- **Severity:** CAT I
- **STIG ID:** RHEL-09-212020 (V-257789)
- **Bucket:** C
- **What the rule wants:** The GRUB superuser named something other than `root`, `admin`, or `administrator`, so an attacker has to guess the name as well as the password.
- **Why it's not applied here:** It only means something together with `grub2_password`, and the STIG content has no automatic fix, to avoid hard-coded names.
- **Compensating control:** Same as `grub2_password`.
- **Correct fix in a real deployment:** Set it in the same image-build step as the GRUB password, in `/etc/grub.d/01_users`.
- **Accepted risk:** Low. Same as `grub2_password`.

### accounts_authorized_local_users

- **Severity:** CAT II
- **STIG ID:** RHEL-09-411095 (V-258058)
- **Bucket:** C
- **What the rule wants:** Only accounts on the organization's approved list exist on the system.
- **Why it's not applied here:** The approved list is something an organization writes for each kind of system, so the STIG content can't know it and has no automatic fix. The check compares against a default list of standard RHEL system accounts, and `ec2-user` isn't on it. This lab has no account-management process to produce an approved list.
- **Compensating control:** The accounts that can log in are recorded in `reports/tailored/compensating-controls.txt`: `root` (no SSH login) and `ec2-user`.
- **Correct fix in a real deployment:** Write the approved list and set it in the tailoring file as a value (`autotailor --var-value var_accounts_authorized_local_users_regex=...`) instead of excluding the rule. The check then passes and keeps flagging any new account.
- **Accepted risk:** Low. The only accounts that can log in are known and reviewed.

### network_configure_name_resolution

- **Severity:** CAT II
- **STIG ID:** RHEL-09-252035 (V-257948)
- **Bucket:** C
- **What the rule wants:** At least two DNS servers in `/etc/resolv.conf`, so name lookups keep working if one fails.
- **Why it's not applied here:** In an AWS VPC, the server gets a single resolver address, the Amazon-provided DNS, handed out automatically. This lab has no second, organization-run DNS servers to add, and the STIG content has no automatic fix (an administrator has to supply the addresses).
- **Compensating control:** The Amazon-provided resolver is a managed, redundant service inside the VPC, not a single machine. The configured resolver is recorded in `reports/tailored/compensating-controls.txt`.
- **Correct fix in a real deployment:** Point servers at two organization DNS servers in different Availability Zones (for example Route 53 Resolver endpoints or domain controllers), set through the VPC's DHCP options.
- **Accepted risk:** Low. The single address is backed by AWS's own redundancy.

### sssd_enable_certmap

- **Severity:** CAT II
- **STIG ID:** RHEL-09-631015 (V-258132)
- **Bucket:** C
- **What the rule wants:** SSSD set up to map smart card (CAC/PIV) certificates to user accounts, so people log in with a smart card.
- **Why it's not applied here:** Smart card login needs a certificate authority, a directory of users, and mapping rules written for that organization's certificates. The lab has none of these, and the STIG content has no automatic fix because every setting has to be customized.
- **Compensating control:** There is no password or smart card login at all. The only way in is key-only SSH from one IP.
- **Correct fix in a real deployment:** Configure SSSD certmap rules for the organization's PKI (for DoD, matching the identifier in the CAC certificate) with Red Hat IdM or Active Directory. Administrators usually reach servers through a smart-card-authenticated jump host.
- **Accepted risk:** Low. There are no interactive users who would log in with a smart card.

---

## Open findings (not exceptions)

These rules still fail, but they can be fixed and will be. They stay in the tailored profile on purpose, so the tailored scan keeps showing them until they're closed. In GRC terms, these are Plan of Action and Milestones (POA&M) items, not accepted risks.

| Rule | CAT | Why it fails now | Planned fix |
|---|---|---|---|
| `aide_scan_notification` | II | AIDE was installed during remediation. The rule was "notapplicable" at baseline, so the fix playbook (built from baseline failures) didn't include it. | Full-profile Ansible role |
| `postfix_prevent_unrestricted_relay` | II | Same pattern: postfix was installed during remediation. | Full-profile Ansible role |
| `configure_usbguard_auditbackend` | III | Same pattern: USBGuard was installed during remediation. | Full-profile Ansible role |
| `accounts_password_set_max_life_existing` | II | Passed at baseline, when no account had a password. Failed after a password was set on `ec2-user` as a recovery path. | Full-profile Ansible role |
| `accounts_password_set_min_life_existing` | II | Same as above. | Full-profile Ansible role |
| `use_pam_wheel_for_su` | II | The STIG content's only fix for this is a shell script, with no Ansible version, so the generated playbook had nothing to run. It's safe to apply here: administration uses sudo, not su. | One added task in the Ansible role (`auth required pam_wheel.so use_uid` in `/etc/pam.d/su`) |

**Target:** closed by the `stig_baseline` Ansible role (`ansible/roles/stig_baseline`, with the hand-written `use_pam_wheel_for_su` fix in `tasks/local.yml`), then confirmed by the scan in `reports/role/`.

## Passing on paper

One rule passes the scan but doesn't yet do its job:

- **`rsyslog_remote_loghost`** (CAT II). Remediation added `*.* @@logcollector` to `/etc/rsyslog.conf`, using the STIG content's placeholder host name. No server called `logcollector` exists, so logs aren't leaving the server. The scanner checks that the setting exists, not that a log server receives anything. The real fix is to point it at a central log server (with TLS) or ship logs with the CloudWatch agent. The current setting is recorded in `reports/tailored/compensating-controls.txt`.

A passing check is evidence that a setting exists, not proof that the control works.

## Held back during remediation but not excluded

`scripts/remediate.sh` skipped six rules while applying fixes. Three of them are excluded above (`sudo_remove_nopasswd`, `service_fapolicyd_enabled`, `fapolicy_default_deny`). The other three need no exception:

- `sudo_remove_no_authenticate` passes on its own, because no sudoers entry uses `!authenticate`.
- `sudo_require_authentication` and `enable_fips_mode` aren't part of the STIG profile in this content version, so they're never scored.
