# Decisions Log

Deliberate design decisions made on this project, and the reasoning behind them.

## Target OS: RHEL 9

Reason: DISA's RHEL 9 STIG is mature and RHEL 9 is what most defense environments run. RHEL 10 exists but its STIG is newer and less commonly deployed.

<!-- Add new entries below this line, most recent last -->

## Pinned scan content and tool versions (September baseline, superseded below)

Recorded 2026-09-25 from `scripts/bootstrap.sh` on the test server.

- Base image: `RHEL-9.8.0_HVM-20260908-x86_64-0-Hourly2-GP3` (`ami-0fec1400d2a5313ec`), from Red Hat's official AWS account (309956199498)
- scap-security-guide: 0.1.82-2.el9_8
- DISA STIG release (from the SSG `stig` profile description): V2R9
- OpenSCAP: 1.3.14
- ansible-core: 2.14.18
- Ansible collections: ansible.posix 1.6.2, community.general 9.5.13

Reason: DISA updates the STIG every quarter, and Red Hat ships new scap-security-guide content to match. The same server can score differently against different content, so every score in `reports/` is only meaningful next to the versions that produced it. If any of these change (for example after a `dnf update`), re-run the baseline scan and record the new versions here.

## Pin the base image by exact name

Decided 2026-10-02.

What happened: `terraform/server` looked up the image with a wildcard (`RHEL-9.*`) and `most_recent = true`. Red Hat published a freshly rebuilt RHEL 9.6 image (`RHEL-9.6.0_HVM-20260922-...`) that was newer by date than the RHEL 9.8 image the baseline was scanned on. On a routine `terraform apply` (run only to refresh the server's IP after a stop/start), Terraform saw a different image ID and replaced the test server, destroying the baseline server and launching a RHEL 9.6 one.

Decision: pin the image by exact name (`RHEL-9.8.0_HVM-20260908-x86_64-0-Hourly2-GP3`, Red Hat owner `309956199498`) through the `rhel_ami_name` variable, and allow deprecated images in the lookup so the pin keeps working as Red Hat retires older images. Before/after scans are only comparable on the same starting image and the same scan content.

Lesson: read the `Plan:` line before typing `yes`. A plan that says "destroy" when you expected only an IP refresh means something upstream changed.

## Log in with an RSA 4096 key, not Ed25519

Decided 2026-12-14.

What happened: the first remediation run switched the server to the STIG's `FIPS` crypto policy. Before rebooting, `scripts/remediate.sh` checked the SSH daemon's effective settings (`sshd -T`) and found that `ssh-ed25519` was no longer an accepted login key type. The only login key was Ed25519, so a reboot would have locked the server out. The check stopped the run before that happened.

Decision: use an RSA 4096 key (`~/.ssh/stig-lab-rsa`) for the AWS key pair and for logging in. ECDSA would also satisfy the crypto policy, but AWS key pairs only accept RSA and Ed25519 keys. RSA is the one type both accept. It also has to work for servers launched from the hardened image later, which start with the AWS key pair's key.

## Re-baseline against DISA STIG V2R10

Decided 2026-12-14.

Between the first baseline (September) and the remediation run (December), DISA released STIG V2R10 for RHEL 9 and Red Hat shipped matching scan content. A fresh server now installs the newer content, so the September baseline (V2R9) is no longer a fair comparison. The baseline was re-run on the rebuilt server so the before and after scans use the same rules.

- Base image: unchanged, `RHEL-9.8.0_HVM-20260908-x86_64-0-Hourly2-GP3` (`ami-0fec1400d2a5313ec`). The tools that `scripts/bootstrap.sh` installs come from the current RHEL 9 repositories, now at 9.9.
- scap-security-guide: 0.1.83-1.el9_9
- DISA STIG release (from the SSG `stig` profile description): V2R10
- OpenSCAP: 1.3.16
- ansible-core: 2.14.18
- Ansible collections: ansible.posix 1.6.2, community.general 9.5.13

The September V2R9 baseline stays in the repository history (commit `5ccdfd9`).

## Exclusions register and tailored profile

Decided 2026-12-14.

After remediation, 23 rules still failed. Each one was reviewed and either excluded or kept as an open finding:

- **17 rules are excluded** and written up in `docs/exclusions-register.md`: 7 can't be fixed after installation, 5 would break this environment, and 5 need infrastructure the lab doesn't have. Each entry gives the reason, the compensating control, the correct real-world fix, and the accepted risk.
- **6 rules are open findings, not exceptions.** Five have automatic fixes that weren't in the results-based playbook because the rules only started failing after remediation installed new packages or set a password. The sixth, `use_pam_wheel_for_su`, has only a shell-script fix in the content but is safe to apply here. All six stay in the tailored profile so the scans keep showing them until the Ansible role closes them.

One list, `ansible/excluded-rules.txt`, drives the exclusions. `scripts/make-tailoring.sh` builds the tailoring file from it and refuses to run if a rule has no register entry, so the register and the scanner can't drift apart. The Ansible role will read the same list.

The tailored score is always reported next to the baseline and hardened scores, never instead of them. Excluding a rule stops it from being scored; it doesn't fix it. `scripts/compare.py` only counts baseline to hardened as improvement.

`scripts/check-compensating.sh` records the settings the compensating controls depend on, so the register points at evidence rather than claims.

## The stig_baseline Ansible role

Decided 2026-12-15.

The full-profile playbook OpenSCAP generates (about 2,000 tasks in one 70,000-line file) is reorganized into an Ansible role, `ansible/roles/stig_baseline`, applied by `ansible/site.yml`. The role is what the image build will run.

- **Generated by a script, not split by hand.** `scripts/build-role.py` builds the role's task files and defaults from `ansible/remediate-full.yml`. Each task is copied exactly, with its rule ID and severity tags. When DISA updates the STIG, the role is rebuilt from the new content instead of being re-edited, and the same inputs always produce byte-identical files.
- **One exclusion list.** The script drops every task for a rule in `ansible/excluded-rules.txt` (9 tasks across `sudo_remove_nopasswd`, `service_fapolicyd_enabled`, and `fapolicy_default_deny`; the other 14 excluded rules have no automatic fix). The tailoring file, the register, and the role all come from that one list.
- **Packages first, then severity.** The guide's plan was to split tasks by CAT. Checking every task's "when package X is installed" condition showed that would break one rule on a fresh server: `configure_libreswan_crypto_policy` (CAT I) needs libreswan, which a CAT II rule installs. Every `package_..._installed` rule now runs first (`tasks/packages.yml`), then CAT I, II, III. After the change, no task depends on a package installed later in the run.
- **Unrated rules get their own file.** Four rules have no severity in the STIG content, so they go in `tasks/unrated.yml` rather than being labeled with a CAT they don't have.
- **Hand-written fixes are kept apart.** `tasks/local.yml` holds fixes the content doesn't provide in Ansible. The first is `use_pam_wheel_for_su` (its only content fix is a shell script).
- **`sudo_remove_no_authenticate` stays in.** It was on `remediate.sh`'s skip list as a precaution, but its task only comments out `!authenticate` entries, validated with `visudo`, and never touches the `NOPASSWD` rule that `ec2-user` depends on. The other skip-list entries are either excluded or not in this STIG profile.
- **Failures are logged, not fatal.** `site.yml` sets `ignore_errors: true` for the play, for the same reason as the remediation run: a few generated tasks are safety checks that refuse to act in some states. `scripts/apply-role.sh` lists every failed task, and the scan afterward shows the rule as still failing.
- **Runs as a background service.** The hardened server ends SSH sessions after about 15 minutes without keyboard input (`logind_session_timeout`), and that ends everything the session started, `nohup` included. `scripts/apply-role.sh` hands the two runs to `systemd-run` so they survive the session closing.
- **Idempotency is tested, not assumed.** The role runs twice. The second run must report `changed=0`.
- **Lint: strict on hand-written code, listed exemptions for generated code.** `scripts/lint.sh` runs ansible-lint 6.22.2 (the newest that runs on RHEL 9's Python 3.9, with every dependency pinned in `scripts/lint-requirements.txt`). The raw OpenSCAP playbooks are excluded. The generated role files are exempt only from the specific style rules listed per file in `.ansible-lint-ignore` (indentation, module naming style, key order, and similar). Everything else, including all hand-written files, is linted with every rule and meets ansible-lint's strictest built-in profile ("production").
