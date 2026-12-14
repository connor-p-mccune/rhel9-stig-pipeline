# Automated DISA STIG Hardening Pipeline: RHEL 9 on AWS

A pipeline that launches a stock Red Hat Enterprise Linux 9 server on AWS, measures it against the DISA STIG, fixes what is safe to fix automatically, measures again, and (planned) bakes the result into a hardened "golden" machine image, with a written record of every rule deliberately left alone and why.

> **Status: in progress (last updated December 2026).** The test server, the baseline measurement, and the remediation tooling are built and committed. The hardened re-scan, the exclusions register, the golden image build, and CI are next. See [Progress](#progress) and [Roadmap](#roadmap).

---

## Baseline results

A fresh server built from Red Hat's official RHEL 9.8 image, scanned with OpenSCAP against the DISA STIG profile before any changes:

| | Pass | Fail | Not applicable | Not checked |
|---|---:|---:|---:|---:|
| CAT I (most severe) | 12 | 10 | 6 | 1 |
| CAT II | 151 | 223 | 34 | 9 |
| CAT III | 5 | 20 | 2 | 0 |
| Unrated | 0 | 3 | 1 | 0 |
| **Total** | **168** | **256** | **43** | **10** |

**Baseline score: 46.46 / 100.** "Not checked" means no automated test exists for that rule. Those rules are reported separately, never counted as passes.

Scanned 2026-09-25 with scap-security-guide 0.1.82-2.el9_8 (DISA STIG for RHEL 9, V2R9) and OpenSCAP 1.3.14, on image `RHEL-9.8.0_HVM-20260908-x86_64-0-Hourly2-GP3`. Full evidence is committed: [`reports/baseline/`](reports/baseline/) (HTML report, raw XCCDF results, JSON summary). Hardened and tailored results will be added here as a before/after table.

---

## How it works

```mermaid
flowchart LR
    A["Stock RHEL 9.8 image<br/>(Terraform)"] --> B["Baseline scan<br/>(OpenSCAP)"]
    B --> C["Fixes for failed rules<br/>(Ansible, run on the server)"]
    C --> D["Hardened scan<br/>(OpenSCAP)"]
    D --> E["Exclusions register<br/>+ tailored scan"]
    E --> F["Golden image with<br/>compliance gate (Packer)"]
    F --> G["Fresh server from image<br/>+ verification scan"]
```

1. **Terraform** creates one RHEL 9 test server, reachable over SSH only from the operator's current IP address.
2. **OpenSCAP** scans it against the DISA STIG profile from the SCAP Security Guide and records a baseline.
3. **Ansible** applies fixes generated from that scan, so only rules that actually failed are touched. It runs *on the server against itself*, because Ansible can't run from the Windows workstation that drives the pipeline.
4. **OpenSCAP** scans again to measure the improvement.
5. Rules that can't or shouldn't be applied go into an **exclusions register** and a **tailoring file**, so the scanner reports against the documented baseline.
6. **Packer** builds an AMI that runs the same fixes automatically, and **fails the build** if the score is below a minimum.
7. **Terraform** launches a fresh server from that image and scans it to prove it starts hardened.

---

## Progress

| Stage | Status | Where |
|---|---|---|
| Project structure, evidence policy (scan reports are committed on purpose) | Done | [`.gitignore`](.gitignore), [`docs/decisions.md`](docs/decisions.md) |
| Test server with SSH restricted to one IP | Done | [`terraform/server/`](terraform/server/) |
| Scanner install, scan wrapper, results parser | Done | [`scripts/`](scripts/) |
| Baseline scan and analysis of 10 representative failures | Done | [`reports/baseline/`](reports/baseline/), [`docs/findings-walkthrough.md`](docs/findings-walkthrough.md) |
| Remediation script with dry run, skip list, and pre-reboot lockout checks | Done | [`scripts/remediate.sh`](scripts/remediate.sh), [`scripts/compare.py`](scripts/compare.py) |
| Hardened re-scan and before/after comparison | In progress | `reports/hardened/` |
| Exclusions register and tailoring file | Planned | `docs/exclusions-register.md` |
| Ansible role, idempotency check, linting | Planned | `ansible/` |
| Packer golden image with compliance gate | Planned | `packer/` |
| Verification scan of a server launched from the image | Planned | `terraform/from-ami/`, `reports/from-ami/` |
| CI: lint and scan-regression checks on GitHub Actions | Planned | `.github/workflows/` |

---

## Design decisions and findings so far

The full log, with reasons, is in [`docs/decisions.md`](docs/decisions.md).

- **The server hardens itself.** The workstation is Windows, and Ansible doesn't run on Windows. So the server pulls the code from GitHub and runs Ansible against itself. This is the same pattern Packer's `ansible-local` provisioner will use for the image build.
- **Measure, fix, measure again.** Every change has to trace back to a failed rule in the baseline report. That's why the fix playbook is generated from the scan results rather than from the whole profile.
- **Some rules are deliberately not applied.** The remediation run skips rules that would break the only way into a cloud server, or the tools doing the work:
  - Removing `ec2-user`'s passwordless sudo would leave no way to become root on a key-only cloud image.
  - `fapolicyd` in deny-by-default mode blocks Python files that aren't from RPM packages, including Ansible collections and this project's own scripts. It needs an allow list first.
  - FIPS mode can only be enabled at install time on RHEL 9, so there is no automatic fix for it.
  - Separate disk partitions (`/var/log/audit` and others) can't be added to a running system.

  Each of these will get an entry in the exclusions register with a compensating control and the correct fix for a real deployment.
- **The base image is pinned by exact name.** The original Terraform looked up "the newest RHEL 9 image." When Red Hat published a rebuilt RHEL 9.6 image dated after the 9.8 image, a routine `terraform apply` silently *replaced* the test server with a different OS release. Scores are only comparable on the same starting image, so the image is now pinned.
- **The STIG's crypto policy locks out Ed25519 SSH keys.** The STIG switches the system to the `FIPS:STIG` crypto policy, which only accepts FIPS-approved key types. The remediation script checks every authorized login key against the SSH daemon's effective settings before allowing a reboot. On the first run that check stopped the reboot, because the only login key was Ed25519. AWS key pairs only accept RSA or Ed25519, so the project now uses an RSA 4096 key, the one type both sides accept.
- **Remediation is built to survive real conditions.** It does a dry run (check mode) first, keeps going past individual task failures while logging them, runs in the background so a dropped SSH connection doesn't kill a 30-minute run, and makes the operator prove a fresh SSH login works before rebooting.

---

## Repository layout

```
terraform/server/     Test server: pinned RHEL 9.8 image, t3.small, SSH from one IP
terraform/from-ami/   (planned) Server launched from the golden image
scripts/              bootstrap.sh, scan.sh, parse_results.py, remediate.sh, compare.py
ansible/              (planned) Generated playbooks, then a stig_baseline role
packer/               (planned) Golden image build with a compliance gate
reports/              Scan evidence. baseline/ is committed; hardened/, tailored/, from-ami/ to come
docs/                 decisions.md, findings-walkthrough.md
.github/workflows/    (planned) CI
```

[`scripts/README.md`](scripts/README.md) describes each script and where it runs.

---

## Run it yourself (current stages)

**Laptop (PowerShell)**, with an AWS CLI profile and an SSH key pair already set up:

```powershell
cd terraform\server
terraform init
terraform apply -var="aws_profile=<your-profile>"
terraform output ssh_command
```

**Server (over SSH)**:

```bash
sudo dnf install -y git
git clone https://github.com/connor-p-mccune/rhel9-stig-pipeline.git
cd rhel9-stig-pipeline
./scripts/bootstrap.sh            # installs OpenSCAP, SCAP Security Guide, Ansible; prints versions
./scripts/scan.sh baseline        # baseline scan -> reports/baseline/
./scripts/remediate.sh            # dry run, apply, login checks before reboot
# after reboot:
./scripts/scan.sh hardened && python3 scripts/compare.py
```

Running the server costs a few cents per hour. Stop it when you're not using it.

---

## Roadmap

1. Re-run remediation end to end with an RSA login key, publish the hardened scan and before/after table.
2. Write the exclusions register (bucketed: install-time only, breaks this environment, needs missing infrastructure, not applicable), build the tailoring file from one shared rule list, and publish a tailored score.
3. Restructure the fixes into an Ansible role split by severity. Prove it's idempotent (a second run reports `changed=0`) and lint it.
4. Build the golden AMI with Packer (`ansible-local`), gated on a minimum compliance score.
5. Launch a server from the AMI and scan it on first boot.
6. Add GitHub Actions: linting plus a scan-regression check in a CentOS Stream 9 container. That score won't be comparable to the VM scans, and it will be labeled that way.

## Known limitations

- This is a single-purpose lab server with no application on it, so the trade-offs are simpler than in production.
- DISA updates the STIG quarterly. Scores are only reproducible against the pinned content versions listed above.
- FIPS mode and separate partitions require install-time changes (Kickstart or Image Builder), which are out of scope for hardening a running image.

## Sources

- DISA STIG downloads: https://public.cyber.mil/stigs/downloads/
- ComplianceAsCode / SCAP Security Guide: https://github.com/ComplianceAsCode/content
- OpenSCAP: https://www.open-scap.org/
- Red Hat Enterprise Linux 9 Security Hardening guide: https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index
