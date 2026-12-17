# Automated DISA STIG Hardening Pipeline: RHEL 9 on AWS

This project takes a stock RHEL 9 server on AWS and hardens it against the DISA STIG, the Defense Department's security configuration checklist. Scan it, fix what's safe to fix with Ansible, scan it again. Any rule I chose not to apply gets written up with a reason. The end goal, still in progress, is a golden image that won't build unless it passes.

**Status (December 2026):** Remediation and the exclusions register are done. I'm finishing the Ansible role now; its first test turned up tasks that change something on every run, even on a server that's already hardened, so I wrote fixes and the re-test is next. Packer and CI come after that.

## Results

| | Baseline | Hardened | Tailored |
|---|---:|---:|---:|
| Score (out of 100) | 46.48 | 92.59 | 98.60 |
| CAT I fails | 10 | 3 | 0 |
| CAT II fails | 222 | 14 | 5 |
| CAT III fails | 20 | 6 | 1 |
| All fails | 255 | 23 | 6 |

Baseline and Hardened are the full STIG, scored before and after remediation. Tailored is the same server again, minus the 17 rules in the [exclusions register](docs/exclusions-register.md), so the jump to 98.60 is just those rules coming out of the math. No extra fixes went into it. Ten rules have no automated check at all, and none of the columns count them as passes.

Of the 23 rules still failing after remediation, 17 are deliberate exclusions, and each one explains why it's skipped and what covers the risk instead. Most just can't be done on a running cloud server. FIPS mode and separate disk partitions have to be set up at install time, for example, and removing passwordless sudo would leave no way to get root on a key-only image. The other 6 are fixable. I'm tracking them as open findings until the Ansible role closes them.

The scans used scap-security-guide 0.1.83 (DISA STIG for RHEL 9, V2R10) and OpenSCAP 1.3.16 on `RHEL-9.8.0_HVM-20260908-x86_64-0-Hourly2-GP3`. Everything they produced is committed in [`reports/`](reports/).

## How it works

```mermaid
flowchart LR
    A["Stock RHEL 9.8<br/>(Terraform)"] --> B["Baseline scan"]
    B --> C["Ansible fixes"]
    C --> D["Hardened scan"]
    D --> E["Exclusions register<br/>+ tailored scan"]
    E --> F["Ansible role"]
    F --> G["Golden image<br/>(Packer)"]
    G --> H["Scan a fresh server<br/>from the image"]
```

My laptop runs Windows, and Ansible doesn't. So Terraform builds the server from the laptop, and the server pulls this repo and hardens itself, then pushes its scan results back. Packer will do the same thing with `ansible-local` when it builds the image, and the build will fail if the score comes in under a minimum.

## Repo layout

```
terraform/server/   the test server
scripts/            scan, remediate, compare, tailoring, and role scripts
ansible/            generated playbooks, the exclusion list, tailoring file, and stig_baseline role
reports/            scan evidence
docs/               decisions, findings walkthrough, exclusions register
```

[`scripts/README.md`](scripts/README.md) explains each script.

## Run it yourself

On the laptop (PowerShell), with an AWS CLI profile and an SSH key pair set up:

```powershell
cd terraform\server
terraform init
terraform apply -var="aws_profile=<your-profile>"
terraform output ssh_command
```

On the server:

```bash
sudo dnf install -y git
git clone https://github.com/connor-p-mccune/rhel9-stig-pipeline.git
cd rhel9-stig-pipeline
./scripts/bootstrap.sh
./scripts/scan.sh baseline
./scripts/remediate.sh            # dry run, apply, login checks before the reboot
# after the reboot:
./scripts/scan.sh hardened
./scripts/make-tailoring.sh
./scripts/scan.sh tailored ansible/tailoring.xml
python3 scripts/compare.py
```

The server costs a few cents an hour while it's running, so stop it when you're done.

## What's next

1. Get the role to pass the re-run test (a second run should change nothing) and close the 6 open findings.
2. Build the golden AMI with Packer.
3. Launch a server from that image and scan it on first boot.
4. Add GitHub Actions for linting and a scan check in a CentOS Stream 9 container.

## Limitations

- It's one lab server with nothing running on it, so the tradeoffs are easier than they'd be in production.
- DISA updates the STIG every quarter. These scores only hold for the content version listed above.
- Remote logging passes the scan, but it points at a placeholder host because there's no log server yet.

## Sources

- DISA STIG downloads: https://public.cyber.mil/stigs/downloads/
- ComplianceAsCode / SCAP Security Guide: https://github.com/ComplianceAsCode/content
- OpenSCAP: https://www.open-scap.org/
- Red Hat Enterprise Linux 9 Security Hardening guide: https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/index
