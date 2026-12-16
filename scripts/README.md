# scripts/

Helper scripts for the pipeline. The shell and Python scripts here run **on the RHEL 9 server** over SSH, as `ec2-user`, from the repo folder. `compare.py` also works on the Windows laptop.

| Script | What it does | Where it runs |
|---|---|---|
| `bootstrap.sh` | Installs the scanner, the STIG content, Ansible, git, and lxml, then prints the exact versions installed. Run once per fresh server. | Server |
| `scan.sh <label> [tailoring-file]` | Scans the server against the DISA STIG. Saves `results.xml`, `report.html`, and `summary.json` to `reports/<label>/`. Read-only; changes nothing. | Server |
| `parse_results.py <results.xml>` | Turns a results file into a score, a pass/fail table by CAT I/II/III, and a list of CAT I failures. Writes `summary.json`. Called by `scan.sh`. | Server (works anywhere with Python 3 + lxml) |
| `remediate.sh [--verify]` | Generates Ansible fix playbooks from the baseline scan, dry-runs them, applies them (skipping the rules listed at the top of the script), then checks you can still log in before you reboot. `--verify` runs only the final login checks. | Server |
| `make-tailoring.sh` | Builds `ansible/tailoring.xml` (the STIG minus the documented exclusions) from the one list in `ansible/excluded-rules.txt`, using `autotailor`. Refuses to build if a rule on the list has no entry in `docs/exclusions-register.md`. | Server |
| `check-compensating.sh` | Records the settings the exclusions register relies on (SSH, crypto policy, SELinux, auditd, accounts, sudo) in `reports/tailored/compensating-controls.txt`. Read-only; changes nothing. | Server |
| `compare.py` | Prints the scans side by side (score and fails per CAT): baseline, hardened, and, once they exist, tailored, after-role, and from-image. Saves the table as Markdown in `reports/comparison.md`. | Server or laptop |
| `build-role.py` | Builds the `stig_baseline` role's generated files (`defaults/main.yml`, `tasks/packages.yml`, `cat1.yml`, `cat2.yml`, `cat3.yml`, `unrated.yml`) from `ansible/remediate-full.yml`, minus the rules in `ansible/excluded-rules.txt`. Same inputs give byte-identical output. Rerun it when the STIG content updates. | Server (or anywhere with Python 3 + PyYAML) |
| `apply-role.sh [--follow \| --summary]` | Runs the role twice as a background service (so the hardened server's idle-session limit can't kill it), then checks the second run changed nothing. Writes `reports/role/role-run-1.log`, `role-run-2.log`, and `idempotency.txt`, then checks you can still log in. | Server |
| `lint.sh` | Runs ansible-lint (pinned in `scripts/lint-requirements.txt`, installed in `~/.venv-lint`) over `ansible/`. Writes `reports/role/lint.txt`. | Server |
