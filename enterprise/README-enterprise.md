# Enterprise PQC hardening

Fleet-scale lock-in on top of the personal scripts in `linux/`, `macos/`, and `windows/`. Personal scripts merge `user.js` and set per-machine policy. This directory adds **GPO / Intune / MDM / Ansible**, a **read-only audit**, **sshd** (server) hardening, and an **opt-in TLS 1.2 disable**.

If your network uses TLS inspection (Zscaler, Palo Alto, etc.), PQC key exchange stops at the proxy. These scripts only protect traffic that is NOT intercepted.

WireGuard does not support PQC natively. For internal WireGuard VPN, Rosenpass (https://rosenpass.eu) provides a PQC PSK overlay.

If you operate your own CA, plan migration to ML-DSA signing for internal certs. No scriptable solution exists yet; monitor EJBCA, HashiCorp Vault, and AD CS for ML-DSA support.

## Deployment by OS

| OS | Method |
|---|---|
| Windows | GPO (`enterprise/windows/gpo/deploy-gpo.ps1`) or Intune Custom OMA-URI JSON under `enterprise/windows/intune/` |
| macOS | MDM / Jamf: install the `.mobileconfig` files under `enterprise/macos/mdm/` |
| Linux | Ansible playbook `enterprise/linux/ansible/pqc-hardening.yml` |

## Scripts

| Path | What it does |
|---|---|
| `windows/check-pqc-status.ps1` | Read-only JSON audit (Chrome/Edge policy, Firefox/Thunderbird prefs, Schannel, SSH, proxy) |
| `macos/check-pqc-status.sh` | Same audit for macOS (Managed Preferences + sshd) |
| `linux/check-pqc-status.sh` | Same audit for Linux (OpenSSL groups + sshd) |
| `windows/disable-tls12.ps1` | Schannel TLS 1.2 Client off (breaks legacy; `-TestHost` pre-check) |
| `linux/disable-tls12.sh` | Fedora `FUTURE` crypto policy or Debian `MinProtocol = TLSv1.3` |
| `windows/enable-pqc-sshd.ps1` | Harden `C:\ProgramData\ssh\sshd_config`; `sshd -t` rollback |
| `macos/enable-pqc-sshd.sh` | Harden `/etc/ssh/sshd_config`; `sshd -t` rollback; launchctl reload |
| `linux/enable-pqc-sshd.sh` | Harden `/etc/ssh/sshd_config`; `sshd -t` rollback; systemd reload |
| `windows/gpo/pqc-*.admx` | Chrome / Edge / Firefox administrative templates |
| `windows/gpo/pqc-schannel.ps1` | ECC curve order for GPO/Intune (x25519_mlkem768 first) |
| `windows/gpo/deploy-gpo.ps1` | Copy ADMX, create/link GPO `PQC Hardening` |
| `windows/intune/*.json` | OMA-URI rows for Intune Custom profiles |
| `macos/mdm/*.mobileconfig` | Chrome / Edge / Firefox configuration profiles |
| `linux/ansible/pqc-hardening.yml` | Copy + run personal scripts, sshd, policies.json, audit |
| `*/firefox-policies.json` | Locked Firefox enterprise prefs (`SSLVersionMin: tls1.3`) |

Firefox `policies.json` install paths:

- Linux: `/etc/firefox/policies/policies.json` (root)
- macOS: `/Library/Application Support/Firefox/policies/policies.json` (root)
- Windows: `C:\Program Files\Mozilla Firefox\distribution\policies.json` (admin)

## Audit (`check-pqc-status`)

No sudo/Administrator. Default `--json` (also `--human`, `--siem`).

Exit codes: `0` all pass, `1` any fail, `2` partial (skips, no fails).

```bash
# Linux
./enterprise/linux/check-pqc-status.sh --json
./enterprise/linux/check-pqc-status.sh --human
./enterprise/linux/check-pqc-status.sh --siem | logger -t pqc-audit
```

```powershell
powershell -File .\enterprise\windows\check-pqc-status.ps1
powershell -File .\enterprise\windows\check-pqc-status.ps1 -Human
powershell -File .\enterprise\windows\check-pqc-status.ps1 -Siem
```

SIEM / syslog (rsyslog or journald):

```
# cron example (Linux)
*/30 * * * * /opt/pqc-scripts/enterprise/linux/check-pqc-status.sh --siem | logger -t pqc-audit
```

JSON shape:

```json
{
  "timestamp": "ISO8601",
  "hostname": "...",
  "os": "...",
  "checks": {
    "chrome": {"status": "pass|fail|skip", "detail": "..."}
  },
  "overall": "pass|fail|partial"
}
```

## Ansible

From a clone (playbook paths are relative to the repo):

```bash
cd /path/to/pqc-scripts
cp enterprise/linux/ansible/inventory-example.ini inventory.ini
# edit inventory.ini
ansible-playbook -i inventory.ini enterprise/linux/ansible/pqc-hardening.yml
ansible-playbook -i inventory.ini enterprise/linux/ansible/pqc-hardening.yml -e pqc_dry_run=true
ansible-playbook -i inventory.ini enterprise/linux/ansible/pqc-hardening.yml --tags audit
```

Tags: `browsers`, `ssh`, `openssl`, `curl`, `audit`. OpenSSL personal script is skipped when `openssl version` is below 3.5.

## Windows GPO / Intune

```powershell
# Domain controller / RSAT box, as Administrator
powershell -File .\enterprise\windows\gpo\deploy-gpo.ps1
powershell -File .\enterprise\windows\gpo\deploy-gpo.ps1 -OU 'OU=Workstations,DC=example,DC=com'
# report only
$env:PQC_DRY_RUN = '1'
powershell -File .\enterprise\windows\gpo\deploy-gpo.ps1
```

If `GroupPolicy` is missing:

```
Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0
```

Intune: see `enterprise/windows/intune/README.md`. Import each `*-oma-uri.json` as one Custom OMA-URI row. Schannel: prefer `gpo/pqc-schannel.ps1` as a Platform script.

Schannel curve order (Intune/GPO machines):

```powershell
powershell -File .\enterprise\windows\gpo\pqc-schannel.ps1
```

## macOS MDM

Upload `enterprise/macos/mdm/pqc-chrome.mobileconfig`, `pqc-edge.mobileconfig`, and `pqc-firefox.mobileconfig` in Jamf / Apple Business Manager as device (System) profiles. Confirm in `chrome://policy`.

Copy Firefox policies (root):

```bash
sudo mkdir -p "/Library/Application Support/Firefox/policies"
sudo cp enterprise/macos/firefox-policies.json "/Library/Application Support/Firefox/policies/policies.json"
```

sshd:

```bash
sudo ./enterprise/macos/enable-pqc-sshd.sh
sudo ./enterprise/macos/enable-pqc-sshd.sh --dry-run
```

## Linux (without Ansible)

```bash
sudo ./enterprise/linux/enable-pqc-sshd.sh
sudo mkdir -p /etc/firefox/policies
sudo cp enterprise/linux/firefox-policies.json /etc/firefox/policies/policies.json
# TLS 1.2 off — breaks legacy. Requires a real TLS 1.3 pre-check.
sudo ./enterprise/linux/disable-tls12.sh --test-host cloudflare.com:443
```

## Windows sshd / TLS 1.2

```powershell
powershell -File .\enterprise\windows\enable-pqc-sshd.ps1
powershell -File .\enterprise\windows\disable-tls12.ps1 -TestHost cloudflare.com:443
```

All write scripts honour `--dry-run` / `-DryRun` and `PQC_DRY_RUN=1`. sshd scripts refuse to write unless root/Administrator, back up `sshd_config`, run `sshd -t`, and restore the backup if the test fails.

`check-pqc-status` never needs elevation; unreadable files are `skip`.
