# pqc-scripts

Turn on TLS 1.3 hybrid post-quantum key exchange (**X25519MLKEM768** / ML-KEM-768, NIST FIPS 203) in the browsers and mail apps on this machine.

PQC here is a **key-exchange** setting, not email-body encryption. The client offers a hybrid KEM in TLS 1.3; the **server must also support it** or the handshake stays classical. Authentication certificates remain RSA/ECDSA for now.

X25519MLKEM768 is the hybrid group modern Chrome, Edge, and Firefox actually negotiate. Pure ML-KEM is not what the web PKI is using today.

Chrome and Edge already enable PQC by default (Chrome 116+). These scripts **lock** that on with policy so it cannot be turned off in settings. Firefox and Thunderbird need three `user.js` prefs.

## What each script does

| | Chrome | Firefox | Edge | Thunderbird | Outlook |
|---|---|---|---|---|---|
| **Windows** | Policy `PostQuantumKeyAgreementEnabled=1` (HKLM) if v116+ | Merge 3 prefs into default profile `user.js` | Same policy under Microsoft\Edge | Same 3 prefs as Firefox | Enable Schannel TLS 1.3 (TLS 1.2 disable is opt-in) |
| **macOS** | Managed Preference plist | Merge 3 prefs | Managed Preference plist | Merge 3 prefs | n/a — uses OS TLS; no non-MDM switch |
| **Linux** | `/etc/opt/chrome/policies/managed/pqc.json` | Native + Flatpak + Snap profiles | `/etc/opt/edge/policies/managed/pqc.json` | Native + Flatpak + Snap | n/a — no native client; use a browser for OWA |

System-level hardening (also applied by enable-pqc-all)
---------------------------------------------------------
Windows Schannel   enable-pqc-schannel.ps1   Prefers X25519MLKEM768 for ALL Windows TLS clients (Win11 24H2+)
Linux OpenSSL      enable-pqc-openssl.sh     Sets group preference in /etc/ssl/openssl.cnf (OpenSSL 3.5+ only)
SSH client         enable-pqc-ssh.sh/.ps1    KexAlgorithms preference for OpenSSH 9.0+
curl               enable-pqc-curl.sh        ~/.curlrc curves preference (OpenSSL backend only)

## Windows

Run in PowerShell as Administrator:

```
irm https://raw.githubusercontent.com/amoni094/pqc-scripts/main/windows/enable-pqc-all.ps1 | iex
```

## macOS

```
curl -fsSL https://raw.githubusercontent.com/amoni094/pqc-scripts/main/macos/enable-pqc-all.sh | sudo bash
```

## Linux

```
curl -fsSL https://raw.githubusercontent.com/amoni094/pqc-scripts/main/linux/enable-pqc-all.sh | sudo bash
```

The all-script detects what is installed, hardens those apps, and skips the rest. Firefox/Thunderbird are applied as your user even when you use `sudo`. Chrome/Edge policy needs admin/root.

Dry-run (report only):

```
curl -fsSL https://raw.githubusercontent.com/amoni094/pqc-scripts/main/linux/enable-pqc-all.sh | sudo bash -s -- --dry-run
```

On Windows, set `PQC_DRY_RUN=1` before `irm | iex`, or run the `.ps1` from a clone with `--dry-run`.

## Verify

See [verify-pqc.md](verify-pqc.md). Fastest check: open https://pq.cloudflareresearch.com/

## Individual scripts

Only if you want one app. Same URL pattern, file names:

- `windows/enable-pqc-chrome.ps1` `enable-pqc-firefox.ps1` `enable-pqc-edge.ps1` `enable-pqc-thunderbird.ps1` `enable-pqc-outlook.ps1` `enable-pqc-schannel.ps1` `enable-pqc-ssh.ps1`
- `macos/enable-pqc-chrome.sh` … (same app names) plus `enable-pqc-ssh.sh` `enable-pqc-curl.sh`
- `linux/enable-pqc-chrome.sh` … plus `enable-pqc-openssl.sh` `enable-pqc-ssh.sh` `enable-pqc-curl.sh`

## Limitations

- Does **not** encrypt email bodies (PGP / S/MIME).
- The **server** must support TLS 1.3 hybrid KEM or nothing upgrades.
- Outlook on Linux is the web app. Outlook on Mac cannot be forced without MDM.
- Disabling TLS 1.2 for Windows Schannel is machine-wide and off unless you type `DISABLE` (or set `PQC_DISABLE_TLS12=1`).

## What's not covered (yet)

- WireGuard: X25519 only in the protocol; Rosenpass overlay available for advanced users
- Email body encryption (PGP/S/MIME): GnuPG 2.5 PQC experimental, not interoperable yet
- macOS 13-15 system TLS: no non-MDM PQC knob; need macOS 26 (Tahoe) or Homebrew curl/Python with OpenSSL 3.5+
- Package manager signatures: still classical (apt/dnf/pip/npm/cargo)
- Already-harvested traffic (HNDL): past TLS 1.2/classical sessions stay decryptable if the adversary stored them
- TLS 1.2 sessions: hybrid KEM is TLS 1.3-only
- Authentication certificates (RSA/ECDSA WebPKI): signatures are not harvest-now; no ML-DSA roots in browsers yet
- Data at rest, disk encryption, backups
- VPNs other than the Rosenpass overlay on WireGuard
- Firmware / Secure Boot signing
- AI-assisted phishing: PQC does not bind user trust decisions

## Compliance profiles

`enable-pqc-all` and `enterprise/*/check-pqc-status` accept `--profile hybrid|cnsa2|bsi`.

| Profile | Script setting | ANSSI | BSI TR-02102-2 | NSA CNSA 2.0 | NIST IR 8547 |
|---------|----------------|-------|----------------|--------------|--------------|
| hybrid (default) | X25519MLKEM768 / ML-KEM-768 | Acceptable hybrid | Acceptable | Warn (not ML-KEM-1024) | Aligns with current IETF/browser hybrid |
| cnsa2 | Prefer SecP384r1MLKEM1024; AES-256; X25519MLKEM768 is WARN | Stricter than ANSSI hybrid | ML-KEM-1024 allowed | Target (ML-KEM-1024) | Conservative parameter set |
| bsi | Prefer SecP256r1MLKEM768, also X25519MLKEM768 / SecP384r1MLKEM1024 | Adjacent | Primary 2026 recommendation | Partial | Hybrid KEMs listed |

Browser support for ML-KEM-1024 is not yet universal. `cnsa2` warns on enable.

## Tools this compares to

- [post-quantum-check](https://github.com/wkambale/post-quantum-check) — posture scanner; this repo is enablement + audit
- IBM CBOMkit / sonar-cryptography — inventory of crypto assets; `check-crypto-inventory` is a shallow local analog with CycloneDX CBOM
- liboqs / oqs-provider — library implementations; these scripts only configure OS/app policy, they do not ship crypto code

## Further reading

- NIST IR 8547: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- CISA quantum risk: https://www.cisa.gov/topics/risk-management/quantum
- NSA CNSA 2.0 FAQ: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_.PDF
- BSI TR-02102: https://www.bsi.bund.de/dok/TR-02102-en
- ANSSI PQC migration: https://cyber.gouv.fr/publications/avis-de-lanssi-sur-la-migration-vers-la-cryptographie-post-quantique

**LLM-generated PQC code:** LLMs implementing FIPS 203-205 miss timing leaks (PQCImplement-Bench arXiv:2612.03088). Do not use LLM-generated crypto implementations without ACVP + constant-time validation.
