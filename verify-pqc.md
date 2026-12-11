# Verify PQC is actually negotiated

Prefs and policies only prove the **client will offer** hybrid KEM. They do not prove the peer accepted it. Restart the app after running a script, then observe a handshake.

## Fastest: in a browser

Open https://pq.cloudflareresearch.com/

The page prints the negotiated group. Success looks like `X25519MLKEM768` (also shown as `mlkem768x25519`).

If you see only `X25519` or `P-256`, the client did not offer hybrid KEM, or the path to Cloudflare did not select it.

## Firefox DevTools

There is **no** top-level Security tab (that is Chrome’s layout).

Network → pick any `https` request → **Security** sub-panel → Key Exchange Group. Expect `mlkem768x25519` / `X25519MLKEM768`.

Prefs only load at process start. `user.js` edits do nothing until Firefox/Thunderbird is fully quit and reopened.

Confirm the prefs landed:

```
grep -E 'enable_kyber|tls.version' <profile>/user.js
```

`security.tls.version.min` = 3 means TLS **1.2** minimum (4 = TLS 1.3). PQC KEX is 1.3-only; 1.2 remains so mail hosts that cannot do 1.3 still connect.

## Chrome / Edge

`chrome://policy` (or `edge://policy`) should list `PostQuantumKeyAgreementEnabled` = true.

Then use the Cloudflare page above, or DevTools → Security on a request.

## OpenSSL (OS stack, not the browser)

Browsers bundle NSS or BoringSSL. This check is the platform TLS library, useful for curl and some native apps:

```
echo | openssl s_client -connect cloudflare.com:443 \
  -groups X25519MLKEM768:X25519:P-256 2>&1 \
  | grep -iE "Negotiated TLS1.3 group|Protocol|Cipher"
```

Success:

```
Negotiated TLS1.3 group: X25519MLKEM768
Protocol: TLSv1.3
```

If the hybrid group list fails and a classic-only list works, that is a **peer** fact, not a client defect.

## Thunderbird

Same three prefs as Firefox. Confirm `user.js` in the profile that actually has accounts (`prefs.js` contains `mail.accountmanager.accounts`). Restart Thunderbird. There is no in-app “negotiated group” UI; IMAP/SMTP PQC only happens if **that server** speaks TLS 1.3 hybrid KEM (most do not yet).

## Outlook

- **Windows:** Schannel. TLS 1.3 client is enabled by the script. Hybrid ML-KEM in Schannel is expected on Windows 11 build 26100+ (24H2) when the peer supports it. Browsers are unaffected by Schannel keys.
- **macOS:** Network.framework. This repo cannot force the group without MDM. Check macOS version (13+) and keep the OS updated.
- **Linux:** no native Outlook; verify in the browser you use for Outlook on the web.

## Email bodies

None of these scripts wrap message content. S/MIME and OpenPGP are separate.

## Automated verification

Read-only audits (no writes):

- `enterprise/linux/check-pqc-status.sh`, `enterprise/macos/check-pqc-status.sh`, `enterprise/windows/check-pqc-status.ps1`
  - `--format json|human|siem|sarif|cyclonedx` (default json)
  - `--profile hybrid|cnsa2|bsi`
- `linux/check-crypto-inventory.sh`, `macos/check-crypto-inventory.sh`, `windows/check-crypto-inventory.ps1`
  - `--format json|human|sarif|cyclonedx`

SARIF is OASIS 2.1.0. CycloneDX CBOM is spec 1.5 (`type: cryptographic-asset`).

## Compliance profiles

- **hybrid** (default): IETF/browser X25519MLKEM768 / ML-KEM-768 is PASS.
- **cnsa2**: ML-KEM-1024 / SecP384r1MLKEM1024 is PASS; X25519MLKEM768 is WARN (not fully CNSA 2.0); AES-256 required.
- **bsi**: PASS if any of X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024.

## TLS live probe

`check-pqc-status` runs a 5s-capped probe:

```
echo | openssl s_client -connect pq.cloudflareresearch.com:443 -groups X25519MLKEM768:X25519
```

Expected negotiated group:

- hybrid: `X25519MLKEM768`
- bsi: `X25519MLKEM768` or `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`
- cnsa2: `SecP384r1MLKEM1024` preferred; hybrid still common on the public web

Missing openssl, timeout, or offline → SKIP, not FAIL.

## What PQC does NOT cover

- Already-harvested traffic (HNDL): classical sessions recorded earlier stay decryptable later
- TLS 1.2: no hybrid KEM
- Auth certs (RSA/ECDSA): not harvest-now; ML-DSA not in WebPKI
- Email body (S/MIME, OpenPGP)
- Data at rest
- VPNs (WireGuard remains X25519 unless Rosenpass)
- Firmware / Secure Boot signing
- AI-assisted phishing: crypto does not bind the user's trust decision

## Known CVEs in PQC implementations

| ID | One line | Patch status |
|----|----------|----------------|
| KyberSlash | Division timing in Kyber/ML-KEM reference-class code | Patched in ml-kem 0.3.7+ and major libraries by 2025 |
| CVE-2024-37880 | Kyber ref impl timing with LLVM Clang 18.x | Patched (pq-crystals/kyber) |
| CVE-2026-10097 | ML-KEM-1024 AVX2 implicit-rejection bug (wolfSSL) | Patched upstream |
| CVE-2026-22705 | ML-DSA RustCrypto division timing | Patched in ml-dsa 0.11.0+ |
| CVE-2025-15469 | openssl dgst 16MB truncation on 3.5–3.6 | Patched in 3.5.5+ / 3.6.1+ |

These scripts do not vendor crypto code; keep OS/library packages updated.

## CRQC timeline uncertainty

GRI 2024 expert survey: roughly 34% chance RSA-2048 is breakable within 10 years (optimistic tail). NIST IR 8547 and NSA CNSA 2.0 (2030 target) are **migration deadlines**, not a consensus CRQC date. There is no agreed “Q-day”.
