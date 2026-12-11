# Enterprise PQC scripts — residual LOW issues

Documented after the cold adversarial review. HIGH/MEDIUM items were fixed in-place.

- Firefox MDM (`macos/mdm/pqc-firefox.mobileconfig`) uses PayloadType `com.mozilla.firefox`. Firefox does not officially consume enterprise policies from a configuration profile; `/Library/Application Support/Firefox/policies/policies.json` is the supported path. The profile is harmless if ignored.
- ADMX files declare `using prefix="windows"` (`Microsoft.Policies.Windows`) but never reference `windows:` elements. Harmless unused import.
- Firefox ADMX `disabledValue` of SSLVersionMin is `tls1`, which is a harsh revert if an admin disables the policy.
- Linux `check-pqc-status.sh` sources `/etc/os-release` (trusted local file). A compromised os-release could inject shell; that is outside this suite's threat model.
- Windows `disable-tls12.ps1` TLS 1.3 pre-check uses `SslStream` with a callback that accepts any server certificate (`{ $true }`). It only proves a TLS 1.3 handshake is possible, not that the peer is authentic.
- `valid_host` / `Test-ValidHost` reject IPv6 literals (`[2001:db8::1]:443`).
- Ansible `changed_when` for Firefox uses `search('applied\\|')`, which can match unrelated stdout containing `applied|`.
- Windows `check-pqc-status.ps1` does not inspect `ALL_PROXY`/`all_proxy` (Linux/macOS do).
- macOS `check-pqc-status.sh` has no OpenSSL Groups check (Apple does not ship a system OpenSSL PQC lever).
- Dry-run without root/admin still prints warnings but skips the live TLS 1.3 pre-check on Linux when not root.
- Intune Chrome/Edge OMA-URI Custom policies require the matching ADMX to be ingested first (or use Settings catalog). The JSON comments document this.
- `PayloadRemovalDisallowed` is false on MDM profiles, so a local admin can remove them if MDM does not re-assert.
- Audit scripts execute `google-chrome --version` / `microsoft-edge --version` (read-only version probe, not a write).
- `sshd` `already()` uses `grep -Fq` substring match; a comment containing the algorithm list could false-positive as already-applied.
- `deploy-gpo.ps1` copies ADMX into `%SystemRoot%\PolicyDefinitions` on the machine running the script (must be a DC or a station with the central store mounted).
- Firefox `policies.json` on a host without Firefox is harmless (directory may not exist until the playbook/script creates it).
- Windows Edge audit looks under Program Files (x86) then Program Files only, not per-user installs.
- Linux OpenSSL Groups check does not follow `openssl.cnf` `.include` files beyond the crypto-policies backend path.
- TLS 1.2 disable warnings are a single stderr/`Write-Warning` line plus the file header, not a boxed banner.
- Schannel Intune OMA-URI is a best-effort mapping of Cryptography.admx `SSLCurveOrder`; prefer `pqc-schannel.ps1` as a SYSTEM remediation if the CSP rejects the XML.
