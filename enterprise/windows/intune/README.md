# Intune import (Custom OMA-URI)

1. Intune admin center → **Devices** → **Configuration** → **Create** → **New policy**.
2. Platform: **Windows 10 and later**. Profile type: **Templates** → **Custom**.
3. Add one OMA-URI row per JSON file in this directory:
   - Name / Description / OMA-URI / Data type / Value — copy from the JSON fields (`name`, `description`, `omaUri`, `dataType`, `value`).
4. Assign to a pilot group. Confirm in `chrome://policy` / `edge://policy` that `PostQuantumKeyAgreementEnabled` is **OK**.
5. Schannel: prefer deploying `../gpo/pqc-schannel.ps1` as a **Platform script** (SYSTEM). The OMA-URI in `pqc-schannel-oma-uri.json` is a fallback for the policy ECC curve-order key; it does not disable TLS 1.2.

Do not paste these files into a configuration profile as a blob — Intune wants one setting row per OMA-URI.
