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
