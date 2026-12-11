#!/usr/bin/env bash
# Prefer PQC groups for Homebrew curl via ~/.curlrc (OpenSSL 3.5+).
# macOS system curl uses SecureTransport and has no group knob.
# Flags: --dry-run / -n   Env: PQC_DRY_RUN=1
set -euo pipefail

PQC_DRY_RUN="${PQC_DRY_RUN:-0}"
for a in "$@"; do
  case "$a" in
    --dry-run|-n) PQC_DRY_RUN=1 ;;
  esac
done
case "${PQC_DRY_RUN}" in true|yes|YES|TRUE) PQC_DRY_RUN=1 ;; esac

status() { printf '%s\n' "$1|$2"; }

target_home() {
  if [[ "${EUID:-$(id -u)}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    local h=""
    if command -v dscl >/dev/null 2>&1; then
      h="$(dscl . -read "/Users/${SUDO_USER}" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
    fi
    if [[ -z "$h" ]] && command -v getent >/dev/null 2>&1; then
      h="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    fi
    if [[ -n "$h" ]]; then
      printf '%s\n' "$h"
      return
    fi
  fi
  printf '%s\n' "${HOME}"
}

target_user() {
  if [[ "${EUID:-$(id -u)}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    printf '%s\n' "$SUDO_USER"
  else
    printf '%s\n' "${USER:-$(id -un)}"
  fi
}

CURL_BIN=""
for c in /opt/homebrew/opt/curl/bin/curl /usr/local/opt/curl/bin/curl; do
  if [[ -x "$c" ]]; then
    CURL_BIN="$c"
    break
  fi
done

if [[ -z "$CURL_BIN" ]]; then
  echo "macOS system curl uses SecureTransport — no PQC group knob. Install Homebrew curl (brew install curl) linked to OpenSSL 3.5+ for PQC support." >&2
  status skipped "SecureTransport system curl"
  exit 2
fi

ver_line="$("$CURL_BIN" -V 2>&1 | head -n 1)"
echo "$CURL_BIN: $ver_line" >&2

backend=""
case "$ver_line" in
  *LibreSSL*) backend="libressl" ;;
  *OpenSSL*) backend="openssl" ;;
  *GnuTLS*) backend="gnutls" ;;
  *SecureTransport*) backend="securetransport" ;;
  *) backend="other" ;;
esac

if [[ "$backend" == "gnutls" ]]; then
  echo "GnuTLS backend — PQC group config via /etc/gnutls/config if supported; run gnutls-cli -l | grep -i kem to check" >&2
  status skipped "GnuTLS backend"
  exit 2
fi

if [[ "$backend" == "libressl" ]]; then
  echo "LibreSSL backend — X25519MLKEM768 groups are OpenSSL 3.5+ only. Skipping." >&2
  status skipped "LibreSSL backend"
  exit 2
fi

if [[ "$backend" != "openssl" ]]; then
  echo "curl SSL backend: $ver_line — no PQC group knob available" >&2
  status skipped "no PQC group knob"
  exit 2
fi

ossl=""
linked="$(printf '%s\n' "$ver_line" | sed -n 's/.*OpenSSL\/\([0-9][0-9.]*\).*/\1/p')"
if [[ -n "$linked" ]]; then
  ossl="$linked"
elif command -v openssl >/dev/null 2>&1; then
  ossl="$(openssl version 2>/dev/null | awk '{print $2}')"
  ossl="${ossl%%[^0-9.]*}"
fi
if [[ -z "$ossl" ]] || ! printf '%s\n' "3.5.0" "$ossl" | sort -V | head -n 1 | grep -qx "3.5.0"; then
  echo "OpenSSL ${ossl:-unknown} < 3.5 — Homebrew curl cannot prefer X25519MLKEM768. Skipping." >&2
  status skipped "OpenSSL ${ossl:-unknown} < 3.5"
  exit 2
fi

case "${PQC_PROFILE:-hybrid}" in
  cnsa2) CURVES="curves = SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256" ;;
  bsi) CURVES="curves = SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-256" ;;
  *) CURVES="curves = X25519MLKEM768:X25519:P-256" ;;
esac
CURLRC="$(target_home)/.curlrc"
OWNER="$(target_user)"

if [[ -f "$CURLRC" ]] && tr -d '\r' < "$CURLRC" | grep -E '^[[:space:]]*curves[[:space:]]*=' | grep -q 'X25519MLKEM768'; then
  echo "$CURLRC already sets curves to X25519MLKEM768." >&2
  status applied "already set in ~/.curlrc"
  exit 0
fi

if [[ "$PQC_DRY_RUN" == "1" ]]; then
  echo "Dry-run: would write $CURVES to $CURLRC" >&2
  status applied "dry-run: would set ~/.curlrc curves"
  exit 0
fi

if [[ -e "$CURLRC" || -L "$CURLRC" ]]; then
  if [[ -L "$CURLRC" ]]; then echo "Refusing to write through symlink: $CURLRC" >&2; status failed "symlink ~/.curlrc"; exit 1; fi
  if [[ ! -f "$CURLRC" ]]; then echo ".curlrc is not a regular file: $CURLRC" >&2; status failed "not a file"; exit 1; fi
fi

tmp="$(mktemp "${TMPDIR:-/tmp}/pqc-curlrc.XXXXXX")" || exit 1
if [[ -f "$CURLRC" ]]; then
  tr -d '\r' < "$CURLRC" | grep -E -v '^[[:space:]]*curves[[:space:]]*=' > "$tmp" || true
else
  : > "$tmp" || { rm -f "$tmp"; exit 1; }
fi
printf '%s\n' "$CURVES" >> "$tmp" || { rm -f "$tmp"; exit 1; }
if [[ -L "$CURLRC" || -d "$CURLRC" ]]; then
  rm -f "$tmp"
  echo "Refusing to replace non-regular file: $CURLRC" >&2
  status failed "not a regular file"
  exit 1
fi
mv -f "$tmp" "$CURLRC"
chmod 600 "$CURLRC" 2>/dev/null || true
if [[ "${EUID:-$(id -u)}" -eq 0 && "$OWNER" != "root" ]]; then
  chown "$OWNER:" "$CURLRC" 2>/dev/null || chown "$OWNER" "$CURLRC" 2>/dev/null || true
fi
if grep -Eiq 'X25519Kyber768Draft00|x25519_kyber768' "$CURLRC" 2>/dev/null || \
   grep -Ei 'kyber768' "$CURLRC" 2>/dev/null | grep -Eiv 'mlkem|ML-KEM' | grep -Eq .; then
  echo "BUG: Draft Kyber name in generated config — this is a script error, not a user error. Please report at https://github.com/amoni094/pqc-scripts/issues" >&2
  exit 1
fi
echo "Updated $CURLRC (for $CURL_BIN)" >&2
status applied "set ~/.curlrc curves (OpenSSL $ossl)"
exit 0
