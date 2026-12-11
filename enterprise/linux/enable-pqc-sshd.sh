#!/usr/bin/env bash
# Harden OpenSSH *server* KexAlgorithms / HostKeyAlgorithms / Ciphers / MACs.
# Requires root. Flags: --dry-run / -n   Env: PQC_DRY_RUN=1
# HostKeyAlgorithms change will reject ssh-rsa client keys. Ensure all clients use Ed25519 or ECDSA keys first.
set -euo pipefail

PQC_DRY_RUN="${PQC_DRY_RUN:-0}"
for a in "$@"; do
  case "$a" in
    --dry-run|-n) PQC_DRY_RUN=1 ;;
    -h|--help)
      printf '%s\n' "Usage: $0 [--dry-run|-n]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $a" >&2
      exit 1
      ;;
  esac
done
case "${PQC_DRY_RUN}" in true|yes|YES|TRUE) PQC_DRY_RUN=1 ;; esac

status() { printf '%s\n' "$1|$2"; }

echo "WARNING: HostKeyAlgorithms change will reject ssh-rsa client keys. Ensure all clients use Ed25519 or ECDSA keys first." >&2
echo "WARNING: Dropping ssh-rsa does not disconnect currently-authenticated sessions; future logins presenting ssh-rsa keys will fail." >&2

if ! command -v sshd >/dev/null 2>&1 && [[ ! -x /usr/sbin/sshd ]]; then
  echo "sshd not found. Aborting." >&2
  status failed "sshd not found"
  exit 1
fi
SSHD="$(command -v sshd 2>/dev/null || true)"
[[ -n "$SSHD" ]] || SSHD="/usr/sbin/sshd"

ssh_ver_raw="$("$SSHD" -V 2>&1 || ssh -V 2>&1 || true)"
echo "sshd -V: $ssh_ver_raw" >&2
ssh_ver="$(printf '%s\n' "$ssh_ver_raw" | sed -n 's/.*OpenSSH_\([0-9][0-9]*\(\.[0-9][0-9]*\)*\).*/\1/p' | head -n 1)"
if [[ -z "$ssh_ver" ]]; then
  echo "Could not parse OpenSSH version from: $ssh_ver_raw" >&2
  status failed "unparsed sshd version"
  exit 1
fi
major="${ssh_ver%%.*}"
major="${major:-0}"

KEX10="mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256"
KEX9="sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256"
if [[ "$major" -ge 10 ]]; then
  KEX="$KEX10"
elif [[ "$major" -ge 9 ]]; then
  KEX="$KEX9"
else
  echo "OpenSSH < 9.0 — no PQC KexAlgorithms available; upgrade OpenSSH" >&2
  status skipped "OpenSSH $ssh_ver < 9.0"
  exit 2
fi

HOSTKEYS="ssh-ed25519,ecdsa-sha2-nistp256"
CIPHERS="chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"
MACS="hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com"

SSHD_CONFIG="/etc/ssh/sshd_config"
if [[ ! -e "$SSHD_CONFIG" ]]; then
  echo "$SSHD_CONFIG not found." >&2
  status failed "sshd_config missing"
  exit 1
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    echo "Dry-run: would harden $SSHD_CONFIG as root (OpenSSH $ssh_ver)" >&2
    status applied "dry-run: would set sshd PQC algorithms"
    exit 0
  fi
  echo "Must run as root (sudo). Aborting." >&2
  status failed "not root"
  exit 1
fi

ensure_ed25519_host_key() {
  local key=/etc/ssh/ssh_host_ed25519_key
  if [[ -f "$key" && -f "${key}.pub" ]]; then
    echo "Ed25519 host key already present at $key" >&2
    return 0
  fi
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    echo "Dry-run: would generate $key" >&2
    return 0
  fi
  if ! command -v ssh-keygen >/dev/null 2>&1; then
    echo "ssh-keygen not found; skip Ed25519 host key generation" >&2
    return 0
  fi
  ssh-keygen -t ed25519 -f "$key" -N '' -q
  echo "Generated $key" >&2
}
ensure_ed25519_host_key

if [[ -L "$SSHD_CONFIG" ]]; then
  echo "Refusing to write through symlink: $SSHD_CONFIG" >&2
  status failed "sshd_config is a symlink"
  exit 1
fi
if [[ ! -f "$SSHD_CONFIG" ]]; then
  echo "$SSHD_CONFIG is not a regular file" >&2
  status failed "sshd_config is not a regular file"
  exit 1
fi

already() {
  local key=$1 want=$2
  tr -d '\r' < "$SSHD_CONFIG" | grep -E "^[[:space:]]*${key}[[:space:]]+" | grep -Fq "$want"
}

if already KexAlgorithms "$KEX" && already HostKeyAlgorithms "$HOSTKEYS" && already Ciphers "$CIPHERS" && already MACs "$MACS"; then
  echo "$SSHD_CONFIG already has the desired algorithm lists." >&2
  status applied "already set (OpenSSH $ssh_ver)"
  exit 0
fi

if [[ "$PQC_DRY_RUN" == "1" ]]; then
  echo "Dry-run: would backup $SSHD_CONFIG, set KexAlgorithms/HostKeyAlgorithms/Ciphers/MACs, sshd -t, then reload" >&2
  status applied "dry-run: would harden sshd"
  exit 0
fi

BAK="${SSHD_CONFIG}.pqc.bak"
ROLLBACK="${SSHD_CONFIG}.pqc.rollback"
if [[ -L "$BAK" || -L "$ROLLBACK" ]]; then
  echo "Refusing to write through symlink backup path" >&2
  status failed "backup path is a symlink"
  exit 1
fi
if [[ ! -f "$BAK" ]]; then
  cp -a "$SSHD_CONFIG" "$BAK"
  echo "Backed up $SSHD_CONFIG -> $BAK" >&2
fi
cp -a "$SSHD_CONFIG" "$ROLLBACK"

DIR="$(dirname "$SSHD_CONFIG")"
tmp="$(mktemp "$DIR/.sshd_config.pqc.XXXXXX")" || exit 1
trap 'rm -f "$tmp"' EXIT
chmod --reference="$SSHD_CONFIG" "$tmp" 2>/dev/null || chmod 600 "$tmp"

if ! awk -v kex="$KEX" -v hk="$HOSTKEYS" -v cip="$CIPHERS" -v macs="$MACS" '
  BEGIN { seen_kex=0; seen_hk=0; seen_cip=0; seen_mac=0 }
  { sub(/\r$/, "") }
  /^[[:space:]]*KexAlgorithms[[:space:]]+/ {
    print "KexAlgorithms " kex; seen_kex=1; next
  }
  /^[[:space:]]*HostKeyAlgorithms[[:space:]]+/ {
    print "HostKeyAlgorithms " hk; seen_hk=1; next
  }
  /^[[:space:]]*Ciphers[[:space:]]+/ {
    print "Ciphers " cip; seen_cip=1; next
  }
  /^[[:space:]]*MACs[[:space:]]+/ {
    print "MACs " macs; seen_mac=1; next
  }
  { print }
  END {
    if (!seen_kex) print "KexAlgorithms " kex
    if (!seen_hk) print "HostKeyAlgorithms " hk
    if (!seen_cip) print "Ciphers " cip
    if (!seen_mac) print "MACs " macs
  }
' "$SSHD_CONFIG" > "$tmp"; then
  rm -f "$tmp"
  echo "Failed to patch $SSHD_CONFIG" >&2
  status failed "awk patch failed"
  exit 1
fi

if [[ ! -s "$tmp" ]]; then
  rm -f "$tmp"
  echo "Refusing to replace $SSHD_CONFIG with empty patch" >&2
  status failed "empty sshd_config patch"
  exit 1
fi

if [[ -L "$SSHD_CONFIG" || -d "$SSHD_CONFIG" ]]; then
  rm -f "$tmp"
  echo "Refusing to replace non-regular file: $SSHD_CONFIG" >&2
  status failed "sshd_config is not a regular file"
  exit 1
fi

mv -f "$tmp" "$SSHD_CONFIG"
trap - EXIT

if ! "$SSHD" -t -f "$SSHD_CONFIG"; then
  echo "sshd -t failed; restoring $ROLLBACK" >&2
  if [[ -f "$ROLLBACK" && ! -L "$ROLLBACK" ]]; then
    cp -a "$ROLLBACK" "$SSHD_CONFIG"
  else
    echo "Rollback copy missing or not a regular file." >&2
    status failed "sshd -t failed; rollback copy unavailable"
    exit 1
  fi
  if ! "$SSHD" -t -f "$SSHD_CONFIG"; then
    echo "sshd -t still fails after restoring $ROLLBACK" >&2
    status failed "sshd -t failed; rollback restored but still invalid"
    exit 1
  fi
  status failed "sshd -t failed; rolled back and re-tested OK"
  exit 1
fi

reloaded=0
if command -v systemctl >/dev/null 2>&1; then
  if systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null; then
    reloaded=1
  fi
fi
if [[ "$reloaded" -eq 0 ]] && command -v service >/dev/null 2>&1; then
  service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || true
  reloaded=1
fi
if [[ "$reloaded" -eq 0 ]]; then
  echo "Config valid but could not reload sshd; reload manually." >&2
fi

echo "Updated $SSHD_CONFIG (OpenSSH $ssh_ver). Classical KEX fallbacks kept." >&2
status applied "sshd PQC algorithms (OpenSSH $ssh_ver)"
exit 0
