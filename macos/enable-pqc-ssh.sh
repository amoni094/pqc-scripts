#!/usr/bin/env bash
# Prefer PQC key-exchange algorithms in the OpenSSH client (macOS).
# Identical logic to linux/enable-pqc-ssh.sh — macOS bash is fine.
# macOS 13+ ships OpenSSH 9.x so the sntrup761 path is expected.
# macOS 15+ may ship OpenSSH 10.x with mlkem768x25519-sha256 available (and
# sometimes default); this script still pins the preference list explicitly.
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

assert_no_draft_kyber() {
  local f=$1
  [[ -n "$f" && -f "$f" && ! -L "$f" && -r "$f" ]] || return 0
  if grep -Eiq 'X25519Kyber768Draft00|x25519_kyber768' "$f" 2>/dev/null; then
    echo "BUG: Draft Kyber name in generated config — this is a script error, not a user error. Please report at https://github.com/amoni094/pqc-scripts/issues" >&2
    exit 1
  fi
  if grep -Ei 'kyber768' "$f" 2>/dev/null | grep -Eiv 'mlkem|ML-KEM' | grep -Eq .; then
    echo "BUG: Draft Kyber name in generated config — this is a script error, not a user error. Please report at https://github.com/amoni094/pqc-scripts/issues" >&2
    exit 1
  fi
}

if ! command -v ssh >/dev/null 2>&1; then
  echo "ssh not found. Skipping." >&2
  status skipped "ssh not found"
  exit 2
fi

ssh_ver_raw="$(ssh -V 2>&1 || true)"
echo "ssh -V: $ssh_ver_raw" >&2
ssh_ver="$(printf '%s\n' "$ssh_ver_raw" | sed -n 's/.*OpenSSH_\([0-9][0-9]*\(\.[0-9][0-9]*\)*\).*/\1/p' | head -n 1)"
if [[ -z "$ssh_ver" ]]; then
  echo "Could not parse OpenSSH version from: $ssh_ver_raw" >&2
  status failed "unparsed ssh version"
  exit 1
fi

major="${ssh_ver%%.*}"
rest="${ssh_ver#*.}"
minor="${rest%%.*}"
[[ "$major" == "$ssh_ver" ]] && minor=0
major="${major:-0}"
minor="${minor:-0}"

KEX10="mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256"
KEX9="sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256"

if [[ "$major" -gt 10 ]] || { [[ "$major" -eq 10 ]]; }; then
  KEX="$KEX10"
elif [[ "$major" -eq 9 ]]; then
  KEX="$KEX9"
else
  echo "OpenSSH < 9.0 — no PQC KexAlgorithms available; upgrade OpenSSH" >&2
  status skipped "OpenSSH $ssh_ver < 9.0"
  exit 0
fi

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

ensure_ssh_dir() {
  local dir="$1" owner="$2"
  if [[ -L "$dir" ]]; then
    echo "Refusing symlink ssh dir: $dir" >&2
    return 1
  fi
  if [[ ! -d "$dir" ]]; then
    if [[ "$PQC_DRY_RUN" == "1" ]]; then
      echo "Dry-run: would mkdir -m 700 $dir" >&2
      return 0
    fi
    mkdir -p -m 700 "$dir"
    if [[ "${EUID:-$(id -u)}" -eq 0 && "$owner" != "root" ]]; then
      chown "$owner:" "$dir" 2>/dev/null || chown "$owner" "$dir" 2>/dev/null || true
    fi
  else
    chmod 700 "$dir" 2>/dev/null || true
  fi
}

kex_already() {
  local file="$1"
  [[ -f "$file" ]] || return 1
  tr -d '\r' < "$file" | grep -E '^[[:space:]]*KexAlgorithms[[:space:]]+' | grep -Fq "$KEX"
}

patch_ssh_config() {
  local file="$1" owner="$2"
  local tmp dir
  dir="$(dirname "$file")"
  ensure_ssh_dir "$dir" "$owner" || return 1
  if [[ -e "$file" || -L "$file" ]]; then
    if [[ -L "$file" ]]; then echo "Refusing to write through symlink: $file" >&2; return 1; fi
    if [[ ! -f "$file" ]]; then echo "ssh config is not a regular file: $file" >&2; return 1; fi
  fi
  if kex_already "$file"; then
    echo "$file already has the desired KexAlgorithms." >&2
    return 0
  fi
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    echo "Dry-run: would set KexAlgorithms in $file" >&2
    return 0
  fi
  tmp="$(mktemp "${TMPDIR:-/tmp}/pqc-ssh.XXXXXX")" || return 1
  if [[ ! -f "$file" ]]; then
    printf 'Host *\n    KexAlgorithms %s\n' "$KEX" > "$tmp" || { rm -f "$tmp"; return 1; }
  else
    if ! awk -v kex="$KEX" '
      BEGIN { in_star=0; have=0; done=0 }
      { sub(/\r$/, "") }
      /^[Hh]ost[[:space:]]+\*[[:space:]]*$/ {
        if (!done) in_star=1
        print
        next
      }
      /^[Hh]ost[[:space:]]+/ {
        if (in_star && !have) {
          print "    KexAlgorithms " kex
          have=1; done=1
        }
        in_star=0
        print
        next
      }
      in_star && /^[[:space:]]*KexAlgorithms[[:space:]]+/ {
        print "    KexAlgorithms " kex
        have=1; done=1
        next
      }
      { print }
      END {
        if (in_star && !have) {
          print "    KexAlgorithms " kex
          have=1; done=1
        }
        if (!done) {
          print ""
          print "Host *"
          print "    KexAlgorithms " kex
        }
      }
    ' "$file" > "$tmp"; then
      rm -f "$tmp"
      echo "Failed to patch $file" >&2
      return 1
    fi
  fi
  if [[ ! -s "$tmp" ]]; then
    rm -f "$tmp"
    echo "Refusing to replace $file with empty patch" >&2
    return 1
  fi
  if [[ -L "$file" || -d "$file" ]]; then
    rm -f "$tmp"
    echo "Refusing to replace non-regular file: $file" >&2
    return 1
  fi
  mv -f "$tmp" "$file"
  chmod 600 "$file" 2>/dev/null || true
  if [[ "${EUID:-$(id -u)}" -eq 0 && "$owner" != "root" ]]; then
    chown "$owner:" "$file" 2>/dev/null || chown "$owner" "$file" 2>/dev/null || true
  fi
  assert_no_draft_kyber "$file"
  echo "Updated $file" >&2
}

HOME_DIR="$(target_home)"
OWNER="$(target_user)"
USER_CFG="${HOME_DIR}/.ssh/config"
patch_ssh_config "$USER_CFG" "$OWNER"

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  SYS_CFG="/etc/ssh/ssh_config"
  if [[ -e "$SYS_CFG" || -d /etc/ssh ]]; then
    patch_ssh_config "$SYS_CFG" "root"
  fi
fi

echo "Classical fallbacks (curve25519-sha256) are kept — do not remove them or old servers will fail" >&2

echo "Verify:" >&2
ssh -G localhost 2>/dev/null | grep -i kexalgorithms >&2 || echo "verify manually: ssh -G <host> | grep kex" >&2

if [[ "$PQC_DRY_RUN" == "1" ]]; then
  status applied "dry-run: would set KexAlgorithms (OpenSSH $ssh_ver)"
else
  status applied "KexAlgorithms for OpenSSH $ssh_ver"
fi
exit 0
