#!/usr/bin/env bash
# Prefer X25519MLKEM768 in the system OpenSSL policy (OpenSSL 3.5+ only).
# Does NOT replace libssl. Requires root.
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

if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl not found. Aborting." >&2
  status failed "openssl not found"
  exit 1
fi

openssl_id="$(openssl version 2>/dev/null | awk '{print $1}')"
openssl_ver="$(openssl version 2>/dev/null | awk '{print $2}')"
openssl_ver="${openssl_ver%%[^0-9.]*}"
if [[ "$openssl_id" != "OpenSSL" ]]; then
  echo "Not OpenSSL (${openssl_id:-unknown} ${openssl_ver:-}). Skipping system policy." >&2
  status skipped "not OpenSSL (${openssl_id:-unknown})"
  exit 2
fi
if [[ -z "$openssl_ver" ]]; then
  echo "Could not parse openssl version. Aborting." >&2
  status failed "unparsed openssl version"
  exit 1
fi

if ! printf '%s\n' "3.5.0" "$openssl_ver" | sort -V | head -n 1 | grep -qx "3.5.0"; then
  echo "OpenSSL $openssl_ver < 3.5.0 — skip (DO NOT replace libssl). Need 3.5+ for X25519MLKEM768 groups." >&2
  status skipped "OpenSSL $openssl_ver < 3.5.0"
  exit 2
fi

detect_family() {
  local id="" like=""
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    id="${ID:-}"
    like="${ID_LIKE:-}"
  fi
  case "$id" in
    fedora|rhel|centos|rocky|almalinux|ol|amzn) echo fedora; return ;;
    debian|ubuntu|linuxmint|pop|raspbian) echo debian; return ;;
  esac
  case " $like " in
    *" fedora "*|*" rhel "*|*" centos "*) echo fedora; return ;;
    *" debian "*) echo debian; return ;;
  esac
  echo unknown
}

family="$(detect_family)"
PQC_PROFILE="${PQC_PROFILE:-hybrid}"
case "$PQC_PROFILE" in
  cnsa2)
    GROUPS_LINE="SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256"
    echo "WARNING: profile=cnsa2 prefers SecP384r1MLKEM1024; browser support for ML-KEM-1024 is not yet universal." >&2
    ;;
  bsi)
    GROUPS_LINE="SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-256"
    echo "Profile bsi: preferring SecP256r1MLKEM768 (BSI TR-02102)." >&2
    ;;
  *) GROUPS_LINE="X25519MLKEM768:X25519:P-256" ;;
esac
PMOD="/etc/crypto-policies/policies/modules/PQC.pmod"
PMOD_BODY="set_tls_groups@OPENSSL = ${GROUPS_LINE}"
CNF="/etc/ssl/openssl.cnf"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    echo "Dry-run: would apply OpenSSL $openssl_ver policy ($family) as root" >&2
    status applied "dry-run: would set OpenSSL PQC policy"
    exit 0
  fi
  echo "Must run as root (sudo). Aborting." >&2
  status failed "not root"
  exit 1
fi

verify_neg() {
  echo "Verify (openssl s_client cloudflare.com:443):" >&2
  if command -v timeout >/dev/null 2>&1; then
    echo | timeout 15 openssl s_client -connect cloudflare.com:443 2>&1 | grep -i 'negotiated\|group' >&2 || echo "verify failed (network or peer); check manually" >&2
  else
    echo | openssl s_client -connect cloudflare.com:443 2>&1 | grep -i 'negotiated\|group' >&2 || echo "verify failed (network or peer); check manually" >&2
  fi
}

apply_fedora() {
  local current=""
  if command -v update-crypto-policies >/dev/null 2>&1; then
    current="$(update-crypto-policies --show 2>/dev/null || true)"
  else
    echo "update-crypto-policies not found." >&2
    status failed "update-crypto-policies missing"
    exit 1
  fi
  case "$current" in
    FIPS|FIPS:*)
      echo "Active crypto policy is $current; not mixing PQC module." >&2
      status skipped "FIPS crypto policy left unchanged"
      exit 2
      ;;
  esac
  local already=0 new="$current"
  if [[ "$current" != *PQC* ]]; then
    if [[ -n "$current" ]]; then
      new="${current}:PQC"
    else
      new="DEFAULT:PQC"
    fi
  fi
  if [[ -f "$PMOD" ]] && grep -qxF "$PMOD_BODY" "$PMOD" 2>/dev/null; then
    if [[ "$current" == *PQC* ]]; then
      already=1
    fi
  fi
  if [[ "$already" -eq 1 ]]; then
    echo "Crypto policy already ${current} with X25519MLKEM768." >&2
    verify_neg
    status applied "already ${current}"
    exit 0
  fi
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    echo "Dry-run: would write $PMOD" >&2
    echo "Dry-run: would run update-crypto-policies --set $new" >&2
    status applied "dry-run: would set $new"
    exit 0
  fi
  mkdir -p "$(dirname "$PMOD")"
  if [[ -L "$PMOD" ]]; then
    echo "Refusing to write through symlink: $PMOD" >&2
    status failed "PQC.pmod is a symlink"
    exit 1
  fi
  printf '%s\n' "$PMOD_BODY" > "$PMOD"
  assert_no_draft_kyber "$PMOD"
  update-crypto-policies --set "$new"
  verify_neg
  status applied "set $new (X25519MLKEM768)"
  exit 0
}

cnf_has_groups() {
  tr -d '\r' < "$CNF" 2>/dev/null | grep -E '^[[:space:]]*Groups[[:space:]]*=' | grep -q 'X25519MLKEM768' || return 1
}

patch_debian_cnf() {
  local tmp
  if [[ -L "$CNF" ]]; then
    echo "Refusing to write through symlink: $CNF" >&2
    status failed "openssl.cnf is a symlink"
    exit 1
  fi
  if [[ -d "$CNF" ]]; then
    echo "openssl.cnf path is a directory: $CNF" >&2
    status failed "openssl.cnf is a directory"
    exit 1
  fi
  tmp="$(mktemp "${TMPDIR:-/tmp}/pqc-openssl.XXXXXX")" || exit 1
  trap 'rm -f "$tmp"' EXIT
  if cnf_has_groups; then
    echo "$CNF already sets Groups to X25519MLKEM768." >&2
    rm -f "$tmp"
    verify_neg
    status applied "already set in openssl.cnf"
    exit 0
  fi
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    echo "Dry-run: would backup $CNF and set Groups = $GROUPS_LINE" >&2
    rm -f "$tmp"
    status applied "dry-run: would patch openssl.cnf"
    exit 0
  fi
  if [[ ! -f "${CNF}.pqc.bak" ]]; then
    cp -a "$CNF" "${CNF}.pqc.bak"
    echo "Backed up $CNF -> ${CNF}.pqc.bak" >&2
  fi
  if ! awk -v groups="$GROUPS_LINE" '
    BEGIN { in_sd=0; done=0; saw_ssl_conf=0 }
    { sub(/\r$/, "") }
    /^\[system_default\]/ || /^\[system_default_sect\]/ {
      in_sd=1; print; next
    }
    /^\[/ {
      if (in_sd && !done) { print "Groups = " groups; done=1 }
      in_sd=0
    }
    in_sd && /^[[:space:]]*Groups[[:space:]]*=/ {
      print "Groups = " groups; done=1; next
    }
    /^\[ssl_conf\]/ { saw_ssl_conf=1 }
    { print }
    END {
      if (!done) {
        if (saw_ssl_conf) print ""
        print "[system_default]"
        print "Groups = " groups
      }
    }
  ' "$CNF" > "$tmp"; then
    rm -f "$tmp"
    echo "Failed to patch $CNF" >&2
    status failed "awk patch failed"
    exit 1
  fi
  if [[ ! -s "$tmp" ]]; then
    rm -f "$tmp"
    echo "Refusing to replace $CNF with empty patch output" >&2
    status failed "empty openssl.cnf patch"
    exit 1
  fi
  if [[ -L "$CNF" || -d "$CNF" ]]; then
    rm -f "$tmp"
    echo "Refusing to replace non-regular file: $CNF" >&2
    status failed "openssl.cnf is not a regular file"
    exit 1
  fi
  mv -f "$tmp" "$CNF"
  trap - EXIT
  assert_no_draft_kyber "$CNF"
  verify_neg
  status applied "set Groups in $CNF"
  exit 0
}

case "$family" in
  fedora) apply_fedora ;;
  debian)
    if [[ ! -f "$CNF" ]]; then
      echo "$CNF not found." >&2
      status failed "$CNF missing"
      exit 1
    fi
    patch_debian_cnf
    ;;
  *)
    echo "Unsupported distro for system OpenSSL policy (need Fedora/RHEL or Debian/Ubuntu)." >&2
    status skipped "unsupported distro"
    exit 2
    ;;
esac
