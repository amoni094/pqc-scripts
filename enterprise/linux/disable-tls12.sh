#!/usr/bin/env bash
# Disable TLS 1.2 system-wide (OpenSSL / crypto-policies).
# WARNING: This will break connections to any server that does not support TLS 1.3. Test thoroughly before deploying to production.
# Requires root. Flags: --dry-run / -n  --test-host HOST[:PORT]  --force
# Env: PQC_DRY_RUN=1
set -euo pipefail

PQC_DRY_RUN="${PQC_DRY_RUN:-0}"
TEST_HOST=""
FORCE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run|-n) PQC_DRY_RUN=1; shift ;;
    --force) FORCE=1; shift ;;
    --test-host=*) TEST_HOST="${1#--test-host=}"; shift ;;
    --test-host)
      if [[ $# -lt 2 || "$2" == -* ]]; then
        echo "--test-host requires HOST[:PORT]" >&2
        exit 1
      fi
      TEST_HOST="$2"
      shift 2
      ;;
    --help|-h)
      printf '%s\n' "Usage: $0 [--dry-run] [--test-host HOST[:PORT]] [--force]"
      printf '%s\n' "WARNING: This will break connections to any server that does not support TLS 1.3. Test thoroughly before deploying to production."
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

case "${PQC_DRY_RUN}" in true|yes|YES|TRUE) PQC_DRY_RUN=1 ;; esac
status() { printf '%s\n' "$1|$2"; }

echo "WARNING: This will break connections to any server that does not support TLS 1.3. Test thoroughly before deploying to production." >&2

valid_host() {
  local h=$1
  [[ "$h" =~ ^[A-Za-z0-9._-]+(:[0-9]{1,5})?$ ]] || return 1
  local port=${h##*:}
  if [[ "$h" == *:* ]]; then
    [[ "$port" -ge 1 && "$port" -le 65535 ]] || return 1
  fi
  return 0
}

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

precheck() {
  if [[ -z "$TEST_HOST" ]]; then
    if [[ "$FORCE" -eq 1 ]]; then
      echo "No --test-host; --force skips the TLS 1.2 pre-check." >&2
      return 0
    fi
    echo "Refusing to disable TLS 1.2 without --test-host HOST[:PORT] (or --force)." >&2
    echo "Use --test-host to probe a host you expect to keep working on TLS 1.3, e.g. --test-host cloudflare.com:443" >&2
    status failed "missing --test-host"
    exit 1
  fi
  if ! valid_host "$TEST_HOST"; then
    echo "Invalid --test-host (hostname[:port] only): $TEST_HOST" >&2
    status failed "invalid --test-host"
    exit 1
  fi
  local host="$TEST_HOST" port=443
  if [[ "$TEST_HOST" == *:* ]]; then
    host="${TEST_HOST%:*}"
    port="${TEST_HOST##*:}"
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl not found; cannot run TLS pre-check." >&2
    status failed "openssl missing for pre-check"
    exit 1
  fi
  echo "Pre-check: TLS 1.3 to ${host}:${port}" >&2
  local out=""
  if command -v timeout >/dev/null 2>&1; then
    out="$(echo | timeout 15 openssl s_client -tls1_3 -connect "${host}:${port}" 2>&1 || true)"
  else
    out="$(echo | openssl s_client -tls1_3 -connect "${host}:${port}" 2>&1 || true)"
  fi
  if ! printf '%s\n' "$out" | grep -Eqi 'Protocol  *: *TLSv1\.3'; then
    echo "TLS 1.3 handshake to ${host}:${port} failed. Not disabling TLS 1.2." >&2
    printf '%s\n' "$out" | grep -Ei 'error|alert|Protocol|unable' >&2 || true
    status failed "TLS 1.3 pre-check failed for ${host}:${port}"
    exit 1
  fi
  echo "TLS 1.3 OK. (Hosts that only speak TLS 1.2 will break after this change.)" >&2
}

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    echo "Dry-run: would disable TLS 1.2 as root" >&2
    status applied "dry-run: would disable TLS 1.2"
    exit 0
  fi
  echo "Must run as root (sudo). Aborting." >&2
  status failed "not root"
  exit 1
fi

precheck
family="$(detect_family)"
CNF="/etc/ssl/openssl.cnf"

apply_fedora() {
  if ! command -v update-crypto-policies >/dev/null 2>&1; then
    echo "update-crypto-policies not found." >&2
    status failed "update-crypto-policies missing"
    exit 1
  fi
  local current new
  current="$(update-crypto-policies --show 2>/dev/null || true)"
  case "$current" in
    FIPS|FIPS:*)
      echo "Active crypto policy is $current; not switching to FUTURE." >&2
      status skipped "FIPS crypto policy left unchanged"
      exit 2
      ;;
    FUTURE|FUTURE:*)
      echo "Crypto policy already $current (TLS 1.2 excluded)." >&2
      status applied "already $current"
      exit 0
      ;;
  esac
  new="FUTURE"
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    echo "Dry-run: would run update-crypto-policies --set $new (excludes TLS 1.2)" >&2
    status applied "dry-run: would set $new"
    exit 0
  fi
  update-crypto-policies --set "$new"
  status applied "set $new (TLS 1.2 disabled via crypto policy)"
  exit 0
}

apply_debian() {
  if [[ -L "$CNF" ]]; then
    echo "Refusing to write through symlink: $CNF" >&2
    status failed "openssl.cnf is a symlink"
    exit 1
  fi
  if [[ ! -f "$CNF" ]]; then
    echo "$CNF not found." >&2
    status failed "openssl.cnf missing"
    exit 1
  fi
  if tr -d '\r' < "$CNF" | grep -E '^[[:space:]]*MinProtocol[[:space:]]*=' | grep -q 'TLSv1.3'; then
    echo "$CNF already sets MinProtocol = TLSv1.3" >&2
    status applied "already MinProtocol TLSv1.3"
    exit 0
  fi
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    echo "Dry-run: would backup $CNF and set MinProtocol = TLSv1.3 under [system_default]" >&2
    status applied "dry-run: would set MinProtocol TLSv1.3"
    exit 0
  fi
  if [[ ! -f "${CNF}.pqc.bak" ]]; then
    if [[ -L "${CNF}.pqc.bak" ]]; then
      echo "Refusing symlink backup path" >&2
      status failed "backup is a symlink"
      exit 1
    fi
    cp -a "$CNF" "${CNF}.pqc.bak"
    echo "Backed up $CNF -> ${CNF}.pqc.bak" >&2
  fi
  local tmp
  tmp="$(mktemp "$(dirname "$CNF")/.openssl.cnf.pqc.XXXXXX")" || exit 1
  trap 'rm -f "$tmp"' EXIT
  if ! awk '
    BEGIN { in_sd=0; done=0 }
    { sub(/\r$/, "") }
    /^\[system_default\]/ || /^\[system_default_sect\]/ { in_sd=1; print; next }
    /^\[/ {
      if (in_sd && !done) { print "MinProtocol = TLSv1.3"; done=1 }
      in_sd=0
    }
    in_sd && /^[[:space:]]*MinProtocol[[:space:]]*=/ {
      print "MinProtocol = TLSv1.3"; done=1; next
    }
    { print }
    END {
      if (!done) {
        print ""
        print "[system_default]"
        print "MinProtocol = TLSv1.3"
      }
    }
  ' "$CNF" > "$tmp"; then
    rm -f "$tmp"
    status failed "awk patch failed"
    exit 1
  fi
  if [[ ! -s "$tmp" ]]; then
    rm -f "$tmp"
    status failed "empty openssl.cnf patch"
    exit 1
  fi
  if [[ -L "$CNF" || -d "$CNF" ]]; then
    rm -f "$tmp"
    status failed "openssl.cnf is not a regular file"
    exit 1
  fi
  mv -f "$tmp" "$CNF"
  trap - EXIT
  status applied "set MinProtocol = TLSv1.3 in $CNF"
  exit 0
}

case "$family" in
  fedora) apply_fedora ;;
  debian) apply_debian ;;
  *)
    echo "Unsupported distro (need Fedora/RHEL or Debian/Ubuntu)." >&2
    status skipped "unsupported distro"
    exit 2
    ;;
esac
