#!/usr/bin/env bash
# Detect installed browsers/mail apps and apply PQC hardening to each.
# Skips missing apps. Outlook is n/a on Linux.
# Pipe-safe. Prefer: curl -fsSL .../linux/enable-pqc-all.sh | sudo bash
# Flags: --dry-run / -n   --verbose / -v
# Piped flags: curl ... | sudo bash -s -- --dry-run
set -euo pipefail

pqc_load_common() {
  local src="${BASH_SOURCE[0]:-}" here="" tmp url
  if [[ -n "$src" && -f "$src" ]]; then
    here="$(cd "$(dirname "$src")" && pwd)"
    if [[ -f "$here/lib/common.sh" ]]; then
      # shellcheck disable=SC1091
      . "$here/lib/common.sh"
      return 0
    fi
  fi
  url="https://raw.githubusercontent.com/amoni094/pqc-scripts/main/linux/lib/common.sh"
  tmp="$(mktemp "${TMPDIR:-/tmp}/pqc-common.XXXXXX")"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$tmp"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$tmp" "$url"
  else
    echo "Need lib/common.sh next to this script, or curl/wget to fetch it." >&2
    exit 1
  fi
  [[ -s "$tmp" ]] || { echo "Fetched common.sh was empty." >&2; rm -f "$tmp"; exit 1; }
  # shellcheck disable=SC1090
  . "$tmp"
  rm -f "$tmp"
}

pqc_load_common
pqc_parse_args "$@"

[[ "$PQC_DRY_RUN" == "1" ]] && pqc_log "Dry-run: no files will be written."
pqc_warn_if_proxy
if [[ "$PQC_PROFILE" == cnsa2 ]]; then
  pqc_log "Profile cnsa2: preferring SecP384r1MLKEM1024 group order. Browser support for ML-KEM-1024 is not yet universal; warn your users."
elif [[ "$PQC_PROFILE" == bsi ]]; then
  pqc_log "Profile bsi: preferring SecP256r1MLKEM768 as first group (BSI TR-02102 primary recommendation)."
fi

chrome="$(pqc_apply_chrome 0)"
firefox="$(pqc_apply_firefox 0)"
edge="$(pqc_apply_edge 0)"
thunderbird="$(pqc_apply_thunderbird 0)"
outlook="$(pqc_apply_outlook)"

pqc_run_helper() {
  local name="$1" src="${BASH_SOURCE[0]:-}" here="" tmp url extra=() out rc last
  [[ "$PQC_DRY_RUN" == "1" ]] && extra+=(--dry-run)
  if [[ -n "$src" && -f "$src" ]]; then
    here="$(cd "$(dirname "$src")" && pwd)"
  fi
  set +e
  if [[ -n "$here" && -f "$here/$name" ]]; then
    out="$(bash "$here/$name" "${extra[@]}")"
    rc=$?
  else
    url="https://raw.githubusercontent.com/amoni094/pqc-scripts/main/linux/$name"
    tmp="$(mktemp "${TMPDIR:-/tmp}/pqc-helper.XXXXXX")" || { set -e; printf '%s\n' "skipped|could not fetch $name"; return 0; }
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL "$url" -o "$tmp"
    elif command -v wget >/dev/null 2>&1; then
      wget -qO "$tmp" "$url"
    else
      rm -f "$tmp"
      set -e
      printf '%s\n' "skipped|could not fetch $name"
      return 0
    fi
    if [[ ! -s "$tmp" ]]; then
      rm -f "$tmp"
      set -e
      printf '%s\n' "failed|fetched $name was empty"
      return 0
    fi
    out="$(bash "$tmp" "${extra[@]}")"
    rc=$?
    rm -f "$tmp"
  fi
  set -e
  last="$(printf '%s\n' "$out" | awk 'NF{l=$0} END{print l}')"
  if [[ "$last" == *'|'* ]]; then
    printf '%s\n' "$last"
  else
    case "$rc" in
      0) printf 'applied|%s\n' "$name" ;;
      2) printf 'skipped|%s\n' "$name" ;;
      *) printf 'failed|%s exit %s\n' "$name" "$rc" ;;
    esac
  fi
}

pqc_openssl_ge_35() {
  command -v openssl >/dev/null 2>&1 || return 1
  local id v
  id="$(openssl version 2>/dev/null | awk '{print $1}')"
  [[ "$id" == "OpenSSL" ]] || return 1
  v="$(openssl version 2>/dev/null | awk '{print $2}')"
  v="${v%%[^0-9.]*}"
  [[ -n "$v" ]] || return 1
  printf '%s\n' "3.5.0" "$v" | sort -V | head -n 1 | grep -qx "3.5.0"
}

if pqc_openssl_ge_35; then
  openssl="$(pqc_run_helper enable-pqc-openssl.sh)"
else
  openssl="skipped|OpenSSL < 3.5 or missing"
fi
ssh="$(pqc_run_helper enable-pqc-ssh.sh)"
curlrc="$(pqc_run_helper enable-pqc-curl.sh)"

set +e
pqc_print_summary \
  "Chrome|$chrome" \
  "Firefox|$firefox" \
  "Edge|$edge" \
  "Thunderbird|$thunderbird" \
  "Outlook|$outlook" \
  "OpenSSL|$openssl" \
  "SSH|$ssh" \
  "curl|$curlrc"
rc=$?
set -e
exit "$rc"
