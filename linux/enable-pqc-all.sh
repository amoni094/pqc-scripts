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

chrome="$(pqc_apply_chrome 0)"
firefox="$(pqc_apply_firefox 0)"
edge="$(pqc_apply_edge 0)"
thunderbird="$(pqc_apply_thunderbird 0)"
outlook="$(pqc_apply_outlook)"

set +e
pqc_print_summary \
  "Chrome|$chrome" \
  "Firefox|$firefox" \
  "Edge|$edge" \
  "Thunderbird|$thunderbird" \
  "Outlook|$outlook"
rc=$?
set -e
exit "$rc"
