#!/usr/bin/env bash
# Load linux/lib/common.sh from a checkout, or fetch it when piped (curl | bash).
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

row="$(pqc_apply_firefox 1)"
st="${row%%|*}"
detail="${row#*|}"
printf '%s\n' "$detail"
[[ "$st" == "applied" ]]
