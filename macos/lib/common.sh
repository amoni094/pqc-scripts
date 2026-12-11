#!/usr/bin/env bash
# Shared PQC helpers for macOS. Sourced, not executed.
# shellcheck shell=bash

if [[ "${PQC_COMMON_LOADED:-}" == "1" ]]; then
  return 0 2>/dev/null || exit 0
fi
PQC_COMMON_LOADED=1

PQC_DRY_RUN="${PQC_DRY_RUN:-0}"
PQC_VERBOSE="${PQC_VERBOSE:-0}"
PQC_PROFILE="${PQC_PROFILE:-hybrid}"

pqc_parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run|-n) PQC_DRY_RUN=1; shift ;;
      --verbose|-v) PQC_VERBOSE=1; shift ;;
      --profile)
        [[ $# -ge 2 ]] || { echo "missing --profile value" >&2; exit 1; }
        PQC_PROFILE="$2"; shift 2 ;;
      --profile=*) PQC_PROFILE="${1#*=}"; shift ;;
      *) shift ;;
    esac
  done
  case "$PQC_PROFILE" in
    hybrid|cnsa2|bsi) ;;
    *) echo "invalid --profile: $PQC_PROFILE (use hybrid|cnsa2|bsi)" >&2; exit 1 ;;
  esac
  export PQC_PROFILE
}

pqc_tls_groups() {
  case "${PQC_PROFILE:-hybrid}" in
    cnsa2) printf '%s' 'SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256' ;;
    bsi) printf '%s' 'SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-256' ;;
    *) printf '%s' 'X25519MLKEM768:X25519:P-256' ;;
  esac
}

pqc_assert_no_draft_kyber() {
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

pqc_warn_if_proxy() {
  local hits="" n
  [[ -n "${https_proxy-}" ]] && hits="$hits https_proxy"
  [[ -n "${HTTPS_PROXY-}" ]] && hits="$hits HTTPS_PROXY"
  [[ -n "${http_proxy-}" ]] && hits="$hits http_proxy"
  [[ -n "${HTTP_PROXY-}" ]] && hits="$hits HTTP_PROXY"
  [[ -n "${ALL_PROXY-}" ]] && hits="$hits ALL_PROXY"
  [[ -n "${all_proxy-}" ]] && hits="$hits all_proxy"
  if command -v networksetup >/dev/null 2>&1; then
    n=$(networksetup -getwebproxy Wi-Fi 2>/dev/null || true)
    printf '%s' "$n" | grep -Eqi 'Enabled:[[:space:]]*Yes' && hits="$hits networksetup"
  fi
  [[ -n "$hits" ]] || return 0
  cat >&2 <<'EOF'
*** PROXY DETECTED ***
A network proxy is configured. If it performs TLS inspection (Zscaler, Palo Alto, Netskope, etc.)
PQC key exchange stops at the proxy and does NOT protect your traffic end-to-end.
Confirm with your network admin whether TLS inspection is active.
EOF
}

pqc_log() { printf '%s\n' "$*" >&2; }
pqc_verbose() { [[ "$PQC_VERBOSE" == "1" ]] && printf '  %s\n' "$*" >&2 || true; }

pqc_target_user() {
  if [[ "${EUID:-0}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    printf '%s\n' "$SUDO_USER"
  else
    printf '%s\n' "${USER:-$(id -un)}"
  fi
}

pqc_target_home() {
  local u home
  u="$(pqc_target_user)"
  home="$(dscl . -read "/Users/${u}" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
  if [[ -n "$home" && -d "$home" ]]; then
    printf '%s\n' "$home"
    return 0
  fi
  if [[ -d "/Users/${u}" ]]; then
    printf '%s\n' "/Users/${u}"
    return 0
  fi
  printf '%s\n' "${HOME}"
}

PREF_RE='user_pref\([[:space:]]*["'"'"']security\.tls\.(enable_kyber|version\.min|version\.max)["'"'"']'
PREF_BLOCK=$(printf '%s\n' \
  'user_pref("security.tls.enable_kyber", true);' \
  'user_pref("security.tls.version.min", 3);' \
  'user_pref("security.tls.version.max", 4);')

pqc_replace_file() {
  local src="$1" dest="$2"
  if [[ -L "$dest" || -d "$dest" ]]; then
    echo "Refusing to replace non-regular file: $dest" >&2
    rm -f "$src"
    return 1
  fi
  if ! mv -f "$src" "$dest"; then
    echo "Failed to write $dest" >&2
    rm -f "$src"
    return 1
  fi
}

pqc_merge_user_js() {
  local dest="$1" dir tmp trimmed owner
  dir="$(dirname "$dest")"
  if [[ ! -d "$dir" ]]; then echo "Profile directory missing: $dir" >&2; return 1; fi
  if [[ -L "$dir" ]]; then echo "Refusing symlink profile dir: $dir" >&2; return 1; fi
  if [[ -e "$dest" || -L "$dest" ]]; then
    if [[ -L "$dest" ]]; then echo "Refusing to write through symlink: $dest" >&2; return 1; fi
    if [[ ! -f "$dest" ]]; then echo "user.js path is not a regular file: $dest" >&2; return 1; fi
  fi
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    pqc_verbose "dry-run: would merge PQC prefs into $dest"
    return 0
  fi
  tmp="$(mktemp "${TMPDIR:-/tmp}/pqc-userjs.XXXXXX")" || return 1
  trimmed="$(mktemp "${TMPDIR:-/tmp}/pqc-userjs.XXXXXX")" || { rm -f "$tmp"; return 1; }
  if [[ -f "$dest" ]]; then
    grep -E -v "$PREF_RE" "$dest" > "$tmp" || true
  else
    : > "$tmp" || { rm -f "$tmp" "$trimmed"; return 1; }
  fi
  if ! awk 'BEGIN{c=0} {sub(/\r$/,""); a[++c]=$0} END{while(c>0 && a[c] ~ /^[[:space:]]*$/) c--; for(i=1;i<=c;i++) print a[i]}' "$tmp" > "$trimmed"; then
    rm -f "$tmp" "$trimmed"
    return 1
  fi
  if ! printf '\n%s\n' "$PREF_BLOCK" >> "$trimmed"; then
    rm -f "$tmp" "$trimmed"
    return 1
  fi
  rm -f "$tmp"
  if ! pqc_replace_file "$trimmed" "$dest"; then
    return 1
  fi
  chmod u+rw,go-w "$dest" 2>/dev/null || true
  owner="$(pqc_target_user)"
  if [[ "${EUID:-0}" -eq 0 && "$owner" != "root" ]]; then
    chown "$owner" "$dest" 2>/dev/null || true
  fi
}

pqc_add_unique() {
  local d="$1"
  [[ -n "$d" && -d "$d" ]] || return 0
  local full x
  full="$(cd "$d" && pwd)"
  for x in "${PQC_PROFILES[@]+"${PQC_PROFILES[@]}"}"; do
    [[ "$x" == "$full" ]] && return 0
  done
  PQC_PROFILES+=("$full")
}

pqc_parse_ini() {
  local root="$1"
  local ini="$root/profiles.ini"
  [[ -f "$ini" ]] || return 0
  local is_rel=1 path="" is_default=0 leaf dir
  pqc_flush_ini() {
    if [[ -n "$path" ]]; then
      case "$path" in
        *../*|*/..|..|*\\..\\*|..) path="" ;;
      esac
    fi
    if [[ -n "$path" ]]; then
      if [[ "$is_rel" -eq 1 ]]; then dir="$root/$path"; else dir="$path"; fi
      leaf="${dir##*/}"
      if [[ "$is_default" -eq 1 || "$leaf" == *.default-release || "$leaf" == *.default-esr || "$leaf" == *.default ]]; then
        pqc_add_unique "$dir"
      fi
    fi
    is_rel=1; path=""; is_default=0
  }
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in
      \[*) pqc_flush_ini ;;
      IsRelative=0*) is_rel=0 ;;
      IsRelative=1*) is_rel=1 ;;
      Path=*) path="${line#Path=}" ;;
      Default=1*) is_default=1 ;;
    esac
  done < "$ini"
  pqc_flush_ini
}

pqc_glob_profiles() {
  local base="$1"
  [[ -d "$base" ]] || return 0
  local d
  for d in "$base"/*.default-release "$base"/*.default-esr "$base"/*.default; do
    [[ -d "$d" ]] && pqc_add_unique "$d"
  done
}

pqc_collect_mozilla() {
  PQC_PROFILES=()
  local root
  for root in "$@"; do
    pqc_parse_ini "$root"
    pqc_glob_profiles "$root"
    pqc_glob_profiles "${root}/Profiles"
  done
}

pqc_app_bin() {
  # True only if the bundle exists AND its main binary is present and non-empty.
  local app="$1" bin="$2"
  local path="/Applications/${app}/Contents/MacOS/${bin}"
  [[ -d "/Applications/${app}" ]] || return 1
  [[ -x "$path" && -s "$path" ]] || return 1
  printf '%s\n' "$path"
}

pqc_chrome_major() {
  local line="$1"
  printf '%s\n' "$line" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+(\.[0-9]+)*/) { split($i, a, "."); print a[1]; exit } }'
}

pqc_write_managed_bool() {
  local domain_path="$1"  # without .plist
  local plist="${domain_path}.plist"
  local key="PostQuantumKeyAgreementEnabled"
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    pqc_verbose "dry-run: would set $key=true in $plist"
    return 0
  fi
  mkdir -p "/Library/Managed Preferences" || return 1
  if [[ -e "$plist" || -L "$plist" ]]; then
    if [[ -L "$plist" ]]; then echo "Refusing symlink $plist" >&2; return 1; fi
    if [[ ! -f "$plist" ]]; then echo "Not a file: $plist" >&2; return 1; fi
    if ! plutil -lint "$plist" >/dev/null; then
      echo "Existing plist failed plutil -lint: $plist" >&2
      return 1
    fi
    if ! plutil -replace "$key" -bool true "$plist"; then
      echo "plutil -replace failed for $plist" >&2
      return 1
    fi
  else
    if ! defaults write "$domain_path" "$key" -bool true; then
      echo "defaults write failed for $plist" >&2
      return 1
    fi
  fi
  if [[ -e "$plist" ]] && ! plutil -lint "$plist" >/dev/null; then
    echo "Wrote plist that failed plutil -lint: $plist" >&2
    return 1
  fi
  local val
  val="$(defaults read "$domain_path" "$key" 2>/dev/null || true)"
  [[ "$val" == "1" ]] || { echo "Policy read-back failed for $plist" >&2; return 1; }
}

pqc_apply_firefox() {
  local require="${1:-0}"
  local bin=""
  bin="$(pqc_app_bin "Firefox.app" "firefox" || true)"
  local home
  home="$(pqc_target_home)"
  local root="${home}/Library/Application Support/Firefox"
  if [[ -z "$bin" && ! -d "$root" ]]; then
    if [[ "$require" == "1" ]]; then printf '%s\n' "failed|Firefox not found"; else printf '%s\n' "skipped|not installed"; fi
    return 0
  fi
  if [[ -z "$bin" ]]; then
    # leftover profile dir without app: do not treat as installed
    pqc_verbose "Firefox.app binary missing; ignoring leftover $root"
    if [[ "$require" == "1" ]]; then printf '%s\n' "failed|Firefox.app not found"; else printf '%s\n' "skipped|not installed"; fi
    return 0
  fi
  pqc_collect_mozilla "$root"
  if [[ ${#PQC_PROFILES[@]} -eq 0 ]]; then
    printf '%s\n' "failed|Firefox present but no profile (start Firefox once)"
    return 0
  fi
  local ok=0 names="" p
  for p in "${PQC_PROFILES[@]}"; do
    if pqc_merge_user_js "$p/user.js"; then
      ok=$((ok + 1))
      names="${names}${names:+, }${p##*/}"
    else
      pqc_log "FAILED $p/user.js"
    fi
  done
  if [[ "$ok" -eq 0 ]]; then printf '%s\n' "failed|no profile could be updated"; return 0; fi
  local verb="wrote"
  [[ "$PQC_DRY_RUN" == "1" ]] && verb="would write"
  printf '%s\n' "applied|$verb 3 prefs to $names ($ok profile(s))"
}

pqc_apply_thunderbird() {
  local require="${1:-0}"
  local bin=""
  bin="$(pqc_app_bin "Thunderbird.app" "thunderbird" || true)"
  local home
  home="$(pqc_target_home)"
  if [[ -z "$bin" ]]; then
    if [[ "$require" == "1" ]]; then printf '%s\n' "failed|Thunderbird not found"; else printf '%s\n' "skipped|not installed"; fi
    return 0
  fi
  pqc_collect_mozilla \
    "${home}/Library/Thunderbird" \
    "${home}/Library/Application Support/Thunderbird"
  if [[ ${#PQC_PROFILES[@]} -eq 0 ]]; then
    printf '%s\n' "failed|Thunderbird present but no profile (start Thunderbird once)"
    return 0
  fi
  local ok=0 names="" p
  for p in "${PQC_PROFILES[@]}"; do
    if pqc_merge_user_js "$p/user.js"; then
      ok=$((ok + 1))
      names="${names}${names:+, }${p##*/}"
    else
      pqc_log "FAILED $p/user.js"
    fi
  done
  if [[ "$ok" -eq 0 ]]; then printf '%s\n' "failed|no profile could be updated"; return 0; fi
  local verb="wrote"
  [[ "$PQC_DRY_RUN" == "1" ]] && verb="would write"
  printf '%s\n' "applied|$verb 3 prefs to $names ($ok profile(s))"
}

pqc_apply_chrome() {
  local require="${1:-0}"
  local bin=""
  bin="$(pqc_app_bin "Google Chrome.app" "Google Chrome" || true)"
  if [[ -z "$bin" ]]; then
    if [[ "$require" == "1" ]]; then printf '%s\n' "failed|Chrome not found"; else printf '%s\n' "skipped|not installed"; fi
    return 0
  fi
  local ver_line major extra=""
  ver_line="$("$bin" --version 2>/dev/null || true)"
  major="$(pqc_chrome_major "$ver_line")"
  if [[ -n "$major" && "$major" -lt 116 ]]; then
    printf '%s\n' "failed|Chrome $major is older than 116; policy not written"
    return 0
  fi
  [[ -n "$major" ]] && extra=" (v${major} detected)"
  if [[ "${EUID:-1}" -ne 0 ]]; then
    if [[ "$PQC_DRY_RUN" == "1" ]]; then
      printf '%s\n' "applied|would set policy (needs root to actually write)${extra}"
      return 0
    fi
    printf '%s\n' "failed|needs root to write /Library/Managed Preferences"
    return 0
  fi
  if ! pqc_write_managed_bool "/Library/Managed Preferences/com.google.Chrome"; then
    printf '%s\n' "failed|could not write Chrome managed preference"
    return 0
  fi
  local verb="set"
  [[ "$PQC_DRY_RUN" == "1" ]] && verb="would set"
  printf '%s\n' "applied|${verb} policy${extra}"
}

pqc_apply_edge() {
  local require="${1:-0}"
  local bin=""
  bin="$(pqc_app_bin "Microsoft Edge.app" "Microsoft Edge" || true)"
  if [[ -z "$bin" ]]; then
    if [[ "$require" == "1" ]]; then printf '%s\n' "failed|Edge not found"; else printf '%s\n' "skipped|not installed"; fi
    return 0
  fi
  local verb="set" extra="" ver_line major
  ver_line="$("$bin" --version 2>/dev/null || true)"
  major="$(pqc_chrome_major "$ver_line")"
  if [[ -n "$major" && "$major" -lt 116 ]]; then
    printf '%s\n' "failed|Edge $major is older than 116; policy not written"
    return 0
  fi
  [[ -n "$major" ]] && extra=" (v${major} detected)"
  if [[ "${EUID:-1}" -ne 0 ]]; then
    if [[ "$PQC_DRY_RUN" == "1" ]]; then
      printf '%s\n' "applied|would set policy (needs root to actually write)${extra}"
      return 0
    fi
    printf '%s\n' "failed|needs root to write /Library/Managed Preferences"
    return 0
  fi
  if ! pqc_write_managed_bool "/Library/Managed Preferences/com.microsoft.Edge"; then
    printf '%s\n' "failed|could not write Edge managed preference"
    return 0
  fi
  [[ "$PQC_DRY_RUN" == "1" ]] && verb="would set"
  printf '%s\n' "applied|${verb} policy${extra}"
}

pqc_apply_outlook() {
  local require="${1:-0}"
  local bin=""
  bin="$(pqc_app_bin "Microsoft Outlook.app" "Microsoft Outlook" || true)"
  if [[ -z "$bin" ]]; then
    if [[ "$require" == "1" ]]; then printf '%s\n' "failed|Outlook not found"; else printf '%s\n' "skipped|not installed"; fi
    return 0
  fi
  local os_ver os_major
  os_ver="$(sw_vers -productVersion 2>/dev/null || echo unknown)"
  os_major="${os_ver%%.*}"
  if [[ "$os_ver" == "unknown" || ! "$os_major" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "failed|could not parse macOS version"
    return 0
  fi
  if [[ "$os_major" -ge 13 ]]; then
    printf '%s\n' "n/a|Outlook uses Network.framework; no supported non-MDM TLS switch (macOS $os_ver, app found, nothing written)"
  else
    printf '%s\n' "n/a|Outlook uses Network.framework; macOS $os_ver is older than 13 and there is no per-app TLS switch (nothing written)"
  fi
}

pqc_print_summary() {
  printf '\n%s\n%s\n' "PQC hardening summary" "---------------------"
  local row name st detail rest fail=0
  for row in "$@"; do
    name="${row%%|*}"
    rest="${row#*|}"
    st="${rest%%|*}"
    detail="${rest#*|}"
    printf '%-12s %-11s %s\n' "$name" "$st" "$detail"
    [[ "$st" == "failed" ]] && fail=$((fail + 1))
  done
  return "$fail"
}
