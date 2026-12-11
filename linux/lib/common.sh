#!/usr/bin/env bash
# Shared PQC helpers for Linux. Sourced, not executed.
# shellcheck shell=bash

if [[ "${PQC_COMMON_LOADED:-}" == "1" ]]; then
  return 0 2>/dev/null || exit 0
fi
PQC_COMMON_LOADED=1

PQC_DRY_RUN="${PQC_DRY_RUN:-0}"
PQC_VERBOSE="${PQC_VERBOSE:-0}"

pqc_parse_args() {
  local a
  for a in "$@"; do
    case "$a" in
      --dry-run|-n) PQC_DRY_RUN=1 ;;
      --verbose|-v) PQC_VERBOSE=1 ;;
    esac
  done
}

pqc_log() { printf '%s\n' "$*" >&2; }
pqc_verbose() { [[ "$PQC_VERBOSE" == "1" ]] && printf '  %s\n' "$*" >&2 || true; }

pqc_die() { printf '%s\n' "$*" >&2; exit 1; }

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
  if command -v getent >/dev/null 2>&1; then
    home="$(getent passwd "$u" | cut -d: -f6)"
    if [[ -n "$home" ]]; then
      printf '%s\n' "$home"
      return 0
    fi
  fi
  if [[ -d "/home/${u}" ]]; then
    printf '%s\n' "/home/${u}"
    return 0
  fi
  printf '%s\n' "${HOME}"
}

pqc_as_user() {
  if [[ "${EUID:-0}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    sudo -u "$SUDO_USER" -H -- "$@"
  else
    "$@"
  fi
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
    chown "$owner:" "$dest" 2>/dev/null || chown "$owner" "$dest" 2>/dev/null || true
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

pqc_real_bin() {
  local c="$1"
  local p
  p="$(command -v "$c" 2>/dev/null || true)"
  [[ -n "$p" && -x "$p" ]] || return 1
  # skip obvious broken leftovers
  [[ -s "$p" ]] || return 1
  printf '%s\n' "$p"
}

pqc_flatpak_apps() {
  if ! command -v flatpak >/dev/null 2>&1; then
    return 0
  fi
  pqc_as_user flatpak list --app --columns=application 2>/dev/null || true
  if [[ "${EUID:-0}" -eq 0 ]]; then
    flatpak list --app --columns=application 2>/dev/null || true
  fi
}

pqc_snap_has() {
  local name="$1"
  command -v snap >/dev/null 2>&1 || return 1
  snap list "$name" >/dev/null 2>&1
}

pqc_chrome_major() {
  local line="$1"
  printf '%s\n' "$line" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+(\.[0-9]+)*/) { split($i, a, "."); print a[1]; exit } }'
}

pqc_write_policy_json() {
  local dest="$1"
  local dir
  dir="$(dirname "$dest")"
  if [[ "$PQC_DRY_RUN" == "1" ]]; then
    pqc_verbose "dry-run: would write policy $dest"
    return 0
  fi
  mkdir -p "$dir" || return 1
  if [[ -e "$dest" || -L "$dest" ]]; then
    if [[ -L "$dest" ]]; then echo "Refusing to write through symlink: $dest" >&2; return 1; fi
    if [[ ! -f "$dest" ]]; then echo "Policy path is not a regular file: $dest" >&2; return 1; fi
  fi
  local tmp rc=0
  tmp="$(mktemp "${TMPDIR:-/tmp}/pqc-policy.XXXXXX")" || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$dest" "$tmp" <<'PY' || rc=$?
import json, os, sys
src, dst = sys.argv[1], sys.argv[2]
data = {}
if os.path.isfile(src) and os.path.getsize(src) > 0:
    with open(src, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        sys.stderr.write("policy JSON must be an object\n")
        sys.exit(1)
data["PostQuantumKeyAgreementEnabled"] = True
with open(dst, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY
  elif command -v jq >/dev/null 2>&1; then
    if [[ -s "$dest" ]]; then
      jq '. + {"PostQuantumKeyAgreementEnabled": true}' "$dest" > "$tmp" || rc=$?
    else
      printf '%s\n' '{"PostQuantumKeyAgreementEnabled": true}' > "$tmp" || rc=$?
    fi
  else
    if [[ -s "$dest" ]]; then
      echo "Need python3 or jq to merge existing $dest" >&2
      rm -f "$tmp"
      return 1
    fi
    printf '%s\n' '{"PostQuantumKeyAgreementEnabled": true}' > "$tmp" || rc=$?
  fi
  if [[ "$rc" -ne 0 || ! -s "$tmp" ]]; then
    echo "Failed to build policy JSON for $dest" >&2
    rm -f "$tmp"
    return 1
  fi
  chmod 0644 "$tmp" || { rm -f "$tmp"; return 1; }
  pqc_replace_file "$tmp" "$dest"
}

# --- detect / apply ---

pqc_detect_firefox() {
  PQC_FF_KINDS=()
  local home
  home="$(pqc_target_home)"
  if pqc_real_bin firefox >/dev/null || pqc_real_bin firefox-esr >/dev/null; then
    PQC_FF_KINDS+=("native")
  fi
  if pqc_snap_has firefox; then
    PQC_FF_KINDS+=("snap")
  fi
  local apps
  apps="$(pqc_flatpak_apps | tr '\n' ' ')"
  if printf '%s\n' "$apps" | grep -Fq 'org.mozilla.firefox'; then
    PQC_FF_KINDS+=("flatpak")
  fi
  # profiles without a binary still mean a live install
  if [[ ${#PQC_FF_KINDS[@]} -eq 0 ]]; then
    if [[ -d "$home/.mozilla/firefox" ]]; then
      PQC_FF_KINDS+=("native")
    fi
  fi
  [[ ${#PQC_FF_KINDS[@]} -gt 0 ]]
}

pqc_apply_firefox() {
  local require="${1:-0}"
  local home
  home="$(pqc_target_home)"
  local roots=() kinds=()
  if pqc_real_bin firefox >/dev/null || pqc_real_bin firefox-esr >/dev/null || [[ -x /usr/lib/firefox/firefox ]]; then
    roots+=("$home/.mozilla/firefox")
    kinds+=("native")
  fi
  if pqc_snap_has firefox; then
    roots+=("$home/snap/firefox/common/.mozilla/firefox")
    kinds+=("snap")
  fi
  local apps
  apps="$(pqc_flatpak_apps)"
  if printf '%s\n' "$apps" | grep -Fxq 'org.mozilla.firefox'; then
    roots+=("$home/.var/app/org.mozilla.firefox/.mozilla/firefox")
    roots+=("$home/.var/app/org.mozilla.firefox/config/mozilla/firefox")
    kinds+=("flatpak")
  fi
  if [[ ${#roots[@]} -eq 0 && "$require" == "1" && -d "$home/.mozilla/firefox" ]]; then
    roots+=("$home/.mozilla/firefox")
    kinds+=("native")
  fi
  if [[ ${#roots[@]} -eq 0 ]]; then
    if [[ "$require" == "1" ]]; then
      printf '%s\n' "failed|Firefox not found"
    else
      printf '%s\n' "skipped|not installed"
    fi
    return 0
  fi
  pqc_collect_mozilla "${roots[@]}"
  if [[ ${#PQC_PROFILES[@]} -eq 0 ]]; then
    printf '%s\n' "failed|Firefox present but no profile (start Firefox once)"
    return 0
  fi
  local ok=0 names="" p kind_note
  kind_note="$(IFS=,; echo "${kinds[*]}")"
  for p in "${PQC_PROFILES[@]}"; do
    if pqc_merge_user_js "$p/user.js"; then
      ok=$((ok + 1))
      names="${names}${names:+, }${p##*/}"
    else
      pqc_log "FAILED $p/user.js"
    fi
  done
  if [[ "$ok" -eq 0 ]]; then
    printf '%s\n' "failed|no profile could be updated"
    return 0
  fi
  local verb="wrote"
  [[ "$PQC_DRY_RUN" == "1" ]] && verb="would write"
  printf '%s\n' "applied|$verb 3 prefs to $names ($ok profile(s), $kind_note)"
}

pqc_apply_thunderbird() {
  local require="${1:-0}"
  local home
  home="$(pqc_target_home)"
  local roots=() kinds=()
  if pqc_real_bin thunderbird >/dev/null || pqc_real_bin thunderbird-esr >/dev/null; then
    roots+=("$home/.thunderbird")
    kinds+=("native")
  fi
  if pqc_snap_has thunderbird; then
    roots+=("$home/snap/thunderbird/common/.thunderbird")
    kinds+=("snap")
  fi
  local apps
  apps="$(pqc_flatpak_apps)"
  if printf '%s\n' "$apps" | grep -Fxq 'net.thunderbird.Thunderbird'; then
    roots+=("$home/.var/app/net.thunderbird.Thunderbird/.thunderbird")
    kinds+=("flatpak")
  fi
  if printf '%s\n' "$apps" | grep -Fxq 'org.mozilla.thunderbird_esr'; then
    roots+=("$home/.var/app/org.mozilla.thunderbird_esr/.thunderbird")
    kinds+=("flatpak-esr")
  fi
  if printf '%s\n' "$apps" | grep -Fxq 'org.mozilla.Thunderbird'; then
    roots+=("$home/.var/app/org.mozilla.Thunderbird/.thunderbird")
    kinds+=("flatpak")
  fi
  if [[ ${#roots[@]} -eq 0 && "$require" == "1" && -d "$home/.thunderbird" ]]; then
    roots+=("$home/.thunderbird")
    kinds+=("native")
  fi
  if [[ ${#roots[@]} -eq 0 ]]; then
    if [[ "$require" == "1" ]]; then
      printf '%s\n' "failed|Thunderbird not found"
    else
      printf '%s\n' "skipped|not installed"
    fi
    return 0
  fi
  pqc_collect_mozilla "${roots[@]}"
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
  if [[ "$ok" -eq 0 ]]; then
    printf '%s\n' "failed|no profile could be updated"
    return 0
  fi
  local verb="wrote" kind_note
  kind_note="$(IFS=,; echo "${kinds[*]}")"
  [[ "$PQC_DRY_RUN" == "1" ]] && verb="would write"
  printf '%s\n' "applied|$verb 3 prefs to $names ($ok profile(s), $kind_note)"
}

pqc_apply_chrome() {
  local require="${1:-0}"
  local bin="" c
  for c in google-chrome google-chrome-stable google-chrome-beta; do
    if pqc_real_bin "$c" >/dev/null; then bin="$(pqc_real_bin "$c")"; break; fi
  done
  if [[ -z "$bin" ]]; then
    for c in /opt/google/chrome/google-chrome /usr/bin/google-chrome-stable; do
      [[ -x "$c" && -s "$c" ]] && bin="$c" && break
    done
  fi
  local fp=0
  if printf '%s\n' "$(pqc_flatpak_apps)" | grep -Eq 'com\.google\.Chrome|com.google.Chrome'; then
    fp=1
  fi
  if [[ -z "$bin" && "$fp" -eq 0 ]]; then
    if [[ "$require" == "1" ]]; then
      printf '%s\n' "failed|Chrome not found"
    else
      printf '%s\n' "skipped|not installed"
    fi
    return 0
  fi
  local ver_line="" major="" extra=""
  if [[ -n "$bin" ]]; then
    ver_line="$("$bin" --version 2>/dev/null || true)"
    major="$(pqc_chrome_major "$ver_line")"
  fi
  if [[ -n "$major" && "$major" -lt 116 ]]; then
    printf '%s\n' "failed|Chrome $major is older than 116; policy not written"
    return 0
  fi
  [[ -n "$major" ]] && extra=" (v${major} detected)"
  [[ "$fp" -eq 1 ]] && extra="${extra} + Flatpak listed (system policy may not apply to Flatpak Chrome)"
  if [[ "${EUID:-1}" -ne 0 ]]; then
    if [[ "$PQC_DRY_RUN" == "1" ]]; then
      printf '%s\n' "applied|would set policy (needs root to actually write)${extra}"
      return 0
    fi
    printf '%s\n' "failed|needs root to write /etc/opt/chrome/policies/managed"
    return 0
  fi
  if ! pqc_write_policy_json "/etc/opt/chrome/policies/managed/pqc.json"; then
    printf '%s\n' "failed|could not write Chrome policy JSON"
    return 0
  fi
  local verb="set"
  [[ "$PQC_DRY_RUN" == "1" ]] && verb="would set"
  printf '%s\n' "applied|${verb} policy${extra}"
}

pqc_apply_edge() {
  local require="${1:-0}"
  local bin="" c
  for c in microsoft-edge microsoft-edge-stable microsoft-edge-beta; do
    if pqc_real_bin "$c" >/dev/null; then bin="$(pqc_real_bin "$c")"; break; fi
  done
  local fp=0
  if printf '%s\n' "$(pqc_flatpak_apps)" | grep -q 'com.microsoft.Edge'; then
    fp=1
  fi
  if [[ -z "$bin" && "$fp" -eq 0 ]]; then
    if [[ "$require" == "1" ]]; then
      printf '%s\n' "failed|Edge not found"
    else
      printf '%s\n' "skipped|not installed"
    fi
    return 0
  fi
  local ver_line="" major="" extra=""
  if [[ -n "$bin" ]]; then
    ver_line="$("$bin" --version 2>/dev/null || true)"
    major="$(pqc_chrome_major "$ver_line")"
  fi
  if [[ -n "$major" && "$major" -lt 116 ]]; then
    printf '%s\n' "failed|Edge $major is older than 116; policy not written"
    return 0
  fi
  [[ -n "$major" ]] && extra=" (v${major} detected)"
  [[ "$fp" -eq 1 ]] && extra="${extra} + Flatpak listed (system policy may not apply to Flatpak Edge)"
  if [[ "${EUID:-1}" -ne 0 ]]; then
    if [[ "$PQC_DRY_RUN" == "1" ]]; then
      printf '%s\n' "applied|would set policy (needs root to actually write)${extra}"
      return 0
    fi
    printf '%s\n' "failed|needs root to write /etc/opt/edge/policies/managed"
    return 0
  fi
  if ! pqc_write_policy_json "/etc/opt/edge/policies/managed/pqc.json"; then
    printf '%s\n' "failed|could not write Edge policy JSON"
    return 0
  fi
  local verb="set"
  [[ "$PQC_DRY_RUN" == "1" ]] && verb="would set"
  printf '%s\n' "applied|${verb} policy${extra}"
}

pqc_apply_outlook() {
  printf '%s\n' "n/a|no native Linux client — use browser scripts for OWA"
}

pqc_print_summary() {
  # args: Name|status|detail  (repeat)
  printf '\n%s\n%s\n' "PQC hardening summary" "---------------------"
  local row name st detail fail=0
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
