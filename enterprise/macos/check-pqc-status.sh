#!/usr/bin/env bash
# READ-ONLY PQC audit for macOS. No writes, no sudo required.
# Usage: check-pqc-status.sh [--json|--human|--siem]
# Exit: 0=all pass, 1=any fail, 2=partial (skip without fail)
set -euo pipefail

MODE="json"
for a in "$@"; do
  case "$a" in
    --json) MODE="json" ;;
    --human) MODE="human" ;;
    --siem) MODE="siem" ;;
    -h|--help)
      printf '%s\n' "Usage: $0 [--json|--human|--siem]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $a" >&2
      exit 1
      ;;
  esac
done

json_esc() {
  local s=${1-} i c out=""
  local -i n=${#s}
  for ((i = 0; i < n; i++)); do
    c=${s:i:1}
    case "$c" in
      \\) out+='\\' ;;
      \") out+='\"' ;;
      $'\n') out+='\n' ;;
      $'\r') out+='\r' ;;
      $'\t') out+='\t' ;;
      *) out+="$c" ;;
    esac
  done
  printf '%s' "$out"
}

# Bash 3.2 (macOS /usr/bin/bash) has no associative arrays.
KEYS="chrome firefox edge thunderbird ssh_client ssh_server proxy"
ST_chrome=""; DETAIL_chrome=""
ST_firefox=""; DETAIL_firefox=""
ST_edge=""; DETAIL_edge=""
ST_thunderbird=""; DETAIL_thunderbird=""
ST_ssh_client=""; DETAIL_ssh_client=""
ST_ssh_server=""; DETAIL_ssh_server=""
ST_proxy=""; DETAIL_proxy=""

set_check() {
  case "$1" in
    chrome) ST_chrome="$2"; DETAIL_chrome="$3" ;;
    firefox) ST_firefox="$2"; DETAIL_firefox="$3" ;;
    edge) ST_edge="$2"; DETAIL_edge="$3" ;;
    thunderbird) ST_thunderbird="$2"; DETAIL_thunderbird="$3" ;;
    ssh_client) ST_ssh_client="$2"; DETAIL_ssh_client="$3" ;;
    ssh_server) ST_ssh_server="$2"; DETAIL_ssh_server="$3" ;;
    proxy) ST_proxy="$2"; DETAIL_proxy="$3" ;;
  esac
}

get_st() {
  case "$1" in
    chrome) printf '%s' "$ST_chrome" ;;
    firefox) printf '%s' "$ST_firefox" ;;
    edge) printf '%s' "$ST_edge" ;;
    thunderbird) printf '%s' "$ST_thunderbird" ;;
    ssh_client) printf '%s' "$ST_ssh_client" ;;
    ssh_server) printf '%s' "$ST_ssh_server" ;;
    proxy) printf '%s' "$ST_proxy" ;;
  esac
}

get_detail() {
  case "$1" in
    chrome) printf '%s' "$DETAIL_chrome" ;;
    firefox) printf '%s' "$DETAIL_firefox" ;;
    edge) printf '%s' "$DETAIL_edge" ;;
    thunderbird) printf '%s' "$DETAIL_thunderbird" ;;
    ssh_client) printf '%s' "$DETAIL_ssh_client" ;;
    ssh_server) printf '%s' "$DETAIL_ssh_server" ;;
    proxy) printf '%s' "$DETAIL_proxy" ;;
  esac
}

readable_file() {
  [[ -e "$1" && ! -L "$1" && -f "$1" && -r "$1" ]]
}

app_ver() {
  local plist=$1
  [[ -f "$plist" && -r "$plist" ]] || return 0
  if command -v defaults >/dev/null 2>&1; then
    defaults read "${plist%.plist}" CFBundleShortVersionString 2>/dev/null | sed -n 's/^\([0-9][0-9]*\).*/\1/p' | head -n 1
  fi
}

major_from_ver() {
  printf '%s' "${1%%.*}"
}

chrome_ver="$(app_ver "/Applications/Google Chrome.app/Contents/Info.plist" || true)"
chrome_policy=""
if command -v defaults >/dev/null 2>&1; then
  chrome_policy="$(defaults read "/Library/Managed Preferences/com.google.Chrome" PostQuantumKeyAgreementEnabled 2>/dev/null || true)"
  if [[ -z "$chrome_policy" ]]; then
    chrome_policy="$(defaults read "/Library/Managed Preferences/com.google.Chrome.plist" PostQuantumKeyAgreementEnabled 2>/dev/null || true)"
  fi
fi
if [[ -z "$chrome_ver" && -z "$chrome_policy" ]]; then
  set_check chrome skip "Chrome not found and no managed preference readable"
elif [[ -n "$chrome_ver" && "$chrome_ver" -lt 116 ]]; then
  set_check chrome fail "Chrome $chrome_ver < 116"
elif [[ "$chrome_policy" == "1" || "$chrome_policy" == "true" ]]; then
  set_check chrome pass "PostQuantumKeyAgreementEnabled set; version ${chrome_ver:-unknown}"
else
  set_check chrome fail "Chrome ${chrome_ver:-?} present but PostQuantumKeyAgreementEnabled not in Managed Preferences"
fi

edge_ver="$(app_ver "/Applications/Microsoft Edge.app/Contents/Info.plist" || true)"
edge_policy=""
if command -v defaults >/dev/null 2>&1; then
  edge_policy="$(defaults read "/Library/Managed Preferences/com.microsoft.Edge" PostQuantumKeyAgreementEnabled 2>/dev/null || true)"
fi
if [[ -z "$edge_ver" && -z "$edge_policy" ]]; then
  set_check edge skip "Edge not found and no managed preference readable"
elif [[ -n "$edge_ver" && "$edge_ver" -lt 116 ]]; then
  set_check edge fail "Edge $edge_ver < 116"
elif [[ "$edge_policy" == "1" || "$edge_policy" == "true" ]]; then
  set_check edge pass "PostQuantumKeyAgreementEnabled set; version ${edge_ver:-unknown}"
else
  set_check edge fail "Edge ${edge_ver:-?} present but PostQuantumKeyAgreementEnabled not in Managed Preferences"
fi

pref_ok_in_file() {
  local f=$1
  readable_file "$f" || return 1
  grep -Fq 'security.tls.enable_kyber' "$f" 2>/dev/null || return 1
  grep -Eq 'enable_kyber.*,?[[:space:]]*true|enable_kyber["'\'']?[[:space:]]*[:=][[:space:]]*true' "$f" 2>/dev/null || return 1
  grep -Eq 'security\.tls\.version\.min' "$f" 2>/dev/null || return 1
  grep -Eq 'security\.tls\.version\.max' "$f" 2>/dev/null || return 1
  grep -Eq 'version\.min["'\'',) ]+[:=]?[[:space:]]*3|version\.min.*,[[:space:]]*3' "$f" 2>/dev/null || return 1
  grep -Eq 'version\.max["'\'',) ]+[:=]?[[:space:]]*4|version\.max.*,[[:space:]]*4' "$f" 2>/dev/null || return 1
  return 0
}

mozilla_profiles_ok() {
  local kind=$1
  local found=0 ok=0 p root
  local -a roots=()
  case "$kind" in
    firefox) roots=("${HOME:-}/Library/Application Support/Firefox/Profiles") ;;
    thunderbird) roots=("${HOME:-}/Library/Thunderbird/Profiles") ;;
  esac
  shopt -s nullglob
  for root in "${roots[@]}"; do
    [[ -d "$root" && ! -L "$root" ]] || continue
    for p in "$root"/*.default*; do
      [[ -d "$p" && ! -L "$p" ]] || continue
      found=$((found + 1))
      if readable_file "$p/user.js" && pref_ok_in_file "$p/user.js"; then
        ok=$((ok + 1))
      elif readable_file "$p/prefs.js" && pref_ok_in_file "$p/prefs.js"; then
        ok=$((ok + 1))
      fi
    done
  done
  shopt -u nullglob
  local pol=""
  case "$kind" in
    firefox) pol="/Library/Application Support/Firefox/policies/policies.json" ;;
    thunderbird) pol="/Library/Thunderbird/policies/policies.json" ;;
  esac
  local pol_ok=0
  if [[ -n "$pol" ]] && readable_file "$pol" && grep -q 'security.tls.enable_kyber' "$pol"; then
    pol_ok=1
  fi
  if [[ "$found" -eq 0 && "$pol_ok" -eq 0 ]]; then
    printf 'skip|%s not found (no profiles, no enterprise policies.json)' "$kind"
    return
  fi
  if [[ "$pol_ok" -eq 1 ]]; then
    printf 'pass|enterprise policies.json locks PQC prefs; profiles scanned=%s ok=%s' "$found" "$ok"
    return
  fi
  if [[ "$found" -gt 0 && "$ok" -eq "$found" ]]; then
    printf 'pass|all %s profiles have the 3 PQC prefs' "$ok"
    return
  fi
  printf 'fail|%s profiles with 3 PQC prefs: %s/%s (and no enterprise policies.json)' "$kind" "$ok" "$found"
}

ff_out="$(mozilla_profiles_ok firefox)"
set_check firefox "${ff_out%%|*}" "${ff_out#*|}"
tb_out="$(mozilla_profiles_ok thunderbird)"
set_check thunderbird "${tb_out%%|*}" "${tb_out#*|}"

first_pqc_token() {
  local list=${1-}
  list=${list%%,*}
  list=${list%%:*}
  list=${list// /}
  case "$list" in
    *mlkem*|*MLKEM*|*sntrup*|*kyber*|*Kyber*) return 0 ;;
    *) return 1 ;;
  esac
}

kex_from_file() {
  local f=$1
  readable_file "$f" || return 1
  tr -d '\r' < "$f" | awk '
    BEGIN { IGNORECASE=1 }
    /^[Hh]ost[[:space:]]+\*[[:space:]]*$/ { in_star=1; next }
    /^[Hh]ost[[:space:]]+/ { in_star=0 }
    in_star && /^[[:space:]]*KexAlgorithms[[:space:]]+/ {
      sub(/^[[:space:]]*KexAlgorithms[[:space:]]+/, "")
      print
      exit
    }
  '
}

if command -v ssh >/dev/null 2>&1; then
  kex=""
  if [[ -n "${HOME:-}" ]]; then
    kex="$(kex_from_file "$HOME/.ssh/config" || true)"
  fi
  if [[ -z "$kex" ]]; then
    kex="$(kex_from_file /etc/ssh/ssh_config || true)"
  fi
  if [[ -z "$kex" ]]; then
    kex="$(ssh -G localhost 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2; exit}' || true)"
  fi
  if [[ -z "$kex" ]]; then
    set_check ssh_client skip "ssh present but KexAlgorithms not readable"
  elif first_pqc_token "$kex"; then
    set_check ssh_client pass "KexAlgorithms starts with PQC ($kex)"
  else
    set_check ssh_client fail "KexAlgorithms does not start with PQC ($kex)"
  fi
else
  set_check ssh_client skip "ssh not found"
fi

sshd_kex=""
sshd_file=""
for cand in /etc/ssh/sshd_config /private/etc/ssh/sshd_config; do
  [[ -e "$cand" ]] || continue
  if [[ -L "$cand" ]]; then continue; fi
  if [[ ! -r "$cand" ]]; then
    sshd_file="$cand"
    continue
  fi
  val="$(tr -d '\r' < "$cand" | awk 'BEGIN{IGNORECASE=1} /^[[:space:]]*KexAlgorithms[[:space:]]+/{sub(/^[[:space:]]*KexAlgorithms[[:space:]]+/,""); print; exit}')"
  if [[ -n "$val" ]]; then
    sshd_kex="$val"
    sshd_file="$cand"
  else
    sshd_file="$cand"
  fi
done
if [[ -z "$sshd_file" ]]; then
  set_check ssh_server skip "sshd_config not present"
elif [[ -n "$sshd_file" && ! -r "$sshd_file" ]]; then
  set_check ssh_server skip "sshd_config not readable without root"
elif [[ -z "$sshd_kex" ]]; then
  set_check ssh_server fail "sshd_config readable but KexAlgorithms not set"
elif first_pqc_token "$sshd_kex"; then
  set_check ssh_server pass "sshd KexAlgorithms starts with PQC ($sshd_file)"
else
  set_check ssh_server fail "sshd KexAlgorithms does not start with PQC ($sshd_kex)"
fi

proxy_set=0
proxy_detail=""
for v in https_proxy HTTPS_PROXY http_proxy HTTP_PROXY ALL_PROXY all_proxy; do
  if [[ -n "${!v:-}" ]]; then
    proxy_set=1
    proxy_detail="${proxy_detail}${v} set; "
  fi
done
if command -v scutil >/dev/null 2>&1; then
  if scutil --proxy 2>/dev/null | grep -Eq 'HTTPSEnable[[:space:]]*:[[:space:]]*1'; then
    proxy_set=1
    proxy_detail="${proxy_detail}scutil HTTPSEnable=1; "
  fi
fi
if [[ "$proxy_set" -eq 1 ]]; then
  set_check proxy fail "TLS inspection may defeat PQC: ${proxy_detail}scripts only protect traffic that is NOT intercepted"
else
  set_check proxy pass "no https_proxy/HTTPS_PROXY/system proxy detected"
fi

fail_n=0 skip_n=0 pass_n=0
for k in $KEYS; do
  case "$(get_st "$k")" in
    pass) pass_n=$((pass_n + 1)) ;;
    fail) fail_n=$((fail_n + 1)) ;;
    skip) skip_n=$((skip_n + 1)) ;;
  esac
done
overall="pass"
if [[ "$fail_n" -gt 0 ]]; then
  overall="fail"
elif [[ "$skip_n" -gt 0 ]]; then
  overall="partial"
fi

siem_esc() {
  printf '%s' "${1-}" | tr '\n\r\t' '   ' | tr -d '\000-\010\013\014\016-\037'
}

ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
hn="$(hostname 2>/dev/null || printf unknown)"
os_name="macos"
sw_vers_out="$(sw_vers -productVersion 2>/dev/null || true)"
[[ -n "$sw_vers_out" ]] && os_name="macos:${sw_vers_out}"

if [[ "$MODE" == "human" ]]; then
  printf '%-14s %-8s %s\n' "CHECK" "STATUS" "DETAIL"
  for k in $KEYS; do
    printf '%-14s %-8s %s\n' "$k" "$(get_st "$k")" "$(get_detail "$k")"
  done
  printf '\noverall=%s  hostname=%s  os=%s  time=%s\n' "$overall" "$hn" "$os_name" "$ts"
elif [[ "$MODE" == "siem" ]]; then
  printf 'timestamp=%s hostname=%s os=%s overall=%s\n' "$(siem_esc "$ts")" "$(siem_esc "$hn")" "$(siem_esc "$os_name")" "$(siem_esc "$overall")"
  for k in $KEYS; do
    printf 'checks.%s.status=%s checks.%s.detail=%s\n' "$k" "$(siem_esc "$(get_st "$k")")" "$k" "$(siem_esc "$(get_detail "$k")")"
  done
else
  printf '{'
  printf '"timestamp":"%s","hostname":"%s","os":"%s","checks":{' "$ts" "$(json_esc "$hn")" "$(json_esc "$os_name")"
  first=1
  for k in $KEYS; do
    [[ "$first" -eq 1 ]] || printf ','
    first=0
    printf '"%s":{"status":"%s","detail":"%s"}' "$k" "$(get_st "$k")" "$(json_esc "$(get_detail "$k")")"
  done
  printf '},"overall":"%s"}\n' "$overall"
fi

if [[ "$fail_n" -gt 0 ]]; then exit 1; fi
if [[ "$skip_n" -gt 0 ]]; then exit 2; fi
exit 0
