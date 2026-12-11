#!/usr/bin/env bash
# READ-ONLY PQC audit. No writes, no sudo required.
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
  local s=${1-}
  local i c out=""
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

declare -A ST DETAIL
KEYS=(chrome firefox edge thunderbird openssl ssh_client ssh_server proxy)

set_check() {
  ST["$1"]="$2"
  DETAIL["$1"]="$3"
}

readable_file() {
  [[ -e "$1" && ! -L "$1" && -f "$1" && -r "$1" ]]
}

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

chrome_ver=""
if command -v google-chrome >/dev/null 2>&1; then
  chrome_ver="$(google-chrome --version 2>/dev/null | sed -n 's/.*Chrome[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -n 1)"
elif command -v google-chrome-stable >/dev/null 2>&1; then
  chrome_ver="$(google-chrome-stable --version 2>/dev/null | sed -n 's/.*Chrome[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -n 1)"
fi

chrome_policy=0
shopt -s nullglob
for f in /etc/opt/chrome/policies/managed/*.json /etc/opt/chrome/policies/managed/*.JSON; do
  if readable_file "$f" && grep -q 'PostQuantumKeyAgreementEnabled' "$f" 2>/dev/null; then
    if grep -Eiq '"PostQuantumKeyAgreementEnabled"[[:space:]]*:[[:space:]]*(true|1)' "$f" 2>/dev/null; then
      chrome_policy=1
      break
    fi
  fi
done
shopt -u nullglob

if [[ -z "$chrome_ver" && "$chrome_policy" -eq 0 ]]; then
  set_check chrome skip "Chrome not found and no managed policy readable"
elif [[ -n "$chrome_ver" && "$chrome_ver" -lt 116 ]]; then
  set_check chrome fail "Chrome $chrome_ver < 116 (PQC policy has no effect)"
elif [[ "$chrome_policy" -eq 1 ]]; then
  set_check chrome pass "PostQuantumKeyAgreementEnabled set; version ${chrome_ver:-unknown}"
else
  set_check chrome fail "Chrome ${chrome_ver:-?} present but PostQuantumKeyAgreementEnabled not set in /etc/opt/chrome/policies/managed"
fi

edge_ver=""
if command -v microsoft-edge >/dev/null 2>&1; then
  edge_ver="$(microsoft-edge --version 2>/dev/null | sed -n 's/.*Edge[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -n 1)"
elif command -v microsoft-edge-stable >/dev/null 2>&1; then
  edge_ver="$(microsoft-edge-stable --version 2>/dev/null | sed -n 's/.*Edge[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -n 1)"
fi
edge_policy=0
shopt -s nullglob
for f in /etc/opt/edge/policies/managed/*.json /etc/opt/microsoft/edge/policies/managed/*.json; do
  if readable_file "$f" && grep -Eiq '"PostQuantumKeyAgreementEnabled"[[:space:]]*:[[:space:]]*(true|1)' "$f" 2>/dev/null; then
    edge_policy=1
    break
  fi
done
shopt -u nullglob
if [[ -z "$edge_ver" && "$edge_policy" -eq 0 ]]; then
  set_check edge skip "Edge not found and no managed policy readable"
elif [[ -n "$edge_ver" && "$edge_ver" -lt 116 ]]; then
  set_check edge fail "Edge $edge_ver < 116"
elif [[ "$edge_policy" -eq 1 ]]; then
  set_check edge pass "PostQuantumKeyAgreementEnabled set; version ${edge_ver:-unknown}"
else
  set_check edge fail "Edge ${edge_ver:-?} present but PostQuantumKeyAgreementEnabled not set"
fi

pref_ok_in_file() {
  local f=$1
  readable_file "$f" || return 1
  grep -Fq 'security.tls.enable_kyber' "$f" 2>/dev/null || return 1
  grep -Eq 'enable_kyber.*,?[[:space:]]*true|enable_kyber["'\''"]?[[:space:]]*[:=][[:space:]]*true' "$f" 2>/dev/null || return 1
  grep -Eq 'security\.tls\.version\.min' "$f" 2>/dev/null || return 1
  grep -Eq 'security\.tls\.version\.max' "$f" 2>/dev/null || return 1
  grep -Eq 'version\.min["'\''",) ]+[:=]?[[:space:]]*3|version\.min.*,[[:space:]]*3' "$f" 2>/dev/null || return 1
  grep -Eq 'version\.max["'\''",) ]+[:=]?[[:space:]]*4|version\.max.*,[[:space:]]*4' "$f" 2>/dev/null || return 1
  return 0
}


mozilla_profiles_ok() {
  local kind=$1
  local found=0 ok=0 p
  local -a roots=()
  case "$kind" in
    firefox)
      roots=(
        "${HOME:-}/.mozilla/firefox"
        "${HOME:-}/.var/app/org.mozilla.firefox/config/mozilla/firefox"
        "${HOME:-}/snap/firefox/common/.mozilla/firefox"
      )
      ;;
    thunderbird)
      roots=(
        "${HOME:-}/.thunderbird"
        "${HOME:-}/.var/app/net.thunderbird.Thunderbird/config/thunderbird"
        "${HOME:-}/.var/app/org.mozilla.thunderbird_esr/config/thunderbird"
      )
      ;;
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
    firefox) pol="/etc/firefox/policies/policies.json" ;;
    thunderbird) pol="/etc/thunderbird/policies/policies.json" ;;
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

openssl_id="" openssl_ver=""
if command -v openssl >/dev/null 2>&1; then
  openssl_id="$(openssl version 2>/dev/null | awk '{print $1}')"
  openssl_ver="$(openssl version 2>/dev/null | awk '{print $2}')"
  openssl_ver="${openssl_ver%%[^0-9.]*}"
fi
groups_ok=0
if [[ -r /etc/ssl/openssl.cnf ]] && grep -E '^[[:space:]]*Groups[[:space:]]*=' /etc/ssl/openssl.cnf 2>/dev/null | grep -q 'X25519MLKEM768'; then
  groups_ok=1
fi
if [[ -r /etc/crypto-policies/back-ends/opensslcnf.config ]] && grep -q 'X25519MLKEM768' /etc/crypto-policies/back-ends/opensslcnf.config 2>/dev/null; then
  groups_ok=1
fi
if [[ -r /etc/crypto-policies/policies/modules/PQC.pmod ]] && grep -q 'X25519MLKEM768' /etc/crypto-policies/policies/modules/PQC.pmod 2>/dev/null; then
  groups_ok=1
fi
if [[ -z "$openssl_ver" ]]; then
  set_check openssl skip "openssl not found"
elif [[ "$openssl_id" != "OpenSSL" ]]; then
  set_check openssl skip "not OpenSSL (${openssl_id:-unknown})"
elif ! printf '%s\n' "3.5.0" "$openssl_ver" | sort -V | head -n 1 | grep -qx "3.5.0"; then
  set_check openssl fail "OpenSSL $openssl_ver < 3.5.0 (no X25519MLKEM768 groups)"
elif [[ "$groups_ok" -eq 1 ]]; then
  set_check openssl pass "OpenSSL $openssl_ver with X25519MLKEM768 in Groups"
else
  set_check openssl fail "OpenSSL $openssl_ver >= 3.5 but X25519MLKEM768 not in Groups policy"
fi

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

ssh_client_ok=0
ssh_client_detail="no KexAlgorithms in ~/.ssh/config or /etc/ssh/ssh_config"
if command -v ssh >/dev/null 2>&1; then
  kex=""
  if [[ -n "${HOME:-}" ]]; then
    kex="$(kex_from_file "$HOME/.ssh/config" || true)"
  fi
  if [[ -z "$kex" ]]; then
    kex="$(kex_from_file /etc/ssh/ssh_config || true)"
  fi
  if [[ -z "$kex" ]] && command -v ssh >/dev/null 2>&1; then
    kex="$(ssh -G localhost 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2; exit}' || true)"
  fi
  if [[ -z "$kex" ]]; then
    set_check ssh_client skip "ssh present but KexAlgorithms not readable (no config / ssh -G failed)"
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
for cand in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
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
  fi
done
if [[ -z "$sshd_file" ]] && [[ ! -e /etc/ssh/sshd_config ]]; then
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
if [[ -r /etc/environment ]]; then
  if grep -Eq '^[[:space:]]*(https_proxy|HTTPS_PROXY|http_proxy|HTTP_PROXY)=' /etc/environment 2>/dev/null; then
    proxy_set=1
    proxy_detail="${proxy_detail}/etc/environment proxy; "
  fi
fi
if [[ "$proxy_set" -eq 1 ]]; then
  set_check proxy fail "TLS inspection may defeat PQC: ${proxy_detail}scripts only protect traffic that is NOT intercepted"
else
  set_check proxy pass "no https_proxy/HTTPS_PROXY/system proxy detected"
fi

fail_n=0 skip_n=0 pass_n=0
for k in "${KEYS[@]}"; do
  case "${ST[$k]}" in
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
os_name="linux"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  os_name="linux:${ID:-linux}"
fi

if [[ "$MODE" == "human" ]]; then
  printf '%-14s %-8s %s\n' "CHECK" "STATUS" "DETAIL"
  for k in "${KEYS[@]}"; do
    printf '%-14s %-8s %s\n' "$k" "${ST[$k]}" "${DETAIL[$k]}"
  done
  printf '\noverall=%s  hostname=%s  os=%s  time=%s\n' "$overall" "$hn" "$os_name" "$ts"
elif [[ "$MODE" == "siem" ]]; then
  printf 'timestamp=%s hostname=%s os=%s overall=%s\n' "$(siem_esc "$ts")" "$(siem_esc "$hn")" "$(siem_esc "$os_name")" "$(siem_esc "$overall")"
  for k in "${KEYS[@]}"; do
    printf 'checks.%s.status=%s checks.%s.detail=%s\n' "$k" "$(siem_esc "${ST[$k]}")" "$k" "$(siem_esc "${DETAIL[$k]}")"
  done
else
  printf '{'
  printf '"timestamp":"%s","hostname":"%s","os":"%s","checks":{' "$ts" "$(json_esc "$hn")" "$(json_esc "$os_name")"
  first=1
  for k in "${KEYS[@]}"; do
    [[ "$first" -eq 1 ]] || printf ','
    first=0
    printf '"%s":{"status":"%s","detail":"%s"}' "$k" "${ST[$k]}" "$(json_esc "${DETAIL[$k]}")"
  done
  printf '},"overall":"%s"}\n' "$overall"
fi

if [[ "$fail_n" -gt 0 ]]; then exit 1; fi
if [[ "$skip_n" -gt 0 ]]; then exit 2; fi
exit 0
