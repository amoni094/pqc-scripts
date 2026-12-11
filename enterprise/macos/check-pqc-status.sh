#!/usr/bin/env bash
# Read-only PQC posture audit (macOS, bash 3.2 compatible). No writes. No sudo.
# Usage: check-pqc-status.sh [--format json|human|siem|sarif|cyclonedx]
#                            [--profile hybrid|cnsa2|bsi]
set -euo pipefail

SCRIPT_VERSION='2.1.0'
MODE=json
PROFILE=hybrid

usage() {
  cat <<'EOF'
Usage: check-pqc-status.sh [--format json|human|siem|sarif|cyclonedx]
                           [--profile hybrid|cnsa2|bsi]
                           [--json|--human|--siem]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --json) MODE=json; shift ;;
    --human) MODE=human; shift ;;
    --siem) MODE=siem; shift ;;
    --format)
      [[ $# -ge 2 ]] || { echo "missing --format value" >&2; exit 1; }
      MODE="$2"; shift 2 ;;
    --format=*) MODE="${1#*=}"; shift ;;
    --profile)
      [[ $# -ge 2 ]] || { echo "missing --profile value" >&2; exit 1; }
      PROFILE="$2"; shift 2 ;;
    --profile=*) PROFILE="${1#*=}"; shift ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

case "$MODE" in json|human|siem|sarif|cyclonedx) ;; *) echo "invalid --format: $MODE" >&2; exit 1 ;; esac
case "$PROFILE" in hybrid|cnsa2|bsi) ;; *) echo "invalid --profile: $PROFILE" >&2; exit 1 ;; esac

json_esc() {
  local s=$1 out="" i c hex n
  n=${#s}
  i=0
  while [[ $i -lt $n ]]; do
    c=${s:i:1}
    case "$c" in
      \\) out="$out\\\\" ;;
      '"') out="$out\\\"" ;;
      $'\n') out="$out\\n" ;;
      $'\r') out="$out\\r" ;;
      $'\t') out="$out\\t" ;;
      *)
        printf -v hex '%d' "'$c"
        if [[ $hex -lt 32 ]]; then
          printf -v out '%s\\u%04x' "$out" "$hex"
        else
          out="$out$c"
        fi
        ;;
    esac
    i=$((i + 1))
  done
  printf '%s' "$out"
}

sanitize_detail() { printf '%s' "${1-}" | tr '\t\n\r' '   '; }

ST_chrome=skip ST_firefox=skip ST_edge=skip ST_thunderbird=skip
ST_openssl=skip ST_ssh_client=skip ST_ssh_server=skip ST_proxy=skip
ST_draft_names=skip ST_ssh_host_keys=skip ST_ssh_user_keys=skip ST_tls_live_probe=skip
D_chrome="" D_firefox="" D_edge="" D_thunderbird=""
D_openssl="" D_ssh_client="" D_ssh_server="" D_proxy=""
D_draft_names="" D_ssh_host_keys="" D_ssh_user_keys="" D_tls_live_probe=""

KEYS="chrome firefox edge thunderbird openssl ssh_client ssh_server proxy draft_names ssh_host_keys ssh_user_keys tls_live_probe"

set_check() {
  local k=$1 s=$2 d
  d=$(sanitize_detail "${3-}")
  case "$k" in
    chrome) ST_chrome=$s; D_chrome=$d ;;
    firefox) ST_firefox=$s; D_firefox=$d ;;
    edge) ST_edge=$s; D_edge=$d ;;
    thunderbird) ST_thunderbird=$s; D_thunderbird=$d ;;
    openssl) ST_openssl=$s; D_openssl=$d ;;
    ssh_client) ST_ssh_client=$s; D_ssh_client=$d ;;
    ssh_server) ST_ssh_server=$s; D_ssh_server=$d ;;
    proxy) ST_proxy=$s; D_proxy=$d ;;
    draft_names) ST_draft_names=$s; D_draft_names=$d ;;
    ssh_host_keys) ST_ssh_host_keys=$s; D_ssh_host_keys=$d ;;
    ssh_user_keys) ST_ssh_user_keys=$s; D_ssh_user_keys=$d ;;
    tls_live_probe) ST_tls_live_probe=$s; D_tls_live_probe=$d ;;
  esac
}

get_st() {
  case "$1" in
    chrome) printf '%s' "$ST_chrome" ;;
    firefox) printf '%s' "$ST_firefox" ;;
    edge) printf '%s' "$ST_edge" ;;
    thunderbird) printf '%s' "$ST_thunderbird" ;;
    openssl) printf '%s' "$ST_openssl" ;;
    ssh_client) printf '%s' "$ST_ssh_client" ;;
    ssh_server) printf '%s' "$ST_ssh_server" ;;
    proxy) printf '%s' "$ST_proxy" ;;
    draft_names) printf '%s' "$ST_draft_names" ;;
    ssh_host_keys) printf '%s' "$ST_ssh_host_keys" ;;
    ssh_user_keys) printf '%s' "$ST_ssh_user_keys" ;;
    tls_live_probe) printf '%s' "$ST_tls_live_probe" ;;
  esac
}

get_detail() {
  case "$1" in
    chrome) printf '%s' "$D_chrome" ;;
    firefox) printf '%s' "$D_firefox" ;;
    edge) printf '%s' "$D_edge" ;;
    thunderbird) printf '%s' "$D_thunderbird" ;;
    openssl) printf '%s' "$D_openssl" ;;
    ssh_client) printf '%s' "$D_ssh_client" ;;
    ssh_server) printf '%s' "$D_ssh_server" ;;
    proxy) printf '%s' "$D_proxy" ;;
    draft_names) printf '%s' "$D_draft_names" ;;
    ssh_host_keys) printf '%s' "$D_ssh_host_keys" ;;
    ssh_user_keys) printf '%s' "$D_ssh_user_keys" ;;
    tls_live_probe) printf '%s' "$D_tls_live_probe" ;;
  esac
}

readable_file() {
  local f=$1
  [[ -n "$f" && -e "$f" && -f "$f" && ! -L "$f" && -r "$f" ]]
}

plist_true() {
  local f=$1 key=$2
  plutil -extract "$key" raw "$f" 2>/dev/null | grep -Eqi '^(true|1)$'
}

json_true_pref() {
  grep -Eq "\"${2}\"[[:space:]]*:[[:space:]]*true" "$1" 2>/dev/null
}

check_chrome() {
  local f="/Library/Managed Preferences/com.google.Chrome.plist"
  if ! readable_file "$f"; then set_check chrome skip "managed Chrome plist not present"; return; fi
  if plist_true "$f" PostQuantumKeyAgreementEnabled; then
    set_check chrome pass "PostQuantumKeyAgreementEnabled=true"
  else
    set_check chrome fail "PostQuantumKeyAgreementEnabled not true"
  fi
}

check_edge() {
  local f="/Library/Managed Preferences/com.microsoft.Edge.plist"
  if ! readable_file "$f"; then set_check edge skip "managed Edge plist not present"; return; fi
  if plist_true "$f" PostQuantumKeyAgreementEnabled; then
    set_check edge pass "PostQuantumKeyAgreementEnabled=true"
  else
    set_check edge fail "PostQuantumKeyAgreementEnabled not true"
  fi
}

check_firefox() {
  local f="/Library/Managed Preferences/org.mozilla.firefox.plist"
  local j="/Library/Application Support/Firefox/policies/policies.json"
  if readable_file "$j" && grep -Eq '"security.tls.enable_kyber"[[:space:]]*:[[:space:]]*true' "$j" \
     && grep -Eq '"security.tls.version.min"[[:space:]]*:[[:space:]]*3' "$j"; then
    set_check firefox pass "enable_kyber=true and TLS min=1.3"
    return
  fi
  if ! readable_file "$f"; then set_check firefox skip "Firefox policies not present"; return; fi
  set_check firefox fail "kyber/TLS min prefs not both set"
}

check_thunderbird() {
  local j="/Library/Application Support/Thunderbird/policies/policies.json"
  if ! readable_file "$j"; then set_check thunderbird skip "policies.json not present"; return; fi
  if grep -Eq '"security.tls.enable_kyber"[[:space:]]*:[[:space:]]*true' "$j"; then
    set_check thunderbird pass "enable_kyber=true"
  else
    set_check thunderbird fail "enable_kyber not true"
  fi
}

_has_token() { printf '%s' "$1" | grep -Fqi -- "$2"; }

check_openssl() {
  if ! command -v openssl >/dev/null 2>&1; then
    set_check openssl skip "openssl not in PATH"; return
  fi
  local groups=""
  groups=$(openssl list -public-key-algorithms 2>/dev/null || true)
  groups="$groups
$(openssl list -kem-algorithms 2>/dev/null || true)
$(openssl ecparam -list_curves 2>/dev/null || true)"
  local has768=0 has1024=0 hasp256=0 hasp384=0 aes=0
  _has_token "$groups" X25519MLKEM768 && has768=1
  _has_token "$groups" ML-KEM-1024 && has1024=1
  _has_token "$groups" MLKEM1024 && has1024=1
  _has_token "$groups" SecP384r1MLKEM1024 && hasp384=1
  _has_token "$groups" SecP256r1MLKEM768 && hasp256=1
  openssl ciphers -v 'AES256' 2>/dev/null | grep -q . && aes=1
  case "$PROFILE" in
    cnsa2)
      if [[ $has1024 -eq 1 || $hasp384 -eq 1 ]]; then
        if [[ $aes -eq 1 ]]; then
          set_check openssl pass "ML-KEM-1024/SecP384r1MLKEM1024 present; AES-256 available (cnsa2)"
        else
          set_check openssl warn "ML-KEM-1024 present but AES-256 not confirmed (cnsa2 requires AES-256)"
        fi
      elif [[ $has768 -eq 1 ]]; then
        set_check openssl warn "X25519MLKEM768 is not fully CNSA 2.0; ML-KEM-1024 required"
      else
        set_check openssl fail "no ML-KEM-1024 or X25519MLKEM768 (cnsa2)"
      fi
      ;;
    bsi)
      if [[ $has768 -eq 1 || $hasp256 -eq 1 || $hasp384 -eq 1 ]]; then
        set_check openssl pass "BSI group present"
      else
        set_check openssl fail "no BSI-accepted hybrid ML-KEM group"
      fi
      ;;
    *)
      if [[ $has768 -eq 1 ]]; then
        set_check openssl pass "X25519MLKEM768 present"
      else
        set_check openssl fail "X25519MLKEM768 not listed"
      fi
      ;;
  esac
}

_ssh_has_pqc_kex() {
  printf '%s' "$1" | grep -Eq 'mlkem768x25519-sha256|sntrup761x25519-sha512'
}

check_ssh_client() {
  if ! command -v ssh >/dev/null 2>&1; then
    set_check ssh_client skip "ssh not in PATH"; return
  fi
  local q cfg=""
  q=$(ssh -Q kex 2>/dev/null || true)
  readable_file "${HOME}/.ssh/config" && cfg=$(cat -- "${HOME}/.ssh/config" 2>/dev/null || true)
  if _ssh_has_pqc_kex "$q" || _ssh_has_pqc_kex "$cfg"; then
    set_check ssh_client pass "PQC KEX offered or configured"
  else
    set_check ssh_client fail "no mlkem/sntrup KEX in ssh -Q or ~/.ssh/config"
  fi
}

check_ssh_server() {
  local f=/etc/ssh/sshd_config blob="" d
  if ! readable_file "$f"; then
    set_check ssh_server skip "sshd_config not readable"; return
  fi
  blob=$(cat -- "$f" 2>/dev/null || true)
  if [[ -d /etc/ssh/sshd_config.d ]]; then
    for d in /etc/ssh/sshd_config.d/*; do
      readable_file "$d" || continue
      blob="$blob
$(cat -- "$d" 2>/dev/null || true)"
    done
  fi
  if _ssh_has_pqc_kex "$blob"; then
    set_check ssh_server pass "PQC KexAlgorithms in sshd_config"
  else
    set_check ssh_server fail "no mlkem/sntrup in sshd_config"
  fi
}

check_proxy() {
  local hits=""
  [[ -n "${https_proxy-}" ]] && hits="$hits https_proxy"
  [[ -n "${HTTPS_PROXY-}" ]] && hits="$hits HTTPS_PROXY"
  [[ -n "${http_proxy-}" ]] && hits="$hits http_proxy"
  [[ -n "${HTTP_PROXY-}" ]] && hits="$hits HTTP_PROXY"
  [[ -n "${ALL_PROXY-}" ]] && hits="$hits ALL_PROXY"
  [[ -n "${all_proxy-}" ]] && hits="$hits all_proxy"
  if command -v networksetup >/dev/null 2>&1; then
    local n
    n=$(networksetup -getwebproxy Wi-Fi 2>/dev/null || true)
    printf '%s' "$n" | grep -Eqi 'Enabled:[[:space:]]*Yes' && hits="$hits networksetup"
  fi
  if [[ -n "$hits" ]]; then
    set_check proxy fail "proxy configured ($hits); TLS inspection would terminate PQC"
  else
    set_check proxy pass "no proxy environment detected"
  fi
}

_file_has_draft_kyber() {
  local f=$1
  readable_file "$f" || return 1
  if grep -Eiq 'X25519Kyber768Draft00|x25519_kyber768' "$f" 2>/dev/null; then
    return 0
  fi
  if grep -Eiq 'kyber768|[Kk]yber' "$f" 2>/dev/null; then
    if grep -Ei 'kyber768|[Kk]yber' "$f" 2>/dev/null | grep -Eiv 'mlkem|ML-KEM' | grep -Eq .; then
      return 0
    fi
  fi
  return 1
}

check_draft_names() {
  local hits="" f d
  for f in "${HOME}/.ssh/config" /etc/ssh/ssh_config /etc/ssh/sshd_config /etc/ssl/openssl.cnf /opt/homebrew/etc/openssl@3/openssl.cnf; do
    _file_has_draft_kyber "$f" && hits="$hits $f"
  done
  for d in /etc/ssh/ssh_config.d /etc/ssh/sshd_config.d; do
    [[ -d "$d" ]] || continue
    for f in "$d"/*; do
      _file_has_draft_kyber "$f" && hits="$hits $f"
    done
  done
  if [[ -n "$hits" ]]; then
    set_check draft_names fail "Obsolete draft Kyber name in SSH config — replace with mlkem768x25519-sha256 ($hits)"
  else
    local any=0
    for f in "${HOME}/.ssh/config" /etc/ssh/ssh_config /etc/ssh/sshd_config; do
      readable_file "$f" && any=1
    done
    if [[ $any -eq 1 ]]; then
      set_check draft_names pass "no draft Kyber names in SSH/OpenSSL configs"
    else
      set_check draft_names skip "no SSH/OpenSSL config files readable"
    fi
  fi
}

check_ssh_host_keys() {
  local has_ed=0 has_rsa=0 has_ecdsa=0 readable=0 f typ
  for f in /etc/ssh/ssh_host_*.pub; do
    [[ -e "$f" && -f "$f" && ! -L "$f" && -r "$f" ]] || continue
    readable=1
    typ=$(awk '{print $1}' "$f" 2>/dev/null || true)
    case "$typ" in
      ssh-ed25519) has_ed=1 ;;
      ssh-rsa|ssh-dss) has_rsa=1 ;;
      ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) has_ecdsa=1 ;;
    esac
  done
  if [[ $readable -eq 0 ]]; then
    set_check ssh_host_keys skip "host keys not readable (need access to /etc/ssh/ssh_host_*.pub)"
    return
  fi
  if [[ ( $has_ed -eq 1 || $has_ecdsa -eq 1 ) && $has_rsa -eq 0 ]]; then
    set_check ssh_host_keys pass "only Ed25519/ECDSA host keys"
  elif [[ $has_ed -eq 1 && $has_rsa -eq 1 ]]; then
    set_check ssh_host_keys warn "Ed25519 host key present but RSA also active; consider removing RSA host key after all clients migrate"
  elif [[ $has_rsa -eq 1 && $has_ed -eq 0 && $has_ecdsa -eq 0 ]]; then
    set_check ssh_host_keys fail "No Ed25519 host key; generate with ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key"
  else
    set_check ssh_host_keys warn "host keys present but mix is unclassified"
  fi
}

check_ssh_user_keys() {
  local has_ed=0 has_rsa=0 any=0 f typ
  for f in "${HOME}"/.ssh/id_*.pub; do
    [[ -e "$f" && -f "$f" && ! -L "$f" && -r "$f" ]] || continue
    any=1
    typ=$(awk '{print $1}' "$f" 2>/dev/null || true)
    case "$typ" in
      ssh-ed25519) has_ed=1 ;;
      ssh-rsa|ssh-dss) has_rsa=1 ;;
    esac
  done
  if [[ $any -eq 0 ]]; then
    set_check ssh_user_keys skip "no ~/.ssh/id_*.pub keys"; return
  fi
  if [[ $has_rsa -eq 1 ]]; then
    set_check ssh_user_keys warn "RSA SSH user key found. Generate Ed25519: ssh-keygen -t ed25519"
  elif [[ $has_ed -eq 1 ]]; then
    set_check ssh_user_keys pass "Ed25519 user key present"
  else
    set_check ssh_user_keys skip "user keys present but neither RSA nor Ed25519"
  fi
}

_tls_groups_for_profile() {
  case "$PROFILE" in
    cnsa2) printf '%s' 'SecP384r1MLKEM1024:X25519MLKEM768:X25519' ;;
    bsi) printf '%s' 'SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024:X25519' ;;
    *) printf '%s' 'X25519MLKEM768:X25519' ;;
  esac
}

_run_tls_probe() {
  local groups=$1
  command -v openssl >/dev/null 2>&1 || return 127
  if command -v gtimeout >/dev/null 2>&1; then
    echo | gtimeout -k 1 5 openssl s_client -connect pq.cloudflareresearch.com:443 -groups "$groups" 2>&1 || return $?
    return 0
  fi
  if command -v timeout >/dev/null 2>&1; then
    echo | timeout -k 1 5 openssl s_client -connect pq.cloudflareresearch.com:443 -groups "$groups" 2>&1 || return $?
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$groups" <<'PY'
import subprocess, sys
groups = sys.argv[1]
try:
    r = subprocess.run(
        ["openssl", "s_client", "-connect", "pq.cloudflareresearch.com:443", "-groups", groups],
        input=b"\n", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5,
    )
    sys.stdout.buffer.write(r.stdout)
    sys.exit(r.returncode)
except subprocess.TimeoutExpired:
    sys.exit(124)
except FileNotFoundError:
    sys.exit(127)
PY
    return $?
  fi
  return 126
}

check_tls_live_probe() {
  if ! command -v openssl >/dev/null 2>&1; then
    set_check tls_live_probe skip "openssl not available"; return
  fi
  local groups out rc=0 negotiated
  groups=$(_tls_groups_for_profile)
  set +e
  out=$(_run_tls_probe "$groups")
  rc=$?
  set -e
  if [[ $rc -eq 127 ]]; then set_check tls_live_probe skip "openssl not available"; return; fi
  if [[ $rc -eq 126 ]]; then set_check tls_live_probe skip "no timeout tool (timeout or python3) for 5s probe cap"; return; fi
  if [[ $rc -eq 124 ]]; then set_check tls_live_probe skip "connection timed out after 5s"; return; fi
  if [[ $rc -ne 0 ]] && ! printf '%s' "$out" | grep -qiE 'Negotiated|Server Temp Key|group'; then
    set_check tls_live_probe skip "connection failed or unexpected output (offline?)"; return
  fi
  negotiated=$(printf '%s' "$out" | grep -iE 'Server Temp Key|Negotiated TLS1.3 group|Negotiated TLS 1.3 group|group:' | head -n 5 | tr '\n' ' ')
  negotiated=$(sanitize_detail "$negotiated")
  if printf '%s' "$out" | grep -Eqi 'X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM768|MLKEM1024'; then
    set_check tls_live_probe pass "negotiated PQC group: ${negotiated:-hybrid ML-KEM}"
  elif printf '%s' "$out" | grep -Eqi 'Kyber768|X25519Kyber768|kyber'; then
    set_check tls_live_probe warn "draft Kyber name in live probe: $negotiated"
  elif printf '%s' "$out" | grep -Eqi 'X25519|P-256|P-384|secp256r1|prime256v1|ECDH'; then
    set_check tls_live_probe fail "classical only: $negotiated"
  else
    set_check tls_live_probe skip "could not parse negotiated group from openssl output"
  fi
}

check_chrome
check_firefox
check_edge
check_thunderbird
check_openssl
check_ssh_client
check_ssh_server
check_proxy
check_draft_names
check_ssh_host_keys
check_ssh_user_keys
check_tls_live_probe

pass_n=0 fail_n=0 skip_n=0 warn_n=0
for k in $KEYS; do
  case "$(get_st "$k")" in
    pass) pass_n=$((pass_n+1)) ;;
    fail) fail_n=$((fail_n+1)) ;;
    warn) warn_n=$((warn_n+1)) ;;
    *) skip_n=$((skip_n+1)) ;;
  esac
done
overall=pass
if [[ $fail_n -gt 0 ]]; then overall=fail
elif [[ $skip_n -gt 0 || $warn_n -gt 0 ]]; then overall=partial
fi

hn=$(hostname 2>/dev/null || printf unknown)
os=$(uname -s 2>/dev/null || printf unknown)
ts=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)

emit_python() {
  local py=python3 tsv
  command -v python3 >/dev/null 2>&1 || py=python
  command -v "$py" >/dev/null 2>&1 || return 1
  tsv=$(mktemp "${TMPDIR:-/tmp}/pqc-status.XXXXXX") || return 1
  for k in $KEYS; do
    printf '%s\t%s\t%s\n' "$k" "$(get_st "$k")" "$(get_detail "$k")"
  done > "$tsv"
  "$py" - "$MODE" "$PROFILE" "$hn" "$os" "$overall" "$ts" "$SCRIPT_VERSION" "$tsv" <<'PY'
import json, sys, os
mode, profile, hn, osname, overall, ts, ver, tsv = sys.argv[1:9]
checks = []
try:
    with open(tsv, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t", 2)
            if len(parts) < 3:
                continue
            checks.append({"name": parts[0], "status": parts[1], "detail": parts[2]})
finally:
    try:
        os.remove(tsv)
    except OSError:
        pass

def rid(n):
    return "pqc/" + n.replace("_", "-")

NAME_MAP = {
    "chrome": "Chrome TLS KEM", "firefox": "Firefox TLS KEM", "edge": "Edge TLS KEM",
    "thunderbird": "Thunderbird TLS KEM", "openssl": "OpenSSL KEM",
    "ssh_client": "SSH client KEX", "ssh_server": "SSH server KEX",
    "proxy": "HTTP(S) proxy", "draft_names": "Draft Kyber names",
    "ssh_host_keys": "SSH host keys", "ssh_user_keys": "SSH user keys",
    "tls_live_probe": "TLS live probe KEM",
}

def algo_of(detail):
    for a in (
        "SecP384r1MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768",
        "ML-KEM-1024", "ML-KEM-768", "mlkem768x25519-sha256",
        "sntrup761x25519-sha512@openssh.com", "X25519", "ssh-ed25519", "ssh-rsa",
    ):
        if a.lower() in detail.lower():
            return a
    return "unknown"

def param_of(algo):
    if "1024" in algo: return "1024"
    if "768" in algo: return "768"
    if "ed25519" in algo.lower(): return "25519"
    if "rsa" in algo.lower(): return "rsa"
    return "unknown"

if mode == "sarif":
    rules, seen, results = [], set(), []
    for c in checks:
        i = rid(c["name"])
        if i not in seen:
            seen.add(i)
            rules.append({"id": i, "name": c["name"], "shortDescription": {"text": "PQC check: " + c["name"]}})
        if c["status"] in ("fail", "warn"):
            results.append({"ruleId": rid(c["name"]), "level": "error" if c["status"] == "fail" else "warning", "message": {"text": c["detail"]}})
    json.dump({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
               "runs": [{"tool": {"driver": {"name": "pqc-scripts", "version": ver, "rules": rules}}, "results": results}]},
              sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")
elif mode == "cyclonedx":
    components = []
    for c in checks:
        algo = algo_of(c["detail"])
        components.append({
            "type": "cryptographic-asset",
            "name": NAME_MAP.get(c["name"], c["name"]),
            "cryptoProperties": {"algorithm": algo, "algorithmProperties": {"primitive": "kem", "parameterSetIdentifier": param_of(algo)}},
            "evidence": {"occurrences": [{"location": c["detail"][:240] or c["name"]}]},
        })
    json.dump({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": "urn:uuid:2703ad09-1a68-4e03-9b8a-7ac3a7c7a4cf",
        "metadata": {"timestamp": ts, "tools": [{"vendor": "pqc-scripts", "name": "check-pqc-status", "version": ver}]},
        "components": components, "vulnerabilities": [],
    }, sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")
else:
    sys.exit(2)
PY
}

if [[ "$MODE" == json ]]; then
  printf '{'
  printf '"generated":"%s","hostname":"%s","os":"%s","profile":"%s","overall":"%s","checks":{' \
    "$(json_esc "$ts")" "$(json_esc "$hn")" "$(json_esc "$os")" "$(json_esc "$PROFILE")" "$(json_esc "$overall")"
  first=1
  for k in $KEYS; do
    [[ $first -eq 1 ]] && first=0 || printf ','
    printf '"%s":{"status":"%s","detail":"%s"}' "$(json_esc "$k")" "$(json_esc "$(get_st "$k")")" "$(json_esc "$(get_detail "$k")")"
  done
  printf '}}\n'
elif [[ "$MODE" == siem ]]; then
  printf 'pqc_status generated=%s hostname=%s os=%s profile=%s overall=%s' \
    "$(json_esc "$ts")" "$(json_esc "$hn")" "$(json_esc "$os")" "$(json_esc "$PROFILE")" "$(json_esc "$overall")"
  for k in $KEYS; do
    printf ' %s_status=%s %s_detail="%s"' "$k" "$(get_st "$k")" "$k" "$(json_esc "$(get_detail "$k")")"
  done
  printf '\n'
elif [[ "$MODE" == human ]]; then
  printf '%-16s %-8s %s\n' CHECK STATUS DETAIL
  printf '%-16s %-8s %s\n' ---- ------ ------
  for k in $KEYS; do
    printf '%-16s %-8s %s\n' "$k" "$(get_st "$k")" "$(get_detail "$k")"
  done
  printf '\noverall=%s profile=%s pass=%s fail=%s warn=%s skip=%s\n' \
    "$overall" "$PROFILE" "$pass_n" "$fail_n" "$warn_n" "$skip_n"
elif [[ "$MODE" == sarif || "$MODE" == cyclonedx ]]; then
  if ! emit_python; then
    echo "python3 required for --format $MODE" >&2
    exit 1
  fi
fi

if [[ "$overall" == fail ]]; then exit 1; fi
if [[ "$overall" == partial ]]; then exit 2; fi
exit 0
