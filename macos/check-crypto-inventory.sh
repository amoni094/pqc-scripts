#!/usr/bin/env bash
# Shallow cryptographic inventory (macOS, bash 3.2). Read-only. No sudo required.
# Usage: check-crypto-inventory.sh [--format json|human|sarif|cyclonedx]
set -euo pipefail

SCRIPT_VERSION='2.1.0'
MODE=json

usage() {
  cat <<'EOF'
Usage: check-crypto-inventory.sh [--format json|human|sarif|cyclonedx]
Scans user-level (and readable system) crypto artifacts. No writes.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --format)
      [[ $# -ge 2 ]] || { echo "missing --format value" >&2; exit 1; }
      MODE="$2"; shift 2 ;;
    --format=*) MODE="${1#*=}"; shift ;;
    --json) MODE=json; shift ;;
    --human) MODE=human; shift ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

case "$MODE" in json|human|sarif|cyclonedx) ;; *) echo "invalid --format: $MODE" >&2; exit 1 ;; esac

TMPDIR_INV=$(mktemp -d "${TMPDIR:-/tmp}/pqc-inv.XXXXXX")
cleanup() { rm -rf "$TMPDIR_INV"; }
trap cleanup EXIT INT HUP TERM
ITEMS_FILE="$TMPDIR_INV/items.tsv"
: > "$ITEMS_FILE"

json_esc() {
  local s=$1 out="" i c hex n
  n=${#s}; i=0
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
        if [[ $hex -lt 32 ]]; then printf -v out '%s\\u%04x' "$out" "$hex"; else out="$out$c"; fi
        ;;
    esac
    i=$((i + 1))
  done
  printf '%s' "$out"
}

sanitize() { printf '%s' "${1-}" | tr '\t\n\r' '   '; }

add_item() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$(sanitize "$1")" "$(sanitize "$2")" "$(sanitize "$3")" \
    "$(sanitize "$4")" "$(sanitize "$5")" "$(sanitize "$6")" >> "$ITEMS_FILE"
}

is_regular_readable() {
  local f=$1
  [[ -n "$f" && -e "$f" && -f "$f" && ! -L "$f" && -r "$f" ]]
}

scan_ssh_pub() {
  local f=$1
  is_regular_readable "$f" || return 0
  local typ bits
  typ=$(awk '{print $1}' "$f" 2>/dev/null || true)
  bits=""
  case "$typ" in
    ssh-rsa)
      if command -v ssh-keygen >/dev/null 2>&1; then
        bits=$(ssh-keygen -lf "$f" 2>/dev/null | awk '{print $1}' || true)
      fi
      add_item ssh-key "$f" "RSA" "${bits:-unknown}" "" "Replace RSA key with Ed25519: ssh-keygen -t ed25519"
      ;;
    ssh-dss)
      add_item ssh-key "$f" "DSA" "" "" "DSA is obsolete; generate Ed25519: ssh-keygen -t ed25519"
      ;;
    ssh-ed25519)
      add_item ssh-key "$f" "Ed25519" "" "" "OK — modern host/user key"
      ;;
    ecdsa-sha2-nistp256)
      add_item ssh-key "$f" "ECDSA-P256" "" "" "ECDSA P-256 is classical; prefer Ed25519"
      ;;
    ecdsa-sha2-nistp384|ecdsa-sha2-nistp521)
      add_item ssh-key "$f" "$typ" "" "" "ECDSA is classical; prefer Ed25519"
      ;;
  esac
}

if [[ -d "${HOME}/.ssh" ]]; then
  for f in "${HOME}"/.ssh/id_*.pub; do
    scan_ssh_pub "$f"
  done
fi
if [[ -d /etc/ssh ]]; then
  for f in /etc/ssh/ssh_host_*.pub; do
    scan_ssh_pub "$f"
  done
fi

scan_one_cert() {
  local f=$1
  is_regular_readable "$f" || return 0
  command -v openssl >/dev/null 2>&1 || return 0
  local txt after algo bits cutoff exp_epoch flag action
  txt=$(openssl x509 -in "$f" -noout -subject -enddate -text 2>/dev/null || true)
  [[ -n "$txt" ]] || return 0
  after=$(printf '%s' "$txt" | awk -F= '/notAfter=/ {print $2; exit}')
  algo=unknown
  bits=""
  bits=$(printf '%s' "$txt" | awk '/Public-Key:/ {gsub(/[^0-9]/,"",$2); print $2; exit}')
  if printf '%s' "$txt" | grep -qi 'rsaEncryption\|Public Key Algorithm: rsa'; then
    algo=RSA
  elif printf '%s' "$txt" | grep -qi 'id-ecPublicKey\|Public Key Algorithm: id-ec'; then
    if printf '%s' "$txt" | grep -qi 'prime256v1\|secp256r1\|ASN1 OID: prime256v1'; then
      algo=ECDSA-P256
    else
      algo=ECDSA
    fi
  elif printf '%s' "$txt" | grep -qi 'ed25519'; then
    algo=Ed25519
  fi
  cutoff=$(date -u -j -f '%Y-%m-%d' '2030-01-01' +%s 2>/dev/null || printf '1893456000')
  exp_epoch=$(date -j -f '%b %d %T %Y %Z' "$after" +%s 2>/dev/null || printf '0')
  flag=0
  if [[ "$algo" == RSA || "$algo" == ECDSA-P256 ]]; then
    if [[ "$exp_epoch" -gt "$cutoff" || "$exp_epoch" -eq 0 ]]; then
      flag=1
    fi
  fi
  action="none"
  if [[ $flag -eq 1 ]]; then
    action="Classical $algo cert expires after 2030 (or unknown); plan ML-DSA/composite replacement when PKI allows"
  fi
  if [[ $flag -eq 1 || "$algo" == RSA || "$algo" == ECDSA-P256 ]]; then
    add_item tls-cert "$f" "$algo" "$bits" "$after" "$action"
  fi
}

scan_cert_dir() {
  local dir=$1 f
  [[ -d "$dir" && -r "$dir" ]] || return 0
  find "$dir" -maxdepth 2 \( -type f -o -type l \) 2>/dev/null | while IFS= read -r f; do
    [[ -L "$f" ]] && continue
    [[ -f "$f" ]] || continue
    scan_one_cert "$f"
  done
}

command -v openssl >/dev/null 2>&1 && scan_cert_dir /etc/ssl/certs
command -v openssl >/dev/null 2>&1 && scan_cert_dir "${HOME}/.local/share/ca-certificates"

# Keychain: stream PEM one cert at a time (do not load the whole store).
if command -v security >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1; then
  security find-certificate -a -p 2>/dev/null | python3 /dev/fd/3 "$ITEMS_FILE" "$TMPDIR_INV" 3<<'PY' || true
import sys, os, subprocess, tempfile
items, outdir = sys.argv[1], sys.argv[2]
buf = []
in_c = False
cutoff = 1893456000  # 2030-01-01 UTC
def process(pem):
    fd, path = tempfile.mkstemp(prefix="kc-", suffix=".pem", dir=outdir)
    try:
        os.write(fd, pem.encode("utf-8", "replace"))
        os.close(fd)
        fd = None
        r = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-enddate", "-text"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
        txt = r.stdout.decode("utf-8", "replace")
        if not txt:
            return
        algo = "unknown"
        bits = ""
        if "rsaEncryption" in txt or "Public Key Algorithm: rsa" in txt.lower():
            algo = "RSA"
        elif "id-ecPublicKey" in txt or "Public Key Algorithm: id-ec" in txt.lower():
            algo = "ECDSA-P256" if ("prime256v1" in txt or "secp256r1" in txt) else "ECDSA"
        for line in txt.splitlines():
            if "Public-Key:" in line:
                bits = "".join(ch for ch in line if ch.isdigit())
                break
        after = ""
        for line in txt.splitlines():
            if "notAfter=" in line:
                after = line.split("=", 1)[-1].strip()
                break
        action = "none"
        if algo in ("RSA", "ECDSA-P256"):
            action = "Classical %s cert expires after 2030 (or unknown); plan ML-DSA/composite replacement when PKI allows" % algo
            with open(items, "a", encoding="utf-8") as fh:
                fh.write("\t".join(["tls-cert", "keychain", algo, bits, after.replace("\t"," "), action]) + "\n")
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.remove(path)
        except OSError:
            pass

for line in sys.stdin:
    if "BEGIN CERTIFICATE" in line:
        in_c = True
        buf = [line]
    elif in_c:
        buf.append(line)
        if "END CERTIFICATE" in line:
            process("".join(buf))
            buf = []
            in_c = False
PY
fi

if command -v gpg >/dev/null 2>&1; then
  gpg --list-keys --with-colons 2>/dev/null | while IFS=: read -r type trust len algo rest; do
    [[ "$type" == pub ]] || continue
    case "$algo" in
      1|2|3) add_item gpg-key "gpg" "RSA" "$len" "" "GnuPG RSA key; ML-KEM not yet in GnuPG stable" ;;
      17) add_item gpg-key "gpg" "DSA" "$len" "" "DSA GPG key is obsolete" ;;
      19) add_item gpg-key "gpg" "ECDSA" "$len" "" "ECDSA GPG key is classical" ;;
      22) add_item gpg-key "gpg" "Ed25519" "$len" "" "OK for signatures; encryption still classical unless experimental PQC" ;;
    esac
  done
else
  add_item gpg-key "" "n/a" "" "" "gpg not installed; skipped"
fi

if [[ -f "${HOME}/.gnupg/pubring.kbx" && ! -L "${HOME}/.gnupg/pubring.kbx" ]]; then
  add_item credential "${HOME}/.gnupg/pubring.kbx" "OpenPGP" "" "" "pubring.kbx present; ML-KEM not yet in GnuPG stable"
fi

if [[ -d "$HOME" ]]; then
  find "$HOME" -maxdepth 5 \( -name '*.p12' -o -name '*.pfx' \) \
    -not -path '*/.cache/*' -not -path '*/node_modules/*' -not -path '*/.git/*' \
    2>/dev/null | while IFS= read -r f; do
    [[ -L "$f" ]] && continue
    [[ -f "$f" ]] || continue
    add_item code-signing "$f" "PKCS12" "" "" "PKCS#12 may hold classical certs; inventory privately, do not commit"
  done
fi

hn=$(hostname 2>/dev/null || printf unknown)
ts=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)
uuid=$(uuidgen 2>/dev/null || python3 -c 'import uuid; print(uuid.uuid4())' 2>/dev/null || printf '00000000-0000-4000-8000-000000000000')

emit_python() {
  local py=python3
  command -v python3 >/dev/null 2>&1 || py=python
  command -v "$py" >/dev/null 2>&1 || return 1
  "$py" - "$MODE" "$ts" "$hn" "$uuid" "$SCRIPT_VERSION" "$ITEMS_FILE" <<'PY'
import json, sys
mode, ts, hn, uuid, ver, path = sys.argv[1:7]
items = []
with open(path, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        line = line.rstrip("\n")
        if not line:
            continue
        p = line.split("\t")
        while len(p) < 6:
            p.append("")
        items.append({"type": p[0], "path": p[1], "algorithm": p[2], "key_size": p[3], "expiry": p[4], "action": p[5]})
if mode == "json":
    json.dump({"generated": ts, "hostname": hn, "items": items}, sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")
elif mode == "sarif":
    results = []
    for it in items:
        if it["action"] in ("", "none") or it["action"].startswith("OK"):
            continue
        results.append({
            "ruleId": "pqc/inventory", "level": "warning",
            "message": {"text": "{0}: {1} — {2}".format(it["type"], it["path"], it["action"])},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": it["path"] or "unknown"}}}],
        })
    json.dump({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
               "runs": [{"tool": {"driver": {"name": "pqc-scripts", "version": ver,
                 "rules": [{"id": "pqc/inventory", "name": "crypto-inventory",
                            "shortDescription": {"text": "Classical crypto artifact"}}]}}, "results": results}]},
              sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")
elif mode == "cyclonedx":
    comps = []
    for it in items:
        comps.append({
            "type": "cryptographic-asset",
            "name": it["type"] + " " + (it["path"] or it["algorithm"]),
            "cryptoProperties": {"algorithm": it["algorithm"] or "unknown",
                                 "algorithmProperties": {"primitive": "pke", "parameterSetIdentifier": it["key_size"] or "unknown"}},
            "evidence": {"occurrences": [{"location": it["path"] or it["type"]}]},
        })
    json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "serialNumber": "urn:uuid:" + uuid,
               "metadata": {"timestamp": ts, "tools": [{"vendor": "pqc-scripts", "name": "check-crypto-inventory", "version": ver}]},
               "components": comps, "vulnerabilities": []}, sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")
else:
    sys.exit(2)
PY
}

if [[ "$MODE" == human ]]; then
  printf '%-12s %-40s %-14s %-8s %-24s %s\n' TYPE PATH ALGO SIZE EXPIRY ACTION
  if [[ -s "$ITEMS_FILE" ]]; then
    while IFS=$'\t' read -r t p a s e ac; do
      printf '%-12s %-40s %-14s %-8s %-24s %s\n' "$t" "${p:0:40}" "$a" "$s" "${e:0:24}" "$ac"
    done < "$ITEMS_FILE"
  else
    printf '(no items)\n'
  fi
else
  if ! emit_python; then
    if [[ "$MODE" == json ]]; then
      printf '{"generated":"%s","hostname":"%s","items":[]}\n' "$(json_esc "$ts")" "$(json_esc "$hn")"
    else
      echo "python3 required for --format $MODE" >&2
      exit 1
    fi
  fi
fi
exit 0
