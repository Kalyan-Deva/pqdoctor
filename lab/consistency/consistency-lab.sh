#!/bin/bash
# Consistency across a name's addresses and between IPv4 and IPv6 (build order #13), on a path
# whose servers are known: two network namespaces, one nginx answering on five addresses, and a
# hosts file (ip netns exec mounts /etc/netns/<ns>/hosts) that gives each test name its mix.
#
#   10.79.0.2, 10.79.0.3, fd79::2   X25519MLKEM768 and X25519 (post-quantum)
#   10.79.0.4, fd79::3              X25519 only (classical)
#
#   same.test    10.79.0.2 10.79.0.3 fd79::2   → same
#   split.test   10.79.0.2 10.79.0.3 fd79::3   → family-split (IPv4 post-quantum, IPv6 not)
#   within.test  10.79.0.2 10.79.0.4 fd79::2   → within-family (10.79.0.4 differs)
#   away.test    10.79.0.2 fd79::9             → one-answered (nothing on fd79::9)
#
# Usage: lab/consistency/consistency-lab.sh [path/to/pqdoctor]   (needs passwordless sudo)
set -u
B=${1:-pqdoctor}
B=$(command -v "$B" || echo "$B")
S="sudo -n"
T=$(mktemp -d); chmod 755 "$T"
cleanup() {
  for n in ccl csv; do $S ip netns pids $n 2>/dev/null | xargs -r $S kill 2>/dev/null; $S ip netns del $n 2>/dev/null; done
  $S rm -rf /etc/netns/ccl
}
trap cleanup EXIT
cleanup
for n in ccl csv; do $S ip netns add $n; $S ip netns exec $n ip link set lo up; done
$S ip link add cc0 type veth peer name cs0
$S ip link set cc0 netns ccl; $S ip link set cs0 netns csv
$S ip netns exec ccl ip addr add 10.79.0.1/24 dev cc0
$S ip netns exec ccl ip -6 addr add fd79::1/64 dev cc0 nodad
$S ip netns exec ccl ip link set cc0 up
for a in 10.79.0.2 10.79.0.3 10.79.0.4; do $S ip netns exec csv ip addr add $a/24 dev cs0; done
for a in fd79::2 fd79::3; do $S ip netns exec csv ip -6 addr add $a/64 dev cs0 nodad; done
$S ip netns exec csv ip link set cs0 up
# Default routes, so the client counts as having IPv6 (pqdoctor tests for a route first).
$S ip netns exec ccl ip route add default dev cc0
$S ip netns exec ccl ip -6 route add default dev cc0

$S mkdir -p /etc/netns/ccl
printf '127.0.0.1 localhost\n10.79.0.2 same.test\n10.79.0.3 same.test\nfd79::2 same.test\n10.79.0.2 split.test\n10.79.0.3 split.test\nfd79::3 split.test\n10.79.0.2 within.test\n10.79.0.4 within.test\nfd79::2 within.test\n10.79.0.2 away.test\nfd79::9 away.test\n' | $S tee /etc/netns/ccl/hosts >/dev/null

cd "$T"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=lab.test 2>/dev/null
printf '# lab: OpenSSL built-in defaults\n' > ossl.cnf
srv() { # address, curves
  printf 'server { listen %s:443 ssl; ssl_certificate %s/c.pem; ssl_certificate_key %s/k.pem; ssl_protocols TLSv1.3; ssl_ecdh_curve %s; return 200 ok; }\n' "$1" "$T" "$T" "$2"
}
{
  printf 'worker_processes 2; pid %s/nginx.pid; error_log %s/nginx-error.log; events { worker_connections 512; }\nhttp { access_log off;\n' "$T" "$T"
  srv 10.79.0.2 X25519MLKEM768:X25519
  srv 10.79.0.3 X25519MLKEM768:X25519
  srv 10.79.0.4 X25519
  srv '[fd79::2]' X25519MLKEM768:X25519
  srv '[fd79::3]' X25519
  printf '}\n'
} > nginx.conf
$S ip netns exec csv env OPENSSL_CONF="$T/ossl.cnf" nginx -c "$T/nginx.conf" -p "$T" 2>>"$T/nginx-error.log"
sleep 1

fails=0
check() { # name, expected finding, expected odd addresses (space-separated, or -)
  out="$T/$1.json"
  $S ip netns exec ccl sudo -n -u "$USER" env PATH="$PATH" HOME="$HOME" "$B" "$1" --json --reprobe 0 > "$out" 2>"$T/$1.err"
  python3 - "$out" "$1" "$2" "$3" <<'EOF'
import json, sys
path, name, finding, odd = sys.argv[1:]
try:
    t = open(path).read(); r = json.loads(t[t.index("{"):])
except Exception as e:
    print(f"  FAIL  {name}: no JSON ({e})"); sys.exit(1)
c = r.get("consistency") or {}
got_odd = " ".join(c.get("odd", [])) or "-"
ips = ", ".join(f'{a["ip"]} {a["causeCode"] if "causeCode" in a else a.get("cause_code")}' for a in r.get("addresses", []))
ok = c.get("finding") == finding and got_odd == odd
print(f'  {"ok  " if ok else "FAIL"}  {name}: {c.get("finding")} (odd: {got_odd}); verdict {r.get("verdict")}; {ips}')
if not ok:
    print(f"        wanted {finding} (odd: {odd}); note: {c.get('note')}")
sys.exit(0 if ok else 1)
EOF
  [ $? -eq 0 ] || fails=$((fails + 1))
}
echo "== consistency lab ($T)"
check same.test   same           -
check split.test  family-split   fd79::3
check within.test within-family  10.79.0.4
check away.test   one-answered   -
[ $fails -eq 0 ] && echo "all checks passed" || echo "$fails check(s) failed"
exit $fails
