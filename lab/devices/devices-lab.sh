#!/bin/bash
# `pqdoctor devices` on a network whose devices are known: two network namespaces joined by a
# veth pair, the "devices" on 10.81.0.0/24 in one, pqdoctor in the other. Every service is
# software on this machine standing in for a device: nothing here is real hardware.
#
#   10.81.0.10  gateway   nginx, TLS 1.3, X25519MLKEM768 + X25519 on 443 (post-quantum); its
#                         certificate is signed by a lab CA (CN gw.lab.test), so not self-signed
#   10.81.0.11  camera    nginx, X25519 only (classical) on 8443 with a self-signed certificate
#                         naming a made-up vendor and model (O=Northwind Optics, CN=NW-CAM 3100);
#                         sshd on 22 with a classical key exchange only (curve25519-sha256)
#   10.81.0.12  broker    openssl s_server on 8883, TLS 1.2 only, with an expired self-signed
#                         certificate: it stands in for an MQTT broker's TLS layer (pqdoctor speaks
#                         no MQTT, and neither does this server); nginx post-quantum on 443
#   10.81.0.13  sensor    openssl s_server -dtls1_2 on UDP 5684 (CoAP over DTLS: DTLS 1.2 only)
#   10.81.0.14  (idle)    an address with nothing open
#
# Then: a public range is refused without --allow-public, and after a "firmware update" (the
# camera's 8443 restarted with X25519MLKEM768) `pqdoctor diff` shows 10.81.0.11:8443 fixed.
#
# Usage: lab/devices/devices-lab.sh [path/to/pqdoctor]   (needs passwordless sudo, nginx, sshd,
# openssl, python3). Results: lab/devices/results/.
set -u
B=${1:-pqdoctor}
B=$(command -v "$B" || echo "$B")
S="sudo -n"
HERE=$(cd "$(dirname "$0")" && pwd)
R="$HERE/results"; mkdir -p "$R"
T=$(mktemp -d); chmod 755 "$T"
ME=$(id -un)
cleanup() {
  for n in dvc dvs; do $S ip netns pids $n 2>/dev/null | xargs -r $S kill 2>/dev/null; done
  sleep 0.3
  for n in dvc dvs; do $S ip netns pids $n 2>/dev/null | xargs -r $S kill -9 2>/dev/null; $S ip netns del $n 2>/dev/null; done
}
trap cleanup EXIT
cleanup
for n in dvc dvs; do $S ip netns add $n; $S ip netns exec $n ip link set lo up; done
$S ip link add dv0 type veth peer name dv1
$S ip link set dv0 netns dvc; $S ip link set dv1 netns dvs
$S ip netns exec dvc ip addr add 10.81.0.1/24 dev dv0
$S ip netns exec dvc ip link set dv0 up
for a in 10 11 12 13 14; do $S ip netns exec dvs ip addr add 10.81.0.$a/24 dev dv1; done
$S ip netns exec dvs ip link set dv1 up

cd "$T"
# Certificates: a lab CA and the gateway's leaf; the camera's self-signed vendor certificate;
# the broker's expired self-signed one (OpenSSL 3.4+ takes -not_before / -not_after).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=Lab Device CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout gw.key -out gw.csr -subj "/CN=gw.lab.test" 2>/dev/null
openssl x509 -req -in gw.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out gw.pem -days 2 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout cam.key -out cam.pem -days 2 -subj "/O=Northwind Optics/CN=NW-CAM 3100" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout mq.key -out mq.pem -not_before 20200101000000Z -not_after 20210101000000Z -subj "/CN=broker" 2>/dev/null
[ -s mq.pem ] || { echo "  FAIL  couldn't make the expired certificate (openssl -not_after)"; exit 1; }
printf '# lab: OpenSSL built-in defaults\n' > ossl.cnf

nginx_conf() { # camera curves
  {
    printf 'worker_processes 1; pid %s/nginx.pid; error_log %s/nginx-error.log; events { worker_connections 256; }\nhttp { access_log off;\n' "$T" "$T"
    printf 'server { listen 10.81.0.10:443 ssl; ssl_certificate %s/gw.pem; ssl_certificate_key %s/gw.key; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:X25519; return 200 ok; }\n' "$T" "$T"
    printf 'server { listen 10.81.0.12:443 ssl; ssl_certificate %s/gw.pem; ssl_certificate_key %s/gw.key; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:X25519; return 200 ok; }\n' "$T" "$T"
    printf 'server { listen 10.81.0.11:8443 ssl; ssl_certificate %s/cam.pem; ssl_certificate_key %s/cam.key; ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve %s; return 200 ok; }\n' "$T" "$T" "$1"
    printf '}\n'
  } > nginx.conf
}
nginx_conf X25519
$S ip netns exec dvs env OPENSSL_CONF="$T/ossl.cnf" nginx -c "$T/nginx.conf" -p "$T" 2>>"$T/nginx-error.log"

# sshd: a throwaway host key and config, classical key exchange only.
ssh-keygen -q -t ed25519 -N '' -f "$T/hostkey"
printf 'ListenAddress 10.81.0.11:22\nHostKey %s/hostkey\nPidFile %s/sshd.pid\nKexAlgorithms curve25519-sha256\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nAllowUsers nobody-here\n' "$T" "$T" > "$T/sshd_config"
$S chown root "$T/hostkey" "$T/sshd_config"; $S chmod 600 "$T/hostkey"
$S ip netns exec dvs /usr/sbin/sshd -f "$T/sshd_config" -E "$T/sshd.log" || { echo "  FAIL  sshd didn't start"; exit 1; }

# The broker's TLS layer (TLS 1.2, classical) and the sensor's DTLS 1.2. stdin stays open (a
# sleep in the same namespace, so the cleanup ends it too).
$S ip netns exec dvs sh -c "sleep 86400 | openssl s_server -quiet -accept 10.81.0.12:8883 -cert $T/mq.pem -key $T/mq.key -tls1_2 -groups X25519 > $T/mqtt.log 2>&1" &
# openssl s_server serves one DTLS client at a time and stays on a handshake that never
# finishes (the dtls check only reads the server's first flight), so it is restarted before
# every sweep: a stand-in's limit, not the device's.
dtls_up() {
  [ -f "$T/dtls.pid" ] && $S kill "$(cat "$T/dtls.pid")" 2>/dev/null
  $S ip netns exec dvs sh -c "sleep 86400 | openssl s_server -quiet -dtls1_2 -accept 10.81.0.13:5684 -cert $T/cam.pem -key $T/cam.key >> $T/dtls.log 2>&1 & echo \$! > $T/dtls.pid; wait" &
  sleep 1
}
dtls_up
sleep 0.5

P() { $S ip netns exec dvc sudo -n -u "$ME" env PATH="$PATH" HOME="$HOME" "$B" "$@"; }
fails=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1"; fails=$((fails + 1)); }

echo "== devices lab ($T)"
echo "   $("$B" --version)"
start=$(date +%s.%N)
P devices 10.81.0.0/27 --json --jsonl "$R/before.jsonl" > "$R/before.json" 2> "$R/before.err"; code=$?
secs=$(python3 -c "import time; print(round(time.time() - $start, 1))")
dtls_up; P devices 10.81.0.0/27 > "$R/before.txt" 2>/dev/null
echo "   sweep of 10.81.0.0/27 (30 addresses, 12 TCP + 1 UDP ports): exit $code, ${secs} s"
[ $code -eq 1 ] && ok "exit 1: some services aren't post-quantum" || bad "exit $code (wanted 1): $(tail -3 "$R/before.err")"

python3 - "$R/before.json" <<'EOF' || fails=$((fails + $?))
import json, sys
d = json.load(open(sys.argv[1]))
devs = {x["address"]: x for x in d["devices"]}
fails = 0
def check(cond, what):
    global fails
    print(f'  {"ok  " if cond else "FAIL"}  {what}')
    fails += 0 if cond else 1
def port(a, p):
    return next((x for x in devs.get(a, {}).get("ports", []) if x["port"] == p), None)
def codes(a):
    return sorted({f["code"] for f in devs.get(a, {}).get("findings", [])})
check(sorted(devs) == ["10.81.0.10", "10.81.0.11", "10.81.0.12", "10.81.0.13"], f"devices found: {sorted(devs)} (10.81.0.14 has nothing open)")
want = {("10.81.0.10", 443): ("tls", "yes"), ("10.81.0.11", 8443): ("tls", "no"), ("10.81.0.11", 22): ("ssh", "no"),
        ("10.81.0.12", 443): ("tls", "yes"), ("10.81.0.12", 8883): ("tls", "no"), ("10.81.0.13", 5684): ("dtls", "no")}
got = {(a, p["port"]): (p["service"], p["postQuantum"]) for a, x in devs.items() for p in x["ports"]}
for k, v in want.items():
    p = port(*k)
    check(got.get(k) == v, f"{k[0]}:{k[1]} {v[0]} post-quantum {v[1]}: got {got.get(k)}; {p and p['cause']}, {p and p.get('group')}, {p and p.get('version')}")
check(set(got) == set(want), f"no other services ({len(got)} found)")
check(port("10.81.0.10", 443).get("group") == "X25519MLKEM768", "gateway 443 negotiates X25519MLKEM768")
check(port("10.81.0.12", 8883).get("version") == "TLS 1.2" and port("10.81.0.12", 8883)["verdict"] == "noTls13", "broker 8883: TLS 1.2 only (noTls13)")
check(port("10.81.0.13", 5684).get("version") == "DTLS 1.2" and port("10.81.0.13", 5684)["cause"] == "dtls12-only", "sensor 5684/udp: DTLS 1.2 only")
check(codes("10.81.0.10") == [], f"gateway: no findings ({codes('10.81.0.10')})")
check(codes("10.81.0.11") == ["cert-self-signed", "no-pq", "ssh-kex-classical"], f"camera findings: {codes('10.81.0.11')}")
check(codes("10.81.0.12") == ["cert-expired", "cert-self-signed", "no-tls13", "pq-some-ports"], f"broker findings: {codes('10.81.0.12')}")
check(codes("10.81.0.13") == ["dtls12-only", "no-pq"], f"sensor findings: {codes('10.81.0.13')}")
h = lambda a: devs[a].get("hint") or {}
check(h("10.81.0.11").get("value") == "Northwind Optics · NW-CAM 3100" and h("10.81.0.11").get("source") == "certificate", f"camera hint: {h('10.81.0.11')}")
check(h("10.81.0.10").get("value") == "gw.lab.test", f"gateway hint: {h('10.81.0.10')}")
ssh_hint = [x for x in devs["10.81.0.11"]["hints"] if x["source"] == "ssh-banner"]
check(bool(ssh_hint) and ssh_hint[0]["value"].startswith("OpenSSH_"), f"camera SSH banner hint: {ssh_hint}")
c = port("10.81.0.11", 8443).get("cert") or {}
check(c.get("selfSigned") is True and c.get("subjectO") == "Northwind Optics" and not c.get("expired"), f"camera cert: {c}")
c = port("10.81.0.12", 8883).get("cert") or {}
check(c.get("expired") is True and c.get("notAfter", "").startswith("2021-01-01"), f"broker cert expired: {c}")
c = port("10.81.0.10", 443).get("cert") or {}
check(c.get("selfSigned") is False and c.get("issuerCn") == "Lab Device CA", f"gateway cert signed by the lab CA: {c}")
s = d["summary"]
check((s["addresses"], s["devices"], s["services"], s["tls"], s["ssh"], s["dtls"]) == (30, 4, 6, 4, 1, 1), f"summary counts: {s['addresses']} addresses, {s['devices']} devices, {s['services']} services ({s['tls']} TLS, {s['ssh']} SSH, {s['dtls']} DTLS)")
check((s["pqYes"], s["pqNo"], s["pqMixed"], s["pqUnknown"]) == (2, 4, 0, 0), f"post-quantum yes/no/mixed/unknown: {s['pqYes']}/{s['pqNo']}/{s['pqMixed']}/{s['pqUnknown']}")
check((s["devicesAllPq"], s["devicesSomePq"], s["devicesNoPq"]) == (1, 1, 2), f"devices all/some/none post-quantum: {s['devicesAllPq']}/{s['devicesSomePq']}/{s['devicesNoPq']}")
recs = [json.loads(l) for l in open(sys.argv[1].replace("before.json", "before.jsonl"))]
keys = sorted(f'{r.get("protocol") and r["protocol"] + "://" or ""}{r["host"]}:{r["port"]}' for r in recs)
check(len(recs) == 6 and "dtls://10.81.0.13:5684" in keys and "ssh://10.81.0.11:22" in keys, f"JSONL: {len(recs)} scan records: {', '.join(keys)}")
sys.exit(fails)
EOF

# A public range: refused before anything is sent.
P devices 8.8.8.0/24 > "$R/public.out" 2>&1; code=$?
[ $code -eq 64 ] && grep -q -- "--allow-public" "$R/public.out" && ok "8.8.8.0/24 refused without --allow-public (exit 64)" || bad "public range: exit $code: $(cat "$R/public.out")"
P devices 10.81.0.0/16 > "$R/cap.out" 2>&1; code=$?
[ $code -eq 64 ] && grep -q -- "--max-hosts 1024" "$R/cap.out" && ok "10.81.0.0/16 refused over --max-hosts 1024 (exit 64)" || bad "cap: exit $code: $(cat "$R/cap.out")"

# "Firmware update": the camera's 8443 now offers X25519MLKEM768.
nginx_conf X25519MLKEM768:X25519
$S ip netns exec dvs env OPENSSL_CONF="$T/ossl.cnf" nginx -c "$T/nginx.conf" -p "$T" -s reload
dtls_up; sleep 0.5
P devices 10.81.0.0/27 --jsonl "$R/after.jsonl" > "$R/after.txt" 2>/dev/null
"$B" diff "$R/before.jsonl" "$R/after.jsonl" > "$R/diff.txt"; code=$?
grep -A2 '^Fixed' "$R/diff.txt" | grep -q '10.81.0.11:8443' && grep -q '1 fixed, 0 regressed, 0 mixed, 0 changed, 0 added, 0 removed, 5 unchanged' "$R/diff.txt" \
  && ok "diff after the update: 10.81.0.11:8443 fixed, 5 unchanged (exit $code)" || bad "diff: $(cat "$R/diff.txt")"

[ $fails -eq 0 ] && echo "all checks passed" || echo "$fails check(s) failed"
exit $fails
