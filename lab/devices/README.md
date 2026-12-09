# `pqdoctor devices` lab

`devices-lab.sh` builds a small network on one Linux machine (two network namespaces joined by
a veth pair) with known "devices" on 10.81.0.0/24, runs `pqdoctor devices` against it, and
checks every service, label, finding, hint and count. Every device is software on the lab
machine standing in for hardware: **nothing here was run on a real device.**

| Address | Stands in for | What runs there |
|---|---|---|
| 10.81.0.10 | gateway | nginx, TLS 1.3, X25519MLKEM768 + X25519 on 443; certificate from a lab CA (CN gw.lab.test) |
| 10.81.0.11 | camera | nginx, X25519 only on 8443, self-signed certificate O=Northwind Optics, CN=NW-CAM 3100 (made-up vendor); sshd on 22 with `KexAlgorithms curve25519-sha256` |
| 10.81.0.12 | MQTT broker | `openssl s_server -tls1_2` on 8883 with an expired self-signed certificate (the TLS layer of a broker only: no MQTT is spoken by either side); nginx post-quantum on 443 |
| 10.81.0.13 | CoAP sensor | `openssl s_server -dtls1_2` on UDP 5684 |
| 10.81.0.14 | idle | an address with nothing open |

Run on Kali (2026-12-09), `lab/devices/devices-lab.sh ~/devices-target/debug/pqdoctor`
(pqdoctor 0.6.2 plus this work, debug build): **all checks passed**. Output in `results/`:
`lab-run.txt` (the checks), `before.json` / `before.txt` / `before.jsonl` (first sweep),
`after.txt` / `after.jsonl` (after the update), `diff.txt`, `public.out`, `cap.out`.

What the run measured:

- Sweep of 10.81.0.0/27 (30 addresses, 12 TCP ports + UDP 5684, 1000 ms timeout): 16.2 s, exit 1.
- 4 devices, 6 services (4 TLS, 1 SSH, 1 DTLS); 10.81.0.14 and the 25 unused addresses: none.
- Post-quantum: 2 yes (both 443s, X25519MLKEM768), 4 no, 0 mixed, 0 not determined.
  Devices: 1 post-quantum on every service, 1 on some ports only, 2 on none.
- Labels: 10.81.0.11:8443 `no-mlkem` (TLS 1.3, classical); 10.81.0.11:22 `ssh-kex-config`;
  10.81.0.12:8883 `tls12-only` (verdict noTls13, TLS 1.2); 10.81.0.13:5684 `dtls12-only` (DTLS 1.2).
- Findings: camera `no-pq`, `ssh-kex-classical`, `cert-self-signed`; broker `pq-some-ports`,
  `no-tls13`, `cert-expired`, `cert-self-signed`; sensor `no-pq`, `dtls12-only`; gateway none.
- Hints, each with its evidence: camera "Northwind Optics · NW-CAM 3100" (certificate subject),
  also "OpenSSH_10.6p2 Debian-1" (SSH banner); gateway "gw.lab.test" (certificate CN).
- `--jsonl`: 6 scan records (`dtls://` and `ssh://` keys for those two).
- `pqdoctor devices 8.8.8.0/24`: refused, exit 64, names `--allow-public`, nothing sent.
- `pqdoctor devices 10.81.0.0/16`: refused, 65534 addresses over `--max-hosts 1024`, exit 64.
- "Firmware update" (camera 8443 reloaded with X25519MLKEM768), second sweep, then
  `pqdoctor diff before.jsonl after.jsonl`: `1 fixed, 0 regressed, 0 mixed, 0 changed, 0 added,
  0 removed, 5 unchanged`, the fix being 10.81.0.11:8443 notPq (no-mlkem) → pq.

Lab notes:

- `openssl s_server -dtls1_2` serves one DTLS client at a time and stays on a handshake that
  never finishes (the dtls check reads only the server's first flight), so the script restarts it
  before each sweep. The first version of the lab didn't, and the second sweep found no DTLS.
  That is a limit of the stand-in, not something measured on a device.
- No HTTP Server header and no TLS library hint appear: over an address the TLS check fetches no
  Server header, and the fingerprint named no library for these servers.
- Needs passwordless sudo, nginx, sshd, openssl 3.4+ (for `-not_after`), python3; installs
  nothing. Every process and both namespaces are removed on exit (checked after the run: no
  `s_server` left, `ip netns list` empty).
