#!/bin/bash
# Sets up the server the recording runs against: nginx on 127.0.0.1:443 as shop.lab.test, with its curves
# pinned to classical ones (ssl_ecdh_curve X25519:prime256v1), on a TLS library that has ML-KEM.
#
# Run it on a throwaway Linux machine or VM, never on a server you care about: it writes to /etc/nginx and
# /etc/hosts and starts nginx. cleanup.sh undoes it. Needs nginx built with OpenSSL 3.5 or newer, sudo,
# pqdoctor on sudo's PATH (e.g. /usr/bin), and for recording asciinema, agg and expect (for unbuffer).
set -euo pipefail
openssl version
sudo mkdir -p /etc/nginx/ssl
T=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=shop.lab.test" \
  -addext "subjectAltName=DNS:shop.lab.test" -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null
sudo install -m 600 "$T/key.pem" /etc/nginx/ssl/shop.key
sudo install -m 644 "$T/cert.pem" /etc/nginx/ssl/shop.pem
rm -rf "$T"
sudo tee /etc/nginx/sites-available/shop.conf >/dev/null <<'CONF'
server {
    listen 127.0.0.1:443 ssl;
    server_name shop.lab.test;

    ssl_certificate     /etc/nginx/ssl/shop.pem;
    ssl_certificate_key /etc/nginx/ssl/shop.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ecdh_curve      X25519:prime256v1;

    location / { return 200 "ok\n"; }
}
CONF
sudo cp /etc/nginx/sites-available/shop.conf /etc/nginx/sites-available/shop.conf.classical
sudo ln -sf /etc/nginx/sites-available/shop.conf /etc/nginx/sites-enabled/shop.conf
grep -q "shop.lab.test" /etc/hosts || echo "127.0.0.1 shop.lab.test # pqdoctor demo" | sudo tee -a /etc/hosts >/dev/null
sudo nginx -t
sudo systemctl start nginx
sudo systemctl reload nginx
echo "ready: pqdoctor shop.lab.test should say 'Not post-quantum'"
