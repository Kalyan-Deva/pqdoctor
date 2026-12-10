#!/bin/bash
# Puts the classical config back, so demo.sh can run again.
set -euo pipefail
sudo cp /etc/nginx/sites-available/shop.conf.classical /etc/nginx/sites-available/shop.conf
sudo rm -f /etc/nginx/sites-available/shop.conf.bak
sudo nginx -t -q && sudo systemctl reload nginx
sleep 1
if pqdoctor shop.lab.test >/dev/null; then echo "still post-quantum?"; exit 1; else echo "reset: not post-quantum again"; fi
