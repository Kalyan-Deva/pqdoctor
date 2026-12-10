#!/bin/bash
# Undoes setup.sh: removes the site, its certificate and the hosts entry, and stops nginx.
set -uo pipefail
sudo rm -f /etc/nginx/sites-enabled/shop.conf /etc/nginx/sites-available/shop.conf \
  /etc/nginx/sites-available/shop.conf.classical /etc/nginx/sites-available/shop.conf.bak \
  /etc/nginx/ssl/shop.pem /etc/nginx/ssl/shop.key
sudo sed -i '/# pqdoctor demo$/d' /etc/hosts
sudo systemctl stop nginx
echo "cleaned up"
