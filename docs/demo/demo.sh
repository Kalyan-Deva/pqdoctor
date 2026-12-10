#!/bin/bash
# The detect – diagnose – fix – verify cycle against a real nginx (OpenSSL 3.6.5) whose curves are pinned
# to classical ones. Every command runs for real. Output is shortened only by the head/grep shown;
# unbuffer gives piped commands a terminal so they keep their colours.
type_cmd() { printf "\033[1;32m\$\033[0m "; local s="$1"; for ((i=0;i<${#s};i++)); do printf "%s" "${s:i:1}"; sleep 0.03; done; sleep 0.5; echo; }
say() { printf "\033[38;5;245m# %s\033[0m\n" "$1"; sleep 1.2; }
sleep 0.2
say "1. Detect: does shop.lab.test negotiate post-quantum key exchange?"
type_cmd "pqdoctor shop.lab.test | head -5"
unbuffer pqdoctor shop.lab.test | head -5; sleep 3; echo
say "2. Diagnose, on the server: is it the TLS library or the config?"
type_cmd "sudo pqdoctor shop.lab.test --local | grep -A2 \"one level down\""
unbuffer sudo pqdoctor shop.lab.test --local | grep -A2 "one level down"; sleep 3.5; echo
sleep 0.5; clear; sleep 0.4
say "3. Fix: write, test, reload, re-check from outside; roll back if any step fails"
type_cmd "sudo pqdoctor fix --config /etc/nginx/sites-available/shop.conf --apply --host shop.lab.test"
expect -c "set timeout 60; log_user 1; spawn -noecho sudo pqdoctor fix --config /etc/nginx/sites-available/shop.conf --apply --host shop.lab.test; expect \"Type yes to apply: \"; sleep 2.5; foreach c {y e s} { send -- \$c; sleep 0.18 }; send -- \"\r\"; expect eof" 
sleep 3.5; echo
say "4. Verify"
type_cmd "pqdoctor verify shop.lab.test | head -3"
unbuffer pqdoctor verify shop.lab.test | head -3; sleep 4
