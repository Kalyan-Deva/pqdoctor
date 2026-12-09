#!/bin/bash
# Fetches the third-party top-sites lists the measurement labs read. They are not in this
# repository: neither list states terms that allow redistributing it. Run this yourself; the
# files land in data/ (or $LISTS_DIR) and are ignored by git. You accept each list's own terms.
#
#   scripts/fetch-lists.sh            the Tranco list the published results used (N26LW)
#   scripts/fetch-lists.sh --latest   today's Tranco list instead (results will differ)
#   scripts/fetch-lists.sh --umbrella also the Cisco Umbrella top 1M
#
# Tranco: Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking Hardened Against
# Manipulation", NDSS 2019, https://tranco-list.eu/ (cite it if you publish results).
# Cisco Umbrella: https://s3-us-west-1.amazonaws.com/umbrella-static/index.html
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${LISTS_DIR:-data}
mkdir -p "$OUT"
TRANCO_ID=N26LW
UMBRELLA=0
for a in "$@"; do
  case "$a" in
    --latest) TRANCO_ID=$(curl -fsSL https://tranco-list.eu/top-1m-id) ;;
    --umbrella) UMBRELLA=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 64 ;;
  esac
done

echo "Tranco list $TRANCO_ID → $OUT/tranco-top1m.csv"
curl -fsSL "https://tranco-list.eu/download/$TRANCO_ID/1000000" -o "$OUT/tranco-top1m.csv.part"
lines=$(wc -l < "$OUT/tranco-top1m.csv.part")
[ "$lines" -ge 999000 ] || { echo "expected about 1,000,000 rows, got $lines" >&2; rm -f "$OUT/tranco-top1m.csv.part"; exit 1; }
mv "$OUT/tranco-top1m.csv.part" "$OUT/tranco-top1m.csv"
head -n 10000 "$OUT/tranco-top1m.csv" > "$OUT/tranco-top10k.csv"
echo "$TRANCO_ID" > "$OUT/tranco-id.txt"
date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/fetched-at.txt"

if [ "$UMBRELLA" = 1 ]; then
  echo "Cisco Umbrella top 1M → $OUT/umbrella-top1m.csv"
  curl -fsSL https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip -o "$OUT/umbrella-top1m.csv.zip"
  unzip -p "$OUT/umbrella-top1m.csv.zip" > "$OUT/umbrella-top1m.csv"
  rm -f "$OUT/umbrella-top1m.csv.zip"
fi
echo "done; these files are ignored by git and must not be committed"
