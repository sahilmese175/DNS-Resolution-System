#!/bin/sh
# Compares this project's answer with dig (asking Google's 8.8.8.8). Usage: ./compare.sh www.google.com [type]
[ -z "$1" ] && { echo "Usage: $0 domain [type]"; exit 1; }
TYPE="${2:-A}"
cd "$(dirname "$0")"
echo "$1 $TYPE" > /tmp/compare_tmp.txt
echo "===== OUR RESOLVER (iterative, from the root servers) ====="
./dns --batch /tmp/compare_tmp.txt
echo
echo "===== dig @8.8.8.8 (real recursive resolver) ====="
dig @8.8.8.8 +noall +answer "$1" "$TYPE"
echo
echo "Note: big sites rotate or geo-balance IPs, so the exact addresses can differ between two lookups."
echo "Matching for stable records (NS, MX, TXT, small sites) is the real proof."
