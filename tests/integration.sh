#!/usr/bin/env bash
# Test d'intégration : lance le honeypot, l'attaque avec le simulateur et vérifie les journaux.
set -euo pipefail
cd "$(dirname "$0")/.."

LOGS=$(mktemp -d)
PORT=22${RANDOM: -2}
./honeypot -p "$PORT" -a 127.0.0.1 -l "$LOGS" -d 0 >/dev/null &
PID=$!
trap 'kill $PID 2>/dev/null || true; rm -rf "$LOGS"' EXIT
sleep 0.5

./simulateur -p "$PORT" -n 9 -c 3 >/dev/null
sleep 0.5

echo "--- auth.log"
cat "$LOGS/auth.log"
tentatives=$(grep -c "Failed password" "$LOGS/auth.log")
[ "$tentatives" -eq 9 ] || { echo "ÉCHEC : 9 tentatives attendues, $tentatives trouvées"; exit 1; }
grep -q "Failed password for root from 127.0.0.1" "$LOGS/auth.log"
grep -q "Failed password for invalid user test from 127.0.0.1" "$LOGS/auth.log"
grep -q '"evenement":"tentative".*"utilisateur":"root","mot_de_passe":"123456"' "$LOGS/honeypot.json"
[ "$(grep -c '"evenement":"deconnexion"' "$LOGS/honeypot.json")" -eq 3 ]
if grep -q "123456" "$LOGS/auth.log"; then echo "ÉCHEC : mot de passe dans auth.log"; exit 1; fi
echo "Test d'intégration : OK (9 tentatives sur 3 connexions, toutes refusées et journalisées)"
