#!/usr/bin/env bash
# Statistiques rapides à partir du journal JSON du honeypot.
#   ./tools/stats.sh [logs/honeypot.json]
set -euo pipefail
FICHIER=${1:-logs/honeypot.json}
[ -f "$FICHIER" ] || { echo "Journal introuvable : $FICHIER"; exit 1; }

top() { grep -o "\"$1\":\"[^\"]*\"" "$FICHIER" | cut -d'"' -f4 | sort | uniq -c | sort -rn | head -"${2:-10}"; }

echo "== Résumé"
echo "Connexions : $(grep -c '"evenement":"connexion"' "$FICHIER" || true)"
echo "Tentatives : $(grep -c '"evenement":"tentative"' "$FICHIER" || true)"
echo "IP uniques : $(grep '"evenement":"connexion"' "$FICHIER" | grep -o '"ip":"[^"]*"' | sort -u | wc -l)"
echo
echo "== IP les plus actives";            grep '"evenement":"tentative"' "$FICHIER" | grep -o '"ip":"[^"]*"' | cut -d'"' -f4 | sort | uniq -c | sort -rn | head -10
echo; echo "== Utilisateurs les plus essayés"; top utilisateur
echo; echo "== Mots de passe les plus essayés"; top mot_de_passe
echo; echo "== Clients SSH (outils utilisés)"; top client 5
