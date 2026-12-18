#!/usr/bin/env bash
# Delete everything that deploy.sh created. This cannot be undone: reports, history and logs go too.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f infra/deploy.env ] && { set -a; . infra/deploy.env; set +a; }
RG="${RG:-rg-codeguardian}"; AI_LOCATION="${AI_LOCATION:-eastus2}"
az group show -n "$RG" --query "{group:name, location:location}" -o table
az resource list -g "$RG" --query "[].{name:name, type:type}" -o table
read -rp "Type the resource group name to delete it: " answer
[ "$answer" = "$RG" ] || { echo "Nothing was deleted."; exit 1; }
KV="$(az keyvault list -g "$RG" --query "[0].name" -o tsv | tr -d '\r')"
AI="$(az cognitiveservices account list -g "$RG" --query "[0].name" -o tsv | tr -d '\r')"
az group delete -n "$RG" --yes
# Both keep a soft-deleted copy that would block a new deployment with the same name.
[ -n "$KV" ] && az keyvault purge -n "$KV" || true
[ -n "$AI" ] && az cognitiveservices account purge -n "$AI" -g "$RG" -l "$AI_LOCATION" || true
rm -f infra/.secrets.env
echo "Deleted."
