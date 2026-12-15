#!/usr/bin/env bash
# Stop costs after the demo (Phase 14 step 4).
#   ./infra/teardown.sh stop     # scale every container app to zero (keeps everything)
#   ./infra/teardown.sh delete   # delete the whole resource group
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f infra/.deploy-state ] && source infra/.deploy-state
RG=${RG:-rg-codeguardian-dev}
case "${1:-stop}" in
  stop)
    for app in $(az containerapp list -g "$RG" --query "[].name" -o tsv); do
      echo "scaling $app to 0"; az containerapp update -g "$RG" -n "$app" --min-replicas 0 --max-replicas 1 -o none
    done ;;
  delete)
    read -r -p "Delete resource group $RG and everything in it? [y/N] " ok
    [ "$ok" = "y" ] && az group delete -n "$RG" --yes --no-wait && echo "deletion started" ;;
  *) echo "usage: $0 [stop|delete]" ;;
esac
