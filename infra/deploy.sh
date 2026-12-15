#!/usr/bin/env bash
# =============================================================================
# CodeGuardian AI - repeatable deployment to Azure (Phases 1 and 12).
#
#   az login
#   export GITHUB_APP_ID=... GITHUB_APP_KEY_FILE=./my-app.private-key.pem   # or GITHUB_TOKEN=...
#   ./infra/deploy.sh                    # everything: resources, roles, secrets, images, apps
#   ./infra/deploy.sh apps               # only rebuild images + update container apps
#
# Re-runnable: names are derived from a suffix saved in infra/.deploy-state.
# Deploy to a NEW resource group with:  RG=rg-codeguardian-test ./infra/deploy.sh
# No secret is written to code or images: secrets go to Key Vault and the apps
# read them through Key Vault references with the user-assigned managed identity.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

STATE=infra/.deploy-state
[ -f "$STATE" ] && source "$STATE"
RG=${RG:-rg-codeguardian-dev}
LOC=${LOC:-centralindia}
SUF=${SUF:-$RANDOM}
echo "RG=$RG; LOC=$LOC; SUF=$SUF" > "$STATE"

ACR=acrcodeguard$SUF
LAW=law-codeguardian
APPI=appi-codeguardian
ENV_NAME=cae-codeguardian
AOAI=aoai-codeguard$SUF
SEARCH=srch-codeguard$SUF
COSMOS=cosmos-codeguard$SUF
STORAGE=stcodeguard$SUF
KV=kv-codeguard$SUF
IDENTITY=id-codeguard
COSMOS_DB=codeguardian

# Model choices depend on your quota/region - override as needed.
CHAT_MODEL=${CHAT_MODEL:-gpt-4.1}
CHAT_MODEL_VERSION=${CHAT_MODEL_VERSION:-2025-04-14}
EMBED_MODEL=${EMBED_MODEL:-text-embedding-3-small}
EMBED_MODEL_VERSION=${EMBED_MODEL_VERSION:-1}
MODEL_SKU=${MODEL_SKU:-GlobalStandard}
MODEL_CAPACITY=${MODEL_CAPACITY:-30}
TAG=${TAG:-$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M)}

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
exists() { "$@" >/dev/null 2>&1; }

# ----------------------------------------------------------------- resources
provision() {
  log "Resource group"
  az group create -n "$RG" -l "$LOC" -o none

  log "Container Registry, Log Analytics, Application Insights, Container Apps environment"
  exists az acr show -n "$ACR" || az acr create -g "$RG" -n "$ACR" --sku Basic -o none
  exists az monitor log-analytics workspace show -g "$RG" -n "$LAW" || \
    az monitor log-analytics workspace create -g "$RG" -n "$LAW" -l "$LOC" -o none
  LAW_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query customerId -o tsv)
  LAW_KEY=$(az monitor log-analytics workspace get-shared-keys -g "$RG" -n "$LAW" --query primarySharedKey -o tsv)
  LAW_RES=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query id -o tsv)
  az extension add -n application-insights -y >/dev/null 2>&1 || true
  exists az monitor app-insights component show -g "$RG" -a "$APPI" || \
    az monitor app-insights component create -g "$RG" -a "$APPI" -l "$LOC" --workspace "$LAW_RES" -o none
  exists az containerapp env show -g "$RG" -n "$ENV_NAME" || \
    az containerapp env create -g "$RG" -n "$ENV_NAME" -l "$LOC" \
      --logs-workspace-id "$LAW_ID" --logs-workspace-key "$LAW_KEY" -o none

  log "Azure OpenAI + deployments (chat, embed)"
  exists az cognitiveservices account show -g "$RG" -n "$AOAI" || \
    az cognitiveservices account create -g "$RG" -n "$AOAI" --kind OpenAI --sku S0 -l "$LOC" \
      --custom-domain "$AOAI" --yes -o none
  exists az cognitiveservices account deployment show -g "$RG" -n "$AOAI" --deployment-name chat || \
    az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name chat \
      --model-name "$CHAT_MODEL" --model-version "$CHAT_MODEL_VERSION" --model-format OpenAI \
      --sku-name "$MODEL_SKU" --sku-capacity "$MODEL_CAPACITY" -o none
  exists az cognitiveservices account deployment show -g "$RG" -n "$AOAI" --deployment-name embed || \
    az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name embed \
      --model-name "$EMBED_MODEL" --model-version "$EMBED_MODEL_VERSION" --model-format OpenAI \
      --sku-name "$MODEL_SKU" --sku-capacity "$MODEL_CAPACITY" -o none

  log "Azure AI Search (Entra ID auth enabled)"
  exists az search service show -g "$RG" -n "$SEARCH" || \
    az search service create -g "$RG" -n "$SEARCH" --sku basic -l "$LOC" -o none
  az search service update -g "$RG" -n "$SEARCH" --auth-options aadOrApiKey \
    --aad-auth-failure-mode http401WithBearerChallenge -o none

  log "Cosmos DB (NoSQL) + database + containers"
  exists az cosmosdb show -g "$RG" -n "$COSMOS" || \
    az cosmosdb create -g "$RG" -n "$COSMOS" --locations regionName="$LOC" --default-consistency-level Session -o none
  az cosmosdb sql database create -g "$RG" -a "$COSMOS" -n "$COSMOS_DB" -o none 2>/dev/null || true
  for c in findings:/repository feedback:/repository runs:/id overrides:/repository deliveries:/id; do
    az cosmosdb sql container create -g "$RG" -a "$COSMOS" -d "$COSMOS_DB" -n "${c%%:*}" \
      --partition-key-path "${c#*:}" -o none 2>/dev/null || true
  done

  log "Storage account + reports container"
  exists az storage account show -g "$RG" -n "$STORAGE" || \
    az storage account create -g "$RG" -n "$STORAGE" -l "$LOC" --sku Standard_LRS \
      --allow-blob-public-access false --min-tls-version TLS1_2 -o none
  az storage container create --account-name "$STORAGE" -n reports --auth-mode login -o none 2>/dev/null || true

  log "Key Vault (RBAC) + user-assigned managed identity"
  exists az keyvault show -g "$RG" -n "$KV" || \
    az keyvault create -g "$RG" -n "$KV" -l "$LOC" --enable-rbac-authorization true -o none
  exists az identity show -g "$RG" -n "$IDENTITY" || az identity create -g "$RG" -n "$IDENTITY" -o none
}

# --------------------------------------------------------------------- roles
assign() { # principal type role scope
  az role assignment create --assignee-object-id "$1" --assignee-principal-type "$2" \
    --role "$3" --scope "$4" -o none 2>/dev/null || true
}

roles() {
  log "Role assignments (least privilege) for the managed identity and for you (local ingest/tests)"
  local PID ME
  PID=$(az identity show -g "$RG" -n "$IDENTITY" --query principalId -o tsv)
  ME=$(az ad signed-in-user show --query id -o tsv)
  local AOAI_ID SEARCH_ID ST_ID KV_ID ACR_ID
  AOAI_ID=$(az cognitiveservices account show -g "$RG" -n "$AOAI" --query id -o tsv)
  SEARCH_ID=$(az search service show -g "$RG" -n "$SEARCH" --query id -o tsv)
  ST_ID=$(az storage account show -g "$RG" -n "$STORAGE" --query id -o tsv)
  KV_ID=$(az keyvault show -g "$RG" -n "$KV" --query id -o tsv)
  ACR_ID=$(az acr show -n "$ACR" --query id -o tsv)

  assign "$PID" ServicePrincipal "Cognitive Services OpenAI User" "$AOAI_ID"
  assign "$PID" ServicePrincipal "Search Index Data Reader" "$SEARCH_ID"
  assign "$PID" ServicePrincipal "Storage Blob Data Contributor" "$ST_ID"
  assign "$PID" ServicePrincipal "Key Vault Secrets User" "$KV_ID"
  assign "$PID" ServicePrincipal "AcrPull" "$ACR_ID"
  az cosmosdb sql role assignment create -g "$RG" -a "$COSMOS" --scope "/" --principal-id "$PID" \
    --role-definition-id 00000000-0000-0000-0000-000000000002 -o none 2>/dev/null || true

  assign "$ME" User "Cognitive Services OpenAI User" "$AOAI_ID"
  assign "$ME" User "Search Index Data Contributor" "$SEARCH_ID"
  assign "$ME" User "Search Service Contributor" "$SEARCH_ID"
  assign "$ME" User "Storage Blob Data Contributor" "$ST_ID"
  assign "$ME" User "Key Vault Secrets Officer" "$KV_ID"
  az cosmosdb sql role assignment create -g "$RG" -a "$COSMOS" --scope "/" --principal-id "$ME" \
    --role-definition-id 00000000-0000-0000-0000-000000000002 -o none 2>/dev/null || true
  echo "Role assignments can take a few minutes to propagate."
}

# ------------------------------------------------------------------- secrets
secrets() {
  log "Key Vault secrets (generated if absent)"
  setsecret() { az keyvault secret set --vault-name "$KV" -n "$1" --value "$2" -o none; }
  getsecret() { az keyvault secret show --vault-name "$KV" -n "$1" --query value -o tsv 2>/dev/null || true; }
  [ -n "$(getsecret webhook-secret)" ] || setsecret webhook-secret "${WEBHOOK_SECRET:-$(openssl rand -hex 32)}"
  [ -n "$(getsecret a2a-shared-secret)" ] || setsecret a2a-shared-secret "$(openssl rand -hex 32)"
  [ -n "$(getsecret api-key)" ] || setsecret api-key "$(openssl rand -hex 24)"
  if [ -n "${GITHUB_APP_KEY_FILE:-}" ]; then
    az keyvault secret set --vault-name "$KV" -n github-private-key --file "$GITHUB_APP_KEY_FILE" -o none
  fi
  [ -n "${GITHUB_TOKEN:-}" ] && setsecret github-token "$GITHUB_TOKEN"
  [ -n "$(getsecret github-private-key)" ] || setsecret github-private-key "none"
  [ -n "$(getsecret github-token)" ] || setsecret github-token "none"
  [ -n "${GIT_CLONE_TOKEN:-}" ] && setsecret git-clone-token "$GIT_CLONE_TOKEN"
  [ -n "$(getsecret git-clone-token)" ] || setsecret git-clone-token "none"
  return 0
}

# ---------------------------------------------------------------- build+apps
build() {
  log "Building images with ACR Tasks (tag $TAG)"
  for svc in orchestrator:services/orchestrator scanner-agent:services/scanner_agent \
             validator-agent:services/validator_agent report-agent:services/report_agent \
             report-validator-agent:services/report_validator_agent pr-gate-agent:services/pr_gate_agent \
             repo-mcp:mcp_servers/repo_mcp analysis-mcp:mcp_servers/analysis_mcp github-mcp:mcp_servers/github_mcp; do
    az acr build -r "$ACR" -t "${svc%%:*}:$TAG" -t "${svc%%:*}:latest" -f "${svc#*:}/Dockerfile" . -o none &
  done
  wait
}

apps() {
  local ID_RES ID_CLIENT KV_URI AOAI_EP SEARCH_EP COSMOS_EP BLOB_EP APPI_CS
  ID_RES=$(az identity show -g "$RG" -n "$IDENTITY" --query id -o tsv)
  ID_CLIENT=$(az identity show -g "$RG" -n "$IDENTITY" --query clientId -o tsv)
  KV_URI=$(az keyvault show -g "$RG" -n "$KV" --query properties.vaultUri -o tsv)
  AOAI_EP=$(az cognitiveservices account show -g "$RG" -n "$AOAI" --query properties.endpoint -o tsv)
  SEARCH_EP="https://$SEARCH.search.windows.net"
  COSMOS_EP=$(az cosmosdb show -g "$RG" -n "$COSMOS" --query documentEndpoint -o tsv)
  BLOB_EP="https://$STORAGE.blob.core.windows.net"
  APPI_CS=$(az monitor app-insights component show -g "$RG" -a "$APPI" --query connectionString -o tsv)

  kvref() { echo "$1=keyvaultref:${KV_URI}secrets/$2,identityref:$ID_RES"; }
  COMMON_ENV=(AZURE_CLIENT_ID="$ID_CLIENT" AOAI_ENDPOINT="$AOAI_EP" CHAT_DEPLOYMENT=chat EMBED_DEPLOYMENT=embed
    SEARCH_ENDPOINT="$SEARCH_EP" SEARCH_INDEX=codeguardian-knowledge COSMOS_ENDPOINT="$COSMOS_EP" COSMOS_DB="$COSMOS_DB"
    BLOB_ACCOUNT_URL="$BLOB_EP" REPORT_CONTAINER=reports APPLICATIONINSIGHTS_CONNECTION_STRING="$APPI_CS"
    REPO_MCP_URL=http://repo-mcp/mcp ANALYSIS_MCP_URL=http://analysis-mcp/mcp GITHUB_MCP_URL=http://github-mcp/mcp
    SCANNER_A2A_URL=http://scanner-agent VALIDATOR_A2A_URL=http://validator-agent REPORT_A2A_URL=http://report-agent
    REPORT_VALIDATOR_A2A_URL=http://report-validator-agent PRGATE_A2A_URL=http://pr-gate-agent
    REPORT_VALIDATOR_MODE="${REPORT_VALIDATOR_MODE:-local}" FOUNDRY_PROJECT_ENDPOINT="${FOUNDRY_PROJECT_ENDPOINT:-}"
    FOUNDRY_AGENT_ID="${FOUNDRY_AGENT_ID:-}" A2A_SHARED_SECRET=secretref:a2a-shared-secret
    MAX_FILES=200 MAX_LLM_FILES=25 MAX_TOKENS_PER_FILE=6000 MAX_TOKENS_PER_SCAN=250000 SCAN_TIMEOUT_SECONDS=600)

  deploy_app() { # name ingress minReplicas maxReplicas extraSecrets... -- extraEnv...
    local name=$1 ingress=$2 minr=$3 maxr=$4; shift 4
    local secrets=("$(kvref a2a-shared-secret a2a-shared-secret)") envs=()
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do secrets+=("$1"); shift; done
    [ "${1:-}" = "--" ] && shift
    envs=("${COMMON_ENV[@]}" SERVICE_NAME="$name" "$@")
    local image="$ACR.azurecr.io/$name:$TAG"
    if exists az containerapp show -g "$RG" -n "$name"; then
      log "Updating $name"
      az containerapp secret set -g "$RG" -n "$name" --secrets "${secrets[@]}" -o none
      az containerapp update -g "$RG" -n "$name" --image "$image" --set-env-vars "${envs[@]}" \
        --min-replicas "$minr" --max-replicas "$maxr" -o none
    else
      log "Creating $name ($ingress ingress)"
      az containerapp create -g "$RG" -n "$name" --environment "$ENV_NAME" --image "$image" \
        --registry-server "$ACR.azurecr.io" --registry-identity "$ID_RES" --user-assigned "$ID_RES" \
        --target-port 8000 --ingress "$ingress" --min-replicas "$minr" --max-replicas "$maxr" \
        --scale-rule-name http-rule --scale-rule-type http --scale-rule-http-concurrency 20 \
        --cpu 0.5 --memory 1.0Gi --secrets "${secrets[@]}" --env-vars "${envs[@]}" -o none
    fi
  }

  # internal-only services (reachable only inside the environment)
  deploy_app repo-mcp internal 1 3 "$(kvref git-clone-token git-clone-token)" -- GIT_CLONE_TOKEN=secretref:git-clone-token WORK_DIR=/work
  deploy_app analysis-mcp internal 1 3 "$(kvref git-clone-token git-clone-token)" -- GIT_CLONE_TOKEN=secretref:git-clone-token WORK_DIR=/work
  deploy_app github-mcp internal 1 3 "$(kvref github-private-key github-private-key)" "$(kvref github-token github-token)" -- \
    GITHUB_APP_ID="${GITHUB_APP_ID:-}" GITHUB_PRIVATE_KEY=secretref:github-private-key GITHUB_TOKEN=secretref:github-token
  for a in scanner-agent validator-agent report-agent report-validator-agent pr-gate-agent; do
    deploy_app "$a" internal 1 5
  done
  # the orchestrator is the only public entry point (webhook + API).
  # 1 replica: background runs + SQLite checkpoints live in the replica (see README "Scaling").
  deploy_app orchestrator external 1 1 "$(kvref webhook-secret webhook-secret)" "$(kvref api-key api-key)" -- \
    WEBHOOK_SECRET=secretref:webhook-secret API_KEY=secretref:api-key ALLOWED_OVERRIDERS="${ALLOWED_OVERRIDERS:-}"

  local FQDN
  FQDN=$(az containerapp show -g "$RG" -n orchestrator --query properties.configuration.ingress.fqdn -o tsv)
  az containerapp update -g "$RG" -n orchestrator --set-env-vars PUBLIC_BASE_URL="https://$FQDN" -o none
  log "Done"
  cat <<EOF
Orchestrator:      https://$FQDN
Health:            https://$FQDN/health
GitHub webhook:    https://$FQDN/webhooks/github   (content type: application/json)
Webhook secret:    az keyvault secret show --vault-name $KV -n webhook-secret --query value -o tsv
API key:           az keyvault secret show --vault-name $KV -n api-key --query value -o tsv

Local .env values for ingest / evaluation:
AOAI_ENDPOINT=$AOAI_EP
SEARCH_ENDPOINT=$SEARCH_EP
COSMOS_ENDPOINT=$COSMOS_EP
BLOB_ACCOUNT_URL=$BLOB_EP
KEYVAULT_URL=$KV_URI
EOF
}

budget() {
  log "Budget alert on the resource group (cost control)"
  az consumption budget create --budget-name codeguardian-budget --amount "${BUDGET_AMOUNT:-50}" \
    --category cost --time-grain monthly --resource-group "$RG" \
    --start-date "$(date +%Y-%m-01)" --end-date "$(date -d '+1 year' +%Y-%m-01 2>/dev/null || date -v+1y +%Y-%m-01)" \
    -o none 2>/dev/null || echo "  (create the budget alert in the portal: Cost Management > Budgets)"
}

defender() {
  # Optional (paid, subscription-wide): Microsoft Defender for Containers scans every image pushed to ACR.
  # CI also scans images with Trivy (.github/workflows/ci.yml). Run: ./infra/deploy.sh defender
  log "Enabling Microsoft Defender for Containers (subscription level, billed per vCore)"
  az security pricing create -n Containers --tier standard -o none
}

case "${1:-all}" in
  all) provision; roles; secrets; build; apps; budget ;;
  budget) budget ;;
  defender) defender ;;
  provision) provision ;;
  roles) roles ;;
  secrets) secrets ;;
  build) build ;;
  apps) build; apps ;;
  *) echo "usage: $0 [all|provision|roles|secrets|build|apps|budget|defender]"; exit 1 ;;
esac
