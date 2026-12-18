#!/usr/bin/env bash
# Deploy CodeGuardian AI to Azure Container Apps. Safe to run again: it updates what exists.
#   cp infra/deploy.env.example infra/deploy.env   # then edit it
#   bash infra/deploy.sh            # full deployment
#   bash infra/deploy.sh --check    # check the settings and compile the template, create nothing
#   bash infra/deploy.sh --base     # Azure resources only (guide Phase 1): no images, index or apps
# Works in Git Bash, WSL, macOS and Linux. Needs: az (signed in), and docker only when BUILD=local.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # stops Git Bash from rewriting Azure resource ids
cd "$(dirname "$0")/.."

[ -f infra/deploy.env ] && { set -a; . infra/deploy.env; set +a; }
RG="${RG:-rg-codeguardian}"; LOCATION="${LOCATION:-centralindia}"; AI_LOCATION="${AI_LOCATION:-eastus2}"
BUILD="${BUILD:-acr}"; TAG="${TAG:-$(date +%Y%m%d%H%M%S)}"; CHAT_MODEL="${CHAT_MODEL:-gpt-5.4-mini}"
CHAT_VERSION="${CHAT_VERSION:-2026-03-17}"; CHAT_SKU="${CHAT_SKU:-GlobalStandard}"; CHAT_CAPACITY="${CHAT_CAPACITY:-50}"
SEARCH_SKU="${SEARCH_SKU:-free}"; BUDGET_AMOUNT="${BUDGET_AMOUNT:-0}"; FOUNDRY="${FOUNDRY:-true}"
SERVICES="mcp_servers/repo_mcp mcp_servers/analysis_mcp mcp_servers/github_mcp services/scanner_agent services/validator_agent services/report_agent services/report_validator_agent services/pr_gate_agent services/orchestrator"

say() { printf '\n== %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
tsv() { az "$@" -o tsv | tr -d '\r'; }
PY=python3; [ -x .venv/bin/python ] && PY=.venv/bin/python; [ -x .venv/Scripts/python.exe ] && PY=.venv/Scripts/python.exe
rand() { "$PY" -c "import secrets; print(secrets.token_urlsafe(32))" | tr -d '\r'; }

say "Checking prerequisites"
command -v az >/dev/null || die "install the Azure CLI first"
"$PY" -c "import azure.search.documents" 2>/dev/null || die "create .venv and install requirements-dev.txt first (see README, Setup)"
SUB="$(tsv account show --query name)" || die "run: az login"
echo "Subscription: $SUB"; echo "Resource group: $RG ($LOCATION), models in $AI_LOCATION, tag $TAG"
az bicep build --file infra/main.bicep --stdout >/dev/null
[ -n "${EXISTING_AI:-}" ] || [ -n "$(tsv cognitiveservices model list -l "$AI_LOCATION" --query "[?model.name=='$CHAT_MODEL' && model.version=='$CHAT_VERSION' && contains(join(',', model.skus[].name), '$CHAT_SKU')].model.name")" ] \
  || die "$CHAT_MODEL $CHAT_VERSION is not offered as $CHAT_SKU in $AI_LOCATION. Change AI_LOCATION or CHAT_MODEL in infra/deploy.env."
ME="$(tsv ad signed-in-user show --query id 2>/dev/null || true)"
[ -n "$ME" ] || echo "Note: not signed in as a user, so no data roles are given to the deployer. Loading the index will need them."
if [ -n "${GITHUB_APP_ID:-}" ]; then [ -f "${GITHUB_PRIVATE_KEY_FILE:-}" ] || die "GITHUB_PRIVATE_KEY_FILE must point to the .pem file"; fi
[ "${1:-}" = "--check" ] && { say "Checks passed. Nothing was created."; exit 0; }

say "Registering resource providers"
# Registering needs rights on the subscription, so skip what is already registered.
for p in App CognitiveServices Search DocumentDB KeyVault ContainerRegistry OperationalInsights Insights Storage ManagedIdentity Consumption; do
  [ "$(tsv provider show -n "Microsoft.$p" --query registrationState)" = Registered ] || az provider register -n "Microsoft.$p" --wait -o none
done
# An existing group is reused, so Owner on that group is enough.
az group show -n "$RG" -o none 2>/dev/null || az group create -n "$RG" -l "$LOCATION" -o none

# Secrets are made once and reused from Key Vault afterwards, so a second run does not lock anyone out.
SECRETS=infra/.secrets.env
if [ ! -f "$SECRETS" ]; then
  umask 077
  { echo "INTERNAL_AUTH_SECRET=$(rand)"; echo "WEBHOOK_SECRET=$(rand)"; echo "API_KEYS=admin:reviewer:$(rand),ci:developer:$(rand)"; } > "$SECRETS"
fi
. "$SECRETS"

# Secure values go through a private temporary file, not the command line.
PARAMS="$(mktemp -d)"; trap 'rm -rf "$PARAMS"' EXIT
export INTERNAL_AUTH_SECRET WEBHOOK_SECRET API_KEYS GITHUB_APP_ID="${GITHUB_APP_ID:-}" GITHUB_PRIVATE_KEY_FILE="${GITHUB_PRIVATE_KEY_FILE:-}"
"$PY" - > "$PARAMS/secure.json" <<'PYTHON'
import json, os, pathlib
e = os.environ
key = pathlib.Path(e["GITHUB_PRIVATE_KEY_FILE"]).read_text() if e["GITHUB_APP_ID"] else ""
v = {"internalAuthSecret": e["INTERNAL_AUTH_SECRET"], "webhookSecret": e["WEBHOOK_SECRET"], "apiKeys": e["API_KEYS"],
     "githubAppId": e["GITHUB_APP_ID"], "githubPrivateKey": key}
print(json.dumps({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
                  "contentVersion": "1.0.0.0", "parameters": {k: {"value": x} for k, x in v.items()}}))
PYTHON
SECURE="$PARAMS/secure.json"; command -v cygpath >/dev/null && SECURE="$(cygpath -m "$SECURE")"

# Comma-separated object ids of read-only monitoring viewers (Monitoring Reader role).
READERS=$(printf '%s' "${MONITORING_READERS:-}" | python -c 'import json,sys; print(json.dumps([x.strip() for x in sys.stdin.read().split(",") if x.strip()]))')

deploy() { # name, then extra parameters
  local name="$1"; shift
  az deployment group create -g "$RG" -n "$name" -f infra/main.bicep -o none -p "@$SECURE" \
    -p aiLocation="$AI_LOCATION" tag="$TAG" deployerId="$ME" searchSku="$SEARCH_SKU" \
       chatModel="$CHAT_MODEL" chatVersion="$CHAT_VERSION" chatSku="$CHAT_SKU" chatCapacity="$CHAT_CAPACITY" \
       budgetAmount="$BUDGET_AMOUNT" budgetEmail="${BUDGET_EMAIL:-}" allowDemoRepos="${ALLOW_DEMO_REPOS:-true}" \
       monitoringReaderIds="$READERS" \
       tokenPriceInPerM="${TOKEN_PRICE_IN_PER_M:-0}" tokenPriceOutPerM="${TOKEN_PRICE_OUT_PER_M:-0}" \
       existingAiName="${EXISTING_AI:-}" existingChatDeployment="${EXISTING_CHAT_DEPLOYMENT:-chat}" \
       existingEmbedDeployment="${EXISTING_EMBED_DEPLOYMENT:-embed}" existingProjectName="${EXISTING_PROJECT:-}" "$@" \
    || die "deployment '$name' failed. InsufficientQuota: request quota for $CHAT_MODEL in $AI_LOCATION, or lower CHAT_CAPACITY. AuthorizationFailed: you need the Owner role, or Contributor plus User Access Administrator. Details: az deployment group show -g $RG -n $name --query properties.error"
}
out() { tsv deployment group show -g "$RG" -n "$1" --query "properties.outputs.$2.value"; }

say "Step 1 of 4: Azure resources (about 10 minutes the first time)"
deploy base deployApps=false
ACR="$(out base registryName)"
if [ "${1:-}" = "--base" ]; then
  cat <<DONE

Azure resources are ready in $RG. No images, index or apps yet.
  Registry:        $ACR.azurecr.io
  Model endpoint:  $(out base aoaiEndpoint) (deployments: $(out base chatDeployment), $(out base embedDeployment))
  Search:          $(out base searchEndpoint)
Next: bash infra/deploy.sh (builds the images, loads the index and starts the apps)
DONE
  exit 0
fi

say "Step 2 of 4: container images ($BUILD)"
STAGE="$PARAMS/src"; mkdir -p "$STAGE"
cp -r common rag mcp_servers services evaluation constraints.txt .dockerignore "$STAGE"
find "$STAGE" -name __pycache__ -type d -prune -exec rm -rf {} +
runs=""
for dir in $SERVICES; do
  image="$(basename "$dir" | tr _ -)"
  if [ "$BUILD" = local ]; then
    az acr login -n "$ACR" -o none
    docker build --platform linux/amd64 -q -t "$ACR.azurecr.io/$image:$TAG" -f "$dir/Dockerfile" . && docker push -q "$ACR.azurecr.io/$image:$TAG"
  else
    id="$(cd "$STAGE" && tsv acr build -r "$ACR" -t "$image:$TAG" -f "$dir/Dockerfile" --no-wait --query runId .)" \
      || die "could not start the build. If this subscription does not allow ACR Tasks, set BUILD=local in infra/deploy.env."
    echo "$image: build $id"; runs="$runs $id"
  fi
done
for id in $runs; do
  while :; do
    st="$(tsv acr task show-run -r "$ACR" --run-id "$id" --query status)"
    case "$st" in
      Succeeded) echo "$id succeeded"; break;;
      Queued|Started|Running) sleep 10;;
      *) die "build $id ended as $st. See: az acr task logs -r $ACR --run-id $id";;
    esac
  done
done

say "Step 3 of 4: knowledge index and Foundry agent"
export APP_ENV=azure AOAI_ENDPOINT="$(out base aoaiEndpoint)" SEARCH_ENDPOINT="$(out base searchEndpoint)" \
  FOUNDRY_PROJECT_ENDPOINT="$(out base foundryEndpoint)" CHAT_DEPLOYMENT="$(out base chatDeployment)" EMBED_DEPLOYMENT="$(out base embedDeployment)" PYTHONUTF8=1 PYTHONPATH=.
retry() { local i; for i in 1 2 3 4 5 6; do "$@" && return 0; echo "Waiting for role assignments to take effect ($i of 6)"; sleep 60; done; return 1; }
retry "$PY" -m rag.ingest || die "the search index could not be loaded"
USE_AGENT=false
if [ "$FOUNDRY" = true ]; then
  if retry "$PY" infra/create_foundry_agent.py; then USE_AGENT=true
  else echo "The Foundry agent was not created. Continuing with the local report validator."; fi
fi

say "Step 4 of 4: container apps"
deploy apps deployApps=true useFoundryAgent="$USE_AGENT"
URL="$(out apps publicUrl)"
for _ in $(seq 60); do curl -fsS "$URL/health" >/dev/null 2>&1 && break; sleep 5; done
curl -fsS "$URL/health" >/dev/null || die "the orchestrator does not answer. See: az containerapp logs show -g $RG -n orchestrator --tail 50"

cat <<DONE

Deployed.
  Console:      $URL
  Webhook URL:  $URL/webhooks/github
  Secrets:      $SECRETS holds the API keys and webhook secret (also in Key Vault). Do not commit it.
Next: open the console, choose "API key", and paste the admin key. Then set up the GitHub App (docs/github-setup.md).
Remove everything: bash infra/destroy.sh
DONE
