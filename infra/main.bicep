// CodeGuardian AI on Azure Container Apps. infra/deploy.sh runs this twice: first without the apps, then
// with them, because the images must be in the registry before an app can start.
targetScope = 'resourceGroup'

param location string = resourceGroup().location
@description('Region for the models. Many regions, Central India included, have no pay-as-you-go model SKU.')
param aiLocation string = 'eastus2'
param deployApps bool = false
param tag string = 'latest'

param chatModel string = 'gpt-5.4-mini'
param chatVersion string = '2026-03-17'
param chatSku string = 'GlobalStandard'
param chatCapacity int = 50
param embedModel string = 'text-embedding-3-small'
param embedVersion string = '1'
param embedSku string = 'GlobalStandard'
param embedCapacity int = 50

@description('An AI resource in this resource group to use instead of creating one. Leave empty to create one.')
param existingAiName string = ''
param existingChatDeployment string = 'chat'
param existingEmbedDeployment string = 'embed'
@description('Foundry project inside the existing AI resource.')
param existingProjectName string = ''

@allowed(['free', 'basic', 'standard'])
param searchSku string = 'free'
@description('Object id of the person who deploys. Gets the data roles needed to load the search index and create the Foundry agent.')
param deployerId string = ''
@description('Set to true after infra/create_foundry_agent.py has run.')
param useFoundryAgent bool = false

@secure()
param internalAuthSecret string
@secure()
param webhookSecret string
@secure()
param apiKeys string
param githubAppId string = ''
@secure()
param githubPrivateKey string = ''
@description('Keeps the demo repositories and the pull request simulator available.')
param allowDemoRepos bool = true
param tokenPriceInPerM string = '0'
param tokenPriceOutPerM string = '0'

@description('Object ids of people who may read dashboards, logs and metrics only (Monitoring Reader).')
param monitoringReaderIds array = []
@description('Monthly budget in the billing currency. 0 turns the alert off.')
param budgetAmount int = 0
param budgetEmail string = ''
param budgetStart string = utcNow('yyyy-MM-01')

var suffix = uniqueString(resourceGroup().id)
var names = ['repo-mcp', 'analysis-mcp', 'github-mcp', 'scanner-agent', 'validator-agent', 'report-agent', 'report-validator-agent', 'pr-gate-agent', 'orchestrator']
var live = !empty(githubAppId) && !empty(githubPrivateKey)
var newAi = empty(existingAiName)

// ---------------------------------------------------------------- identities
resource ids 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = [for n in names: {
  name: 'id-${n}'
  location: location
}]

// Position of each service in names, used to look up its identity.
var at = toObject(range(0, length(names)), i => names[i], i => i)

// ---------------------------------------------------------------- monitoring
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'log-codeguardian'
  location: location
  properties: { sku: { name: 'PerGB2018' }, retentionInDays: 30, workspaceCapping: { dailyQuotaGb: 1 } }
}

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-codeguardian'
  location: location
  kind: 'web'
  properties: { Application_Type: 'web', WorkspaceResourceId: logs.id }
}

resource workbook 'Microsoft.Insights/workbooks@2023-06-01' = {
  name: guid(resourceGroup().id, 'workbook')
  location: location
  kind: 'shared'
  properties: {
    displayName: 'CodeGuardian AI'
    category: 'workbook'
    sourceId: insights.id
    serializedData: loadTextContent('workbook.json')
  }
}

// Read-only access to the workbook, Application Insights and Log Analytics (Phase 16 step 6).
resource monitoringReaders 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for r in monitoringReaderIds: {
  name: guid(resourceGroup().id, r, 'monitoringReader')
  properties: { roleDefinitionId: roleId.monitoringReader, principalId: r }
}]

resource budget 'Microsoft.Consumption/budgets@2023-11-01' = if (budgetAmount > 0 && !empty(budgetEmail)) {
  name: 'budget-codeguardian'
  properties: {
    category: 'Cost'
    amount: budgetAmount
    timeGrain: 'Monthly'
    timePeriod: { startDate: budgetStart }
    notifications: {
      half: { enabled: true, operator: 'GreaterThan', threshold: 50, contactEmails: [budgetEmail], thresholdType: 'Actual' }
      high: { enabled: true, operator: 'GreaterThan', threshold: 80, contactEmails: [budgetEmail], thresholdType: 'Actual' }
      forecast: { enabled: true, operator: 'GreaterThan', threshold: 100, contactEmails: [budgetEmail], thresholdType: 'Forecasted' }
    }
  }
}

// ------------------------------------------------------------------ registry
resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: 'acrcg${suffix}'
  location: location
  sku: { name: 'Basic' }
  properties: { adminUserEnabled: false }
}

// -------------------------------------------------------- models and Foundry
resource aiNew 'Microsoft.CognitiveServices/accounts@2025-06-01' = if (newAi) {
  name: 'ai-cg-${suffix}'
  location: aiLocation
  kind: 'AIServices'
  sku: { name: 'S0' }
  identity: { type: 'SystemAssigned' }
  properties: {
    customSubDomainName: 'ai-cg-${suffix}'
    disableLocalAuth: true
    allowProjectManagement: true
    publicNetworkAccess: 'Enabled'
  }
}

resource chat 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = if (newAi) {
  parent: aiNew
  name: 'chat'
  sku: { name: chatSku, capacity: chatCapacity }
  properties: { model: { format: 'OpenAI', name: chatModel, version: chatVersion }, versionUpgradeOption: 'NoAutoUpgrade' }
}

resource embed 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = if (newAi) {
  parent: aiNew
  name: 'embed'
  sku: { name: embedSku, capacity: embedCapacity }
  properties: { model: { format: 'OpenAI', name: embedModel, version: embedVersion }, versionUpgradeOption: 'NoAutoUpgrade' }
  dependsOn: [chat]
}

resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' = if (newAi) {
  parent: aiNew
  name: 'codeguardian'
  location: aiLocation
  identity: { type: 'SystemAssigned' }
  properties: { displayName: 'CodeGuardian AI' }
  dependsOn: [embed]
}

// The model resource in use, created above or already there. Role assignments and endpoints refer to it.
resource ai 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: newAi ? 'ai-cg-${suffix}' : existingAiName
}
var chatName = newAi ? 'chat' : existingChatDeployment
var embedName = newAi ? 'embed' : existingEmbedDeployment
var projectName = newAi ? 'codeguardian' : existingProjectName

resource search 'Microsoft.Search/searchServices@2023-11-01' = {
  name: 'srch-cg-${suffix}'
  location: location
  sku: { name: searchSku }
  properties: { replicaCount: 1, partitionCount: 1, disableLocalAuth: true }
}

// --------------------------------------------------------------------- state
resource cosmos 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' = {
  name: 'cosmos-cg-${suffix}'
  location: location
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    locations: [{ locationName: location, failoverPriority: 0 }]
    capabilities: [{ name: 'EnableServerless' }]
    disableLocalAuth: true
    minimalTlsVersion: 'Tls12'
  }
}

resource db 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases@2024-05-15' = {
  parent: cosmos
  name: 'codeguardian'
  properties: { resource: { id: 'codeguardian' } }
}

// Must match CONTAINERS in common/storage.py. tests/test_infra.py checks that.
var containers = {
  findings: '/repository'
  feedback: '/repository'
  runs: '/scan_id'
  traces: '/scan_id'
  overrides: '/repository'
  deliveries: '/delivery_id'
  checkpoints: '/thread_id'
  github_mock: '/repository'
}

@batchSize(2)
resource cosmosContainers 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-05-15' = [for c in items(containers): {
  parent: db
  name: c.key
  properties: { resource: { id: c.key, partitionKey: { paths: [c.value], kind: 'Hash' } } }
}]

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'stcg${suffix}'
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: { allowBlobPublicAccess: false, allowSharedKeyAccess: false, minimumTlsVersion: 'TLS1_2', supportsHttpsTrafficOnly: true }

  resource blob 'blobServices' = {
    name: 'default'
    resource reports 'containers' = { name: 'reports' }
  }
}

// ------------------------------------------------------------------- secrets
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'kv-cg-${suffix}'
  location: location
  properties: { tenantId: tenant().tenantId, sku: { family: 'A', name: 'standard' }, enableRbacAuthorization: true, enableSoftDelete: true, softDeleteRetentionInDays: 7 }
}

resource sInternal 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = { parent: kv, name: 'internal-auth-secret', properties: { value: internalAuthSecret } }
resource sWebhook 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = { parent: kv, name: 'webhook-secret', properties: { value: webhookSecret } }
resource sApiKeys 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = { parent: kv, name: 'api-keys', properties: { value: apiKeys } }
resource sGithub 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = if (live) { parent: kv, name: 'github-private-key', properties: { value: githubPrivateKey } }

// --------------------------------------------------------------------- roles
var role = {
  acrPull: '7f951dda-4ed3-4680-a7ca-43fe172d538d'
  openaiUser: '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd'
  aiUser: '53ca6127-db72-4b80-b1b0-d745d6d5456d'
  searchReader: '1407120a-92aa-4202-b7e9-c0e197c71c8f'
  searchData: '8ebe5a00-799e-43f5-93ac-243d3dce84a7'
  searchService: '7ca78c08-252a-4471-8644-bb5ff32d4ba0'
  blobData: 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
  blobReader: '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'
  secretsUser: '4633458b-17de-408a-b874-0445c86b69e6' // public built-in role id. gitleaks:allow
  monitoringReader: '43d0d8ad-25c7-4714-9337-8ba259a9fe05' // public built-in role id. gitleaks:allow
}
var roleId = mapValues(role, r => subscriptionResourceId('Microsoft.Authorization/roleDefinitions', r))

resource pull 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (n, i) in names: {
  scope: acr
  name: guid(acr.id, n, 'pull')
  properties: { roleDefinitionId: roleId.acrPull, principalId: ids[i].properties.principalId, principalType: 'ServicePrincipal' }
}]

var modelUsers = ['scanner-agent', 'validator-agent', 'report-validator-agent', 'pr-gate-agent', 'orchestrator']
resource models 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for n in modelUsers: {
  scope: ai
  name: guid(ai.id, n, 'openai')
  properties: { roleDefinitionId: roleId.openaiUser, principalId: ids[at[n]].properties.principalId, principalType: 'ServicePrincipal' }
  dependsOn: [aiNew]
}]

resource foundryUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: ai
  name: guid(ai.id, 'report-validator-agent', 'foundry')
  properties: { roleDefinitionId: roleId.aiUser, principalId: ids[at['report-validator-agent']].properties.principalId, principalType: 'ServicePrincipal' }
  dependsOn: [aiNew]
}

// The orchestrator also writes confirmed findings to the memory index.
var searchUsers = [
  { app: 'scanner-agent', role: 'searchReader' }
  { app: 'validator-agent', role: 'searchReader' }
  { app: 'orchestrator', role: 'searchData' }
]
resource searchRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for u in searchUsers: {
  scope: search
  name: guid(search.id, u.app, u.role)
  properties: { roleDefinitionId: roleId[u.role], principalId: ids[at[u.app]].properties.principalId, principalType: 'ServicePrincipal' }
}]

var blobUsers = [
  { app: 'report-agent', role: 'blobData' }
  { app: 'orchestrator', role: 'blobReader' }
]
resource blobRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for u in blobUsers: {
  scope: storage
  name: guid(storage.id, u.app, u.role)
  properties: { roleDefinitionId: roleId[u.role], principalId: ids[at[u.app]].properties.principalId, principalType: 'ServicePrincipal' }
}]

resource internalReaders 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (n, i) in names: {
  scope: sInternal
  name: guid(sInternal.id, n)
  properties: { roleDefinitionId: roleId.secretsUser, principalId: ids[i].properties.principalId, principalType: 'ServicePrincipal' }
}]
resource webhookReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: sWebhook
  name: guid(sWebhook.id, 'orchestrator')
  properties: { roleDefinitionId: roleId.secretsUser, principalId: ids[at.orchestrator].properties.principalId, principalType: 'ServicePrincipal' }
}
resource apiKeyReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: sApiKeys
  name: guid(sApiKeys.id, 'orchestrator')
  properties: { roleDefinitionId: roleId.secretsUser, principalId: ids[at.orchestrator].properties.principalId, principalType: 'ServicePrincipal' }
}
var githubUsers = ['repo-mcp', 'github-mcp']
resource githubReaders 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for n in githubUsers: if (live) {
  scope: sGithub
  name: guid(sGithub.id, n)
  properties: { roleDefinitionId: roleId.secretsUser, principalId: ids[at[n]].properties.principalId, principalType: 'ServicePrincipal' }
}]

// Cosmos DB has its own role system. 0002 is the built-in data contributor, 0001 the data reader.
var cosmosUsers = [
  { app: 'orchestrator', role: '00000000-0000-0000-0000-000000000002' }
  { app: 'validator-agent', role: '00000000-0000-0000-0000-000000000001' }
  { app: 'github-mcp', role: '00000000-0000-0000-0000-000000000002' }
]
@batchSize(1)
resource cosmosRoles 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-05-15' = [for u in cosmosUsers: {
  parent: cosmos
  name: guid(cosmos.id, u.app, u.role)
  properties: {
    roleDefinitionId: '${cosmos.id}/sqlRoleDefinitions/${u.role}'
    principalId: ids[at[u.app]].properties.principalId
    // github-mcp only needs the simulator container.
    scope: u.app == 'github-mcp' ? '${cosmos.id}/dbs/codeguardian/colls/github_mock' : cosmos.id
  }
  dependsOn: [cosmosContainers]
}]

// Data roles for the person deploying.
resource deployerSearch 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for r in ['searchData', 'searchService']: if (!empty(deployerId)) {
  scope: search
  name: guid(search.id, deployerId, r)
  properties: { roleDefinitionId: roleId[r], principalId: deployerId }
}]
resource deployerAi 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for r in ['openaiUser', 'aiUser']: if (!empty(deployerId)) {
  scope: ai
  name: guid(ai.id, deployerId, r)
  properties: { roleDefinitionId: roleId[r], principalId: deployerId }
  dependsOn: [aiNew]
}]

// ---------------------------------------------------------------------- apps
resource cae 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-codeguardian'
  location: location
  properties: {
    appLogsConfiguration: { destination: 'log-analytics', logAnalyticsConfiguration: { customerId: logs.properties.customerId, sharedKey: logs.listKeys().primarySharedKey } }
  }
}

var domain = cae.properties.defaultDomain
var aoai = 'https://${ai.properties.customSubDomainName}.openai.azure.com/'
var foundryEndpoint = 'https://${ai.properties.customSubDomainName}.services.ai.azure.com/api/projects/${projectName}'
var publicUrl = 'https://orchestrator.${domain}'
var internal = 'internal.${domain}'

var telemetry = [{ name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: insights.properties.ConnectionString }]
var modelEnv = [
  { name: 'AOAI_ENDPOINT', value: aoai }
  { name: 'CHAT_DEPLOYMENT', value: chatName }
  { name: 'EMBED_DEPLOYMENT', value: embedName }
]
var searchEnv = [{ name: 'SEARCH_ENDPOINT', value: 'https://${search.name}.search.windows.net' }]
var cosmosEnv = [{ name: 'COSMOS_ENDPOINT', value: cosmos.properties.documentEndpoint }]
var blobEnv = [{ name: 'BLOB_ACCOUNT_URL', value: storage.properties.primaryEndpoints.blob }]
var foundryEnv = useFoundryAgent ? [{ name: 'FOUNDRY_PROJECT_ENDPOINT', value: foundryEndpoint }] : []
var mcpEnv = [
  { name: 'REPO_MCP_URL', value: 'https://repo-mcp.${internal}/mcp' }
  { name: 'ANALYSIS_MCP_URL', value: 'https://analysis-mcp.${internal}/mcp' }
  { name: 'GITHUB_MCP_URL', value: 'https://github-mcp.${internal}/mcp' }
]
var agentEnv = [
  { name: 'SCANNER_A2A_URL', value: 'https://scanner-agent.${internal}' }
  { name: 'VALIDATOR_A2A_URL', value: 'https://validator-agent.${internal}' }
  { name: 'REPORT_A2A_URL', value: 'https://report-agent.${internal}' }
  { name: 'REPORT_VALIDATOR_A2A_URL', value: 'https://report-validator-agent.${internal}' }
  { name: 'PRGATE_A2A_URL', value: 'https://pr-gate-agent.${internal}' }
]
var githubEnv = [
  { name: 'GITHUB_MODE', value: live ? 'live' : 'mock' }
  { name: 'GITHUB_APP_ID', value: githubAppId }
  { name: 'ALLOW_DEMO_REPOS', value: string(allowDemoRepos) }
]
var internalSecret = [{ name: 'internal-auth-secret', url: '${kv.properties.vaultUri}secrets/internal-auth-secret', env: 'INTERNAL_AUTH_SECRET' }]
var githubSecret = live ? [{ name: 'github-private-key', url: '${kv.properties.vaultUri}secrets/github-private-key', env: 'GITHUB_PRIVATE_KEY' }] : []

type appSpec = {
  name: string
  env: array
  secrets: array?
  external: bool?
  sticky: bool?
  work: bool?
  min: int?
  max: int?
  cpu: string?
  memory: string?
}

// Same order as names.
var apps appSpec[] = [
  // repo-mcp keeps clones on local disk, so it must be exactly one replica.
  { name: 'repo-mcp', min: 1, max: 1, work: true, env: githubEnv, secrets: githubSecret }
  { name: 'analysis-mcp', work: true, cpu: '1.0', memory: '2Gi', env: mcpEnv }
  { name: 'github-mcp', env: concat(githubEnv, cosmosEnv), secrets: githubSecret }
  { name: 'scanner-agent', sticky: true, env: concat(mcpEnv, modelEnv, searchEnv) }
  { name: 'validator-agent', sticky: true, env: concat(mcpEnv, modelEnv, searchEnv, cosmosEnv) }
  { name: 'report-agent', sticky: true, env: blobEnv }
  { name: 'report-validator-agent', sticky: true, env: concat(mcpEnv, modelEnv, foundryEnv) }
  { name: 'pr-gate-agent', sticky: true, env: concat(mcpEnv, modelEnv) }
  // Scans run in the background of this process, so it must not scale in while one is active.
  {
    name: 'orchestrator'
    external: true
    min: 1
    max: 1
    env: concat(mcpEnv, agentEnv, modelEnv, searchEnv, cosmosEnv, blobEnv, foundryEnv, githubEnv, [
      { name: 'PUBLIC_URL', value: publicUrl }
      { name: 'TOKEN_PRICE_IN_PER_M', value: tokenPriceInPerM }
      { name: 'TOKEN_PRICE_OUT_PER_M', value: tokenPriceOutPerM }
    ])
    secrets: [
      { name: 'webhook-secret', url: '${kv.properties.vaultUri}secrets/webhook-secret', env: 'WEBHOOK_SECRET' }
      { name: 'api-keys', url: '${kv.properties.vaultUri}secrets/api-keys', env: 'API_KEYS' }
    ]
  }
]

module app 'modules/app.bicep' = [for (n, i) in names: if (deployApps) {
  name: 'app-${n}'
  params: {
    name: n
    location: location
    environmentId: cae.id
    registry: acr.properties.loginServer
    tag: tag
    identityId: ids[i].id
    identityClientId: ids[i].properties.clientId
    external: apps[i].?external ?? false
    sticky: apps[i].?sticky ?? false
    workDir: apps[i].?work ?? false
    minReplicas: apps[i].?min ?? 0
    maxReplicas: apps[i].?max ?? 3
    cpu: apps[i].?cpu ?? '0.5'
    memory: apps[i].?memory ?? '1Gi'
    env: concat(telemetry, [{ name: 'SELF_A2A_URL', value: 'https://${n}.${internal}' }], apps[i].env)
    secrets: concat(internalSecret, apps[i].?secrets ?? [])
  }
  dependsOn: [pull, internalReaders, webhookReader, apiKeyReader, githubReaders, models, searchRoles, blobRoles, cosmosRoles]
}]

output registryName string = acr.name
output publicUrl string = publicUrl
output webhookUrl string = '${publicUrl}/webhooks/github'
output aoaiEndpoint string = aoai
output searchEndpoint string = 'https://${search.name}.search.windows.net'
output foundryEndpoint string = foundryEndpoint
output keyVaultName string = kv.name
output aiName string = ai.name
output chatDeployment string = chatName
output embedDeployment string = embedName
