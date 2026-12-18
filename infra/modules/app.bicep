// One container app with its own identity.
param name string
param location string
param environmentId string
param registry string
param tag string
param identityId string
param identityClientId string
param external bool = false
param minReplicas int = 0
param maxReplicas int = 3
param sticky bool = false
param workDir bool = false
param cpu string = '0.5'
param memory string = '1Gi'
param env array = []
@description('{ name, url, env }: secret name, Key Vault URL and environment variable')
param secrets array = []

resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: name
  location: location
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${identityId}': {} } }
  properties: {
    managedEnvironmentId: environmentId
    configuration: {
      activeRevisionsMode: 'Single'
      registries: [{ server: registry, identity: identityId }]
      secrets: [for s in secrets: { name: s.name, keyVaultUrl: s.url, identity: identityId }]
      ingress: {
        external: external
        targetPort: 8000
        transport: 'auto'
        allowInsecure: false
        stickySessions: { affinity: sticky ? 'sticky' : 'none' }
      }
    }
    template: {
      containers: [
        {
          name: name
          image: '${registry}/${name}:${tag}'
          resources: { cpu: json(cpu), memory: memory }
          env: concat([
            { name: 'APP_ENV', value: 'azure' }
            { name: 'AZURE_CLIENT_ID', value: identityClientId }
          ], env, map(secrets, s => { name: s.env, secretRef: s.name }))
          volumeMounts: workDir ? [{ volumeName: 'work', mountPath: '/work' }] : []
          probes: [
            { type: 'Startup', httpGet: { path: '/health', port: 8000 }, periodSeconds: 5, failureThreshold: 30 }
            { type: 'Liveness', httpGet: { path: '/health', port: 8000 }, periodSeconds: 20, timeoutSeconds: 5, failureThreshold: 6 }
            { type: 'Readiness', httpGet: { path: '/health', port: 8000 }, periodSeconds: 10, timeoutSeconds: 5 }
          ]
        }
      ]
      volumes: workDir ? [{ name: 'work', storageType: 'EmptyDir' }] : []
      scale: {
        minReplicas: minReplicas
        maxReplicas: maxReplicas
        rules: [{ name: 'http', http: { metadata: { concurrentRequests: '20' } } }]
      }
    }
  }
}

output fqdn string = app.properties.configuration.ingress.fqdn
