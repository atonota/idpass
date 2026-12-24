// Builds Keycloak client representations for two independent applications.
// Each application has its own host, so Keycloak gives it its own sector.
// The salt comes from the provisioning service and is stored with the client.
// Never print the salt and never send these representations to a browser.
import {pathToFileURL} from 'node:url'
import {withPairwiseSubject} from '@atonota/idpass/oidc/subjects'

// Made-up trial applications. Replace them with the verified tenant hosts.
export const exampleApps = [
  {clientId: 'ada-uygulama', host: 'ada.example', saltEnv: 'IDPASS_P236_ADA_SALT'},
  {clientId: 'bora-uygulama', host: 'bora.example', saltEnv: 'IDPASS_P236_BORA_SALT'},
]

const mapper = 'oidc-sha256-pairwise-sub-mapper'

// apps: [{clientId, host, existing?}]. existing is the client already saved in Keycloak.
// saltOf(app) returns that application's stored salt.
export function pairwiseClients(apps, saltOf) {
  const hosts = new Set(), ids = new Set(), salts = new Set()
  return apps.map(app => {
    if (ids.has(app.clientId)) throw new Error('Her uygulama kimliği bir kez kullanılır')
    if (hosts.has(app.host)) throw new Error('İki uygulama aynı sektörü kullanamaz')
    const salt = saltOf(app)
    if (salts.has(salt)) throw new Error('İki uygulama aynı tuzu kullanamaz')
    ids.add(app.clientId), hosts.add(app.host), salts.add(salt)
    const client = app.existing ?? {
      clientId: app.clientId, protocol: 'openid-connect', publicClient: true, standardFlowEnabled: true,
      attributes: {'pkce.code.challenge.method': 'S256'},
      directAccessGrantsEnabled: false, redirectUris: [`https://${app.host}/cb`], webOrigins: [`https://${app.host}`],
    }
    if (client.clientId !== app.clientId) throw new Error('Kayıtlı uygulama kimliği değiştirilemez')
    // Pairwise sub alone does not remove profile claims inherited from the realm.
    // Do not silently discard custom mappers or let them expose a shared identifier.
    if (client.protocolMappers?.some(item => item.protocolMapper !== mapper)) {
      throw new Error('Ek kimlik eşlemelerini ayrı inceleyin')
    }
    return withPairwiseSubject({
      ...client, defaultClientScopes: [], optionalClientScopes: [],
      attributes: {...client.attributes, 'exclude.session.state.from.auth.response': 'true'},
    }, app.host, salt)
  })
}

// Only the public id and the presence of the pairwise mapper belong in a log.
// Existing clients may hold credentials anywhere, including nested attributes.
export function redacted(clients) {
  return clients.map(({clientId, protocolMappers}) => {
    if (typeof clientId !== 'string') throw new TypeError('Geçersiz uygulama kimliği')
    return {
      clientId,
      protocolMappers: protocolMappers.filter(item => item.protocolMapper === mapper).map(() => ({
        protocolMapper: mapper, config: {pairwiseSubAlgorithmSalt: '[gizli]'},
      })),
    }
  })
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const missing = exampleApps.filter(app => !process.env[app.saltEnv]).map(app => app.saltEnv)
  if (missing.length) {
    console.error(`Şu değerleri verin: ${missing.join(', ')}`)
    process.exit(1)
  }
  try {
    console.log(JSON.stringify(redacted(pairwiseClients(exampleApps, app => process.env[app.saltEnv])), null, 2))
  } catch (error) {
    console.error(error.message)
    process.exit(1)
  }
}
