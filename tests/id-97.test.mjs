import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {KeycloakConsents, ConnectedApps} from '@atonota/idpass/consent'

const origin = 'http://localhost:8080'
const realm = 'idpass-local'
const accountClient = 'idpass-local'
const issuer = `${origin}/realms/${realm}`
const returnTo = 'http://localhost:5173/'
const applicationsPath = `/realms/${realm}/account/applications`

// Stands in for Keycloak 26: consent-required clients and the Account REST API.
// Each test builds its own instance, so the two examples never share state.
class LocalKeycloak {
  consents = new Map()
  requests = []
  #tokens = new Map()
  #seq = 0

  constructor(clients) { this.clients = clients }

  #grants(subject) {
    if (!this.consents.has(subject)) this.consents.set(subject, new Map())
    return this.consents.get(subject)
  }

  // Keycloak shows the consent screen when the client needs consent and none is stored.
  authorize(subject, clientId) {
    const client = this.clients[clientId]
    const grants = this.#grants(subject)
    if (client.consentRequired && !grants.has(clientId)) {
      return {consentScreen: true, approve: () => grants.set(clientId, [...client.scopes])}
    }
    return {consentScreen: false}
  }

  adapter(subject) {
    const keycloak = this
    return {
      authServerUrl: origin, realm, clientId: accountClient, authenticated: false,
      async init() { return false },
      async updateToken() { return true },
      async login() {
        const token = 'at-' + (++keycloak.#seq)
        keycloak.#tokens.set(token, subject)
        this.authenticated = true
        this.token = token
        this.tokenParsed = {iss: issuer, sub: subject, azp: accountClient, exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
      },
      clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined },
    }
  }

  fetch = async (url, init = {}) => {
    const {pathname} = new URL(url)
    this.requests.push({method: init.method, pathname, credentials: init.credentials})
    const subject = this.#tokens.get((init.headers?.Authorization ?? '').replace(/^Bearer /, ''))
    if (!subject) return new Response(null, {status: 401})
    const grants = this.#grants(subject)
    if (init.method === 'GET' && pathname === applicationsPath) {
      const list = Object.entries(this.clients).map(([clientId, client]) => ({
        clientId, clientName: client.name,
        ...(grants.has(clientId) ? {consent: {grantedScopes: grants.get(clientId).map(name => ({name}))}} : {}),
      }))
      return Response.json(list)
    }
    const match = pathname.match(/^\/realms\/[^/]+\/account\/applications\/([^/]+)\/consent$/)
    if (init.method === 'DELETE' && match) {
      const clientId = decodeURIComponent(match[1])
      if (!grants.delete(clientId)) return new Response(null, {status: 404})
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 404})
  }
}

const twoApps = () => ({
  'muhasebe': {name: 'Muhasebe', consentRequired: true, scopes: ['profile', 'email']},
  'takvim': {name: 'Takvim', consentRequired: true, scopes: ['profile']},
  'idpass-local': {name: 'idpass', consentRequired: false, scopes: []},
})

async function signedIn(keycloak, subject) {
  const adapter = keycloak.adapter(subject)
  const auth = new Idpass(adapter, {returnTo})
  await auth.login()
  return {auth, apps: new ConnectedApps(auth, new KeycloakConsents(adapter, {fetch: keycloak.fetch}))}
}

function approveBoth(keycloak, subject) {
  for (const clientId of ['muhasebe', 'takvim']) {
    const step = keycloak.authorize(subject, clientId)
    assert.equal(step.consentScreen, true)
    step.approve()
  }
}

test('ID-97-A bağlı iki uygulamadan biri: seçili uygulama yeniden onay ister', async () => {
  const keycloak = new LocalKeycloak(twoApps())
  approveBoth(keycloak, 'kullanici-a')
  const {apps} = await signedIn(keycloak, 'kullanici-a')

  await apps.load()
  assert.deepEqual(apps.state.apps.map(app => app.clientId), ['muhasebe', 'takvim'])
  assert.deepEqual(apps.state.apps[0], {clientId: 'muhasebe', name: 'Muhasebe', scopes: ['profile', 'email']})

  await apps.revoke('muhasebe')
  assert.equal(apps.state.status, 'ready')
  assert.deepEqual(apps.state.apps.map(app => app.clientId), ['takvim'])
  assert.equal(keycloak.authorize('kullanici-a', 'muhasebe').consentScreen, true)

  const deletes = keycloak.requests.filter(request => request.method === 'DELETE')
  assert.deepEqual(deletes.map(request => request.pathname), [`${applicationsPath}/muhasebe/consent`])
  assert.ok(keycloak.requests.every(request => request.credentials === 'omit'))
  assert.ok(!JSON.stringify(apps.state).includes('at-'))
})

test('ID-97-B diğer uygulamaya giriş: bağımsız onay geçerli kalır', async () => {
  const keycloak = new LocalKeycloak(twoApps())
  approveBoth(keycloak, 'kullanici-b')
  approveBoth(keycloak, 'baska-kullanici')
  const {apps} = await signedIn(keycloak, 'kullanici-b')

  await apps.load()
  await apps.revoke('muhasebe')

  assert.equal(keycloak.authorize('kullanici-b', 'takvim').consentScreen, false)
  assert.deepEqual(keycloak.consents.get('kullanici-b').get('takvim'), ['profile'])
  assert.equal(keycloak.authorize('baska-kullanici', 'muhasebe').consentScreen, false)

  // Clients without a stored consent are not offered for revocation.
  await assert.rejects(apps.revoke('idpass-local'), {code: 'CONSENT_NOT_FOUND'})
  await assert.rejects(apps.revoke('muhasebe'), {code: 'CONSENT_NOT_FOUND'})
  assert.equal(keycloak.requests.filter(request => request.method === 'DELETE').length, 1)
  assert.equal(keycloak.authorize('kullanici-b', 'takvim').consentScreen, false)
})

test('ID-97 oturum yoksa onay listesi istenmez', async () => {
  const keycloak = new LocalKeycloak(twoApps())
  const adapter = keycloak.adapter('kimse')
  const auth = new Idpass(adapter, {returnTo})
  const apps = new ConnectedApps(auth, new KeycloakConsents(adapter, {fetch: keycloak.fetch}))
  await assert.rejects(apps.load())
  assert.equal(keycloak.requests.length, 0)
  assert.equal(apps.state.status, 'idle')
})
