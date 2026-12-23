// ID-23: an organization closes an identity, so that identity can no longer start a new sign-in.
// The organization's provider pushes a signed closure notice (RFC 8417 / RFC 8935).
// Keycloak is not reachable in CI. A small in-memory admin API stands in for it. Its broker sign-in
// refuses disabled or unlinked accounts, as Keycloak does.
import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync, sign, verify as verifySignature, randomUUID} from 'node:crypto'
import {readFile} from 'node:fs/promises'
import {OrganizationClosures, KeycloakClosureDirectory} from '../closures.mjs'

const BASE = 'http://localhost:8080'
const REALM = 'idpass-local'
const TENANT = '11111111-2222-3333-4444-555555555555'
const OTHER_TENANT = '99999999-8888-7777-6666-555555555555'
const ISSUER = `https://login.microsoftonline.com/${TENANT}/v2.0`
const OTHER_ISSUER = `https://login.microsoftonline.com/${OTHER_TENANT}/v2.0`
const AUDIENCE = 'https://idpass.example/closures'
const DISABLED = 'https://schemas.openid.net/secevent/risc/event-type/account-disabled'

const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')

function signer() {
  const {privateKey, publicKey} = generateKeyPairSync('ec', {namedCurve: 'P-256'})
  return {
    publicKey,
    token(claims) {
      const input = `${part({alg: 'ES256', typ: 'secevent+jwt'})}.${part(claims)}`
      const signature = sign('sha256', Buffer.from(input), {key: privateKey, dsaEncoding: 'ieee-p1363'})
      return `${input}.${signature.toString('base64url')}`
    },
  }
}

// Stands for jose.jwtVerify with the organization's key set.
function verifierFor(publicKey) {
  return async (token, {issuer, audience, maxTokenAge}) => {
    const [header, payload, signature] = token.split('.')
    const ok = verifySignature('sha256', Buffer.from(`${header}.${payload}`),
      {key: publicKey, dsaEncoding: 'ieee-p1363'}, Buffer.from(signature, 'base64url'))
    if (!ok) throw new Error('signature')
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString())
    if (claims.iss !== issuer) throw new Error('issuer')
    if (![claims.aud].flat().includes(audience)) throw new Error('audience')
    if (Math.floor(Date.now() / 1000) - claims.iat > maxTokenAge) throw new Error('age')
    return {payload: claims}
  }
}

function closure(sub, {tenant = TENANT, issuer = ISSUER, audience = AUDIENCE} = {}) {
  return {
    iss: issuer, aud: audience, iat: Math.floor(Date.now() / 1000), jti: randomUUID(),
    events: {[DISABLED]: {subject: {
      format: 'complex',
      user: {format: 'iss_sub', iss: issuer, sub},
      tenant: {format: 'opaque', id: tenant},
    }}},
  }
}

// In-memory Keycloak admin API for the realm.
function fakeKeycloak() {
  const users = new Map()
  const sessions = new Map()
  const calls = []
  const add = (id, {links = [], tenant, credentials = []}) => {
    users.set(id, {id, username: id, enabled: true, attributes: tenant ? {idp_tenant: [tenant]} : {}, links, credentials})
    sessions.set(id, 1)
  }
  const json = (status, value) => new Response(value === undefined ? null : JSON.stringify(value),
    {status, headers: {'content-type': 'application/json'}})
  const view = user => ({id: user.id, username: user.username, enabled: user.enabled, attributes: structuredClone(user.attributes)})
  const fetch = async (input, init = {}) => {
    const url = new URL(input)
    const method = init.method ?? 'GET'
    calls.push(`${method} ${url.pathname}`)
    if (init.headers?.authorization !== 'Bearer hizmet') return json(401, {})
    const prefix = `/admin/realms/${REALM}/users`
    if (!url.pathname.startsWith(prefix)) return json(404, {})
    const rest = url.pathname.slice(prefix.length).split('/').filter(Boolean).map(decodeURIComponent)
    if (rest.length === 0 && method === 'GET') {
      const alias = url.searchParams.get('idpAlias')
      const external = url.searchParams.get('idpUserId')
      return json(200, [...users.values()]
        .filter(user => user.links.some(link => link.identityProvider === alias && link.userId === external)).map(view))
    }
    const user = users.get(rest[0])
    if (!user) return json(404, {})
    if (rest.length === 1 && method === 'GET') return json(200, view(user))
    if (rest.length === 1 && method === 'PUT') {
      const body = JSON.parse(init.body)
      user.enabled = body.enabled
      user.attributes = body.attributes ?? {}
      return json(204)
    }
    if (rest[1] === 'logout' && method === 'POST') { sessions.set(user.id, 0); return json(204) }
    if (rest[1] === 'credentials' && method === 'GET') return json(200, user.credentials)
    if (rest[1] === 'federated-identity' && rest.length === 2) return json(200, user.links)
    if (rest[1] === 'federated-identity' && method === 'DELETE') {
      user.links = user.links.filter(link => link.identityProvider !== rest[2])
      return json(204)
    }
    return json(404, {})
  }
  // Keycloak broker sign-in: the provider identity must be linked to an enabled account.
  const brokerLogin = (alias, external) => {
    const user = [...users.values()].find(item => item.links.some(link => link.identityProvider === alias && link.userId === external))
    return user && user.enabled ? user.id : null
  }
  // Keycloak password sign-in for an independent account.
  const passwordLogin = id => {
    const user = users.get(id)
    return user && user.enabled && user.credentials.some(item => item.type === 'password') ? user.id : null
  }
  return {users, sessions, calls, add, fetch, brokerLogin, passwordLogin}
}

function setup() {
  const keycloak = fakeKeycloak()
  keycloak.add('kc-ayse', {tenant: TENANT, links: [{identityProvider: 'microsoft', userId: 'ms-ayse'}]})
  keycloak.add('kc-ayse-kisisel', {credentials: [{type: 'password'}]})
  keycloak.add('kc-ayse-diger', {tenant: OTHER_TENANT, links: [{identityProvider: 'microsoft', userId: 'ms-ayse'}]})
  keycloak.add('kc-mehmet', {tenant: TENANT, links: [{identityProvider: 'microsoft', userId: 'ms-mehmet'}]})
  const organization = signer()
  const other = signer()
  const directory = new KeycloakClosureDirectory({url: BASE, realm: REALM, token: async () => 'hizmet', fetch: keycloak.fetch})
  const closures = new OrganizationClosures({
    directory,
    sources: [
      {provider: 'microsoft', organization: TENANT, issuer: ISSUER, audience: AUDIENCE, verify: verifierFor(organization.publicKey)},
      {provider: 'microsoft', organization: OTHER_TENANT, issuer: OTHER_ISSUER, audience: AUDIENCE, verify: verifierFor(other.publicKey)},
    ],
  })
  const push = token => closures.handle({
    method: 'POST', url: AUDIENCE, headers: {'content-type': 'application/secevent+jwt'}, body: token,
  })
  return {keycloak, organization, other, closures, push}
}

test('ID-23-A: kapatılan kurumsal hesap yeniden giriş yapamaz', async () => {
  const {keycloak, organization, push} = setup()
  assert.equal(keycloak.brokerLogin('microsoft', 'ms-mehmet'), 'kc-mehmet')

  const response = await push(organization.token(closure('ms-mehmet')))
  assert.equal(response.status, 202)

  assert.equal(keycloak.brokerLogin('microsoft', 'ms-mehmet'), null)
  assert.equal(keycloak.users.get('kc-mehmet').enabled, false)
  assert.equal(keycloak.sessions.get('kc-mehmet'), 0)
  assert.deepEqual(keycloak.users.get('kc-mehmet').attributes, {idp_tenant: [TENANT]})

  // The same notice delivered again closes nothing more.
  const before = keycloak.calls.length
  const token = organization.token(closure('ms-ayse'))
  assert.equal((await push(token)).status, 202)
  const used = keycloak.calls.length - before
  assert.equal((await push(token)).status, 202)
  assert.equal(keycloak.calls.length - before, used)

  // Ayşe's organization account closes. Her independent account and her account at another organization stay.
  assert.equal(keycloak.users.get('kc-ayse').enabled, false)
  assert.equal(keycloak.passwordLogin('kc-ayse-kisisel'), 'kc-ayse-kisisel')
  assert.equal(keycloak.sessions.get('kc-ayse-kisisel'), 1)
  assert.equal(keycloak.users.get('kc-ayse-diger').enabled, true)
  assert.equal(keycloak.sessions.get('kc-ayse-diger'), 1)
})

test('ID-23-B: doğrulanmamış olayla hiçbir hesap kapanmaz', async () => {
  const {keycloak, organization, other, push} = setup()
  const forged = signer()
  const rejected = [
    // Signed by a key the organization does not use.
    forged.token(closure('ms-mehmet')),
    // Signed by another organization but naming this organization.
    other.token(closure('ms-mehmet', {issuer: OTHER_ISSUER})),
    // The right key but a tenant the source does not own.
    organization.token(closure('ms-mehmet', {tenant: OTHER_TENANT})),
    // The right key but addressed to another receiver.
    organization.token(closure('ms-mehmet', {audience: 'https://baska.example/closures'})),
    // Not signed at all.
    `${part({alg: 'none'})}.${part(closure('ms-mehmet'))}.`,
    'bozuk',
  ]
  for (const token of rejected) {
    const response = await push(token)
    assert.equal(response.status, 400, token)
    assert.equal(response.body.err, 'authentication_failed')
  }
  assert.deepEqual(keycloak.calls, [])
  for (const user of keycloak.users.values()) assert.equal(user.enabled, true, user.id)
  assert.equal(keycloak.brokerLogin('microsoft', 'ms-mehmet'), 'kc-mehmet')

  // A notice from the other organization only reaches that organization's account.
  assert.equal((await push(other.token(closure('ms-ayse', {issuer: OTHER_ISSUER, tenant: OTHER_TENANT})))).status, 202)
  assert.equal(keycloak.users.get('kc-ayse-diger').enabled, false)
  assert.equal(keycloak.users.get('kc-ayse').enabled, true)
})

test('ID-23: kurum bağlantılı bağımsız hesapta yalnız kurum bağlantısı kaldırılır', async () => {
  const {keycloak, organization, push} = setup()
  keycloak.add('kc-zeynep', {tenant: TENANT, credentials: [{type: 'password'}],
    links: [{identityProvider: 'microsoft', userId: 'ms-zeynep'}]})
  assert.equal((await push(organization.token(closure('ms-zeynep')))).status, 202)
  assert.equal(keycloak.brokerLogin('microsoft', 'ms-zeynep'), null)
  assert.equal(keycloak.passwordLogin('kc-zeynep'), 'kc-zeynep')
  assert.equal(keycloak.sessions.get('kc-zeynep'), 1)
})

test('ID-23: Keycloak yanıt vermezse bildirim yeniden denenir', async () => {
  const {organization} = setup()
  let fail = true
  const keycloak = fakeKeycloak()
  keycloak.add('kc-mehmet', {tenant: TENANT, links: [{identityProvider: 'microsoft', userId: 'ms-mehmet'}]})
  const flaky = (input, init) => fail ? Promise.resolve(new Response(null, {status: 503})) : keycloak.fetch(input, init)
  const closures = new OrganizationClosures({
    directory: new KeycloakClosureDirectory({url: BASE, realm: REALM, token: async () => 'hizmet', fetch: flaky}),
    sources: [{provider: 'microsoft', organization: TENANT, issuer: ISSUER, audience: AUDIENCE, verify: verifierFor(organization.publicKey)}],
  })
  const token = organization.token(closure('ms-mehmet'))
  const request = {method: 'POST', headers: {'content-type': 'application/secevent+jwt'}, body: token}
  assert.equal((await closures.handle(request)).status, 503)
  fail = false
  assert.equal((await closures.handle(request)).status, 202)
  assert.equal(keycloak.users.get('kc-mehmet').enabled, false)
})

test('ID-23: Keycloak ayarı kapatma hizmetine yalnız kullanıcı yönetimi verir', async () => {
  const realm = JSON.parse(await readFile(new URL('../keycloak.json', import.meta.url), 'utf8'))
  const client = realm.clients.find(item => item.clientId === 'idpass-closures')
  assert.equal(client.publicClient, false)
  assert.equal(client.serviceAccountsEnabled, true)
  assert.equal(client.standardFlowEnabled, false)
  assert.equal(client.directAccessGrantsEnabled, false)
  assert.equal('secret' in client, false)
  const account = realm.users.find(item => item.serviceAccountClientId === 'idpass-closures')
  assert.deepEqual(account.clientRoles, {'realm-management': ['query-users', 'view-users', 'manage-users']})
  assert.equal(account.realmRoles, undefined)
})
