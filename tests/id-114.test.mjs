// ID-114: an organization reports that an employee left. Only that organization's link closes.
// The organization's provider pushes a signed closure notice (RFC 8417 / RFC 8935).
// Keycloak and the SAML providers are not reachable in CI. Each example builds its own realm copy,
// an in-memory Keycloak and local provider answers. No real account is used.
import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync, sign, verify as verifySignature, randomUUID} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {Idpass, EnterpriseRegistry, OrganizationClosures, KeycloakClosureDirectory} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const BASE = 'http://localhost:8080'
const ISSUER = `${BASE}/realms/${realm.realm}`
const AUDIENCE = 'https://idpass.example/closures'
const DISABLED = 'https://schemas.openid.net/secevent/risc/event-type/account-disabled'
// The fixed organization numbers. Keycloak writes them from hardcoded mappers, never from an answer.
const A = '1001'
const B = '2002'
const SET_ISSUER = {[A]: 'https://kurum-a.invalid/ssf', [B]: 'https://kurum-b.invalid/ssf'}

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

function departure(organization, sub, tenant = organization) {
  const issuer = SET_ISSUER[organization]
  return {
    iss: issuer, aud: AUDIENCE, iat: Math.floor(Date.now() / 1000), jti: randomUUID(),
    events: {[DISABLED]: {subject: {
      format: 'complex', user: {format: 'iss_sub', iss: issuer, sub}, tenant: {format: 'opaque', id: tenant},
    }}},
  }
}

// One isolated trial area per example.
function sandbox() {
  // Realm copy with two organization providers. Each provider has one fixed organization number.
  const copy = structuredClone(realm)
  const base = copy.identityProviders.find(item => item.alias === 'kurum-saml')
  const mapper = copy.identityProviderMappers.find(item => item.identityProviderAlias === 'kurum-saml')
  copy.identityProviders = copy.identityProviders.filter(item => item.alias !== 'kurum-saml')
  copy.identityProviderMappers = copy.identityProviderMappers.filter(item => item.identityProviderAlias !== 'kurum-saml')
  for (const [alias, organization] of [['kurum-a-saml', A], ['kurum-b-saml', B]]) {
    copy.identityProviders.push({...structuredClone(base), alias,
      config: {...base.config, idpEntityId: `https://${alias}.invalid/saml`}})
    copy.identityProviderMappers.push({...structuredClone(mapper), identityProviderAlias: alias,
      config: {...mapper.config, 'attribute.value': organization}})
  }
  const enterprises = EnterpriseRegistry.fromRealm(copy)

  // In-memory Keycloak: users, links and sessions.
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
    const prefix = `/admin/realms/${copy.realm}/users`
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
      if (body.enabled !== undefined) user.enabled = body.enabled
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
  // The provider's hardcoded mapper then writes idp_tenant (sync mode FORCE).
  const answers = []
  const client = {
    authServerUrl: BASE, realm: copy.realm, clientId: copy.clients[0].clientId,
    authenticated: false,
    init: async () => false,
    async login({idpHint}) {
      const external = answers.shift()
      const user = [...users.values()].find(item => item.links.some(link => link.identityProvider === idpHint && link.userId === external))
      if (!user || !user.enabled) throw new Error('Hesap bağlı değil')
      user.attributes.idp_tenant = [enterprises.organizationOf(idpHint)]
      client.authenticated = true
      client.tokenParsed = {
        iss: ISSUER, sub: user.id, azp: client.clientId, exp: Math.floor(Date.now() / 1000) + 300,
        identity_provider: idpHint, idp_tenant: user.attributes.idp_tenant[0], email_verified: true,
      }
    },
    async logout() { client.authenticated = false; client.tokenParsed = undefined },
    clearToken() { client.authenticated = false; client.tokenParsed = undefined },
  }
  const auth = new Idpass(client, {returnTo: 'http://localhost:5173/', enterprises})

  const keys = {[A]: signer(), [B]: signer()}
  const providerReader = {
    identityProvider: async alias => copy.identityProviders.find(item => item.alias === alias),
    identityProviderMappers: async alias => copy.identityProviderMappers.filter(item => item.identityProviderAlias === alias),
  }
  const directory = new KeycloakClosureDirectory({url: BASE, realm: copy.realm, token: async () => 'hizmet', fetch, enterprises, providerReader})
  const closures = new OrganizationClosures({
    directory,
    sources: [A, B].map(organization => ({
      provider: enterprises.providerFor(organization), organization,
      issuer: SET_ISSUER[organization], audience: AUDIENCE, verify: verifierFor(keys[organization].publicKey),
    })),
  })
  const push = token => closures.handle({method: 'POST', headers: {'content-type': 'application/secevent+jwt'}, body: token})
  return {users, sessions, calls, add, answers, auth, client, keys, push, copy, directory}
}

test('ID-114-A iki kurumda bağlı tek kullanıcı: A kurumunun bağlantısı kapanır', async () => {
  const {users, sessions, add, answers, auth, keys, push} = sandbox()
  // Last sign-in was through B, so the mutable attribute names B. The fixed number of A still matches.
  add('kc-ali', {tenant: B, links: [
    {identityProvider: 'kurum-a-saml', userId: 'a-ali'},
    {identityProvider: 'kurum-b-saml', userId: 'b-ali'},
  ]})
  add('kc-veli', {tenant: A, links: [{identityProvider: 'kurum-a-saml', userId: 'a-veli'}]})

  const response = await push(keys[A].token(departure(A, 'a-ali')))
  assert.equal(response.status, 202)

  const ali = users.get('kc-ali')
  assert.deepEqual(ali.links, [{identityProvider: 'kurum-b-saml', userId: 'b-ali'}])
  assert.equal(ali.enabled, true)
  assert.deepEqual(ali.attributes, {idp_tenant: [B]})
  // Another employee of A is not touched.
  assert.equal(users.get('kc-veli').enabled, true)
  assert.equal(users.get('kc-veli').links.length, 1)
  assert.equal(sessions.get('kc-veli'), 1)

  // A sign-in through A no longer reaches the account.
  answers.push('a-ali')
  await assert.rejects(auth.loginToOrganization(A))
  assert.equal(auth.identity, null)
  auth.close()
})

test('ID-114-A son girişi A üzerinden olan kişide kurum adı da silinir', async () => {
  const {users, add, keys, push} = sandbox()
  // Last sign-in was through A. After A closes, tokens must not keep naming A.
  add('kc-ali', {tenant: A, links: [
    {identityProvider: 'kurum-a-saml', userId: 'a-ali'},
    {identityProvider: 'kurum-b-saml', userId: 'b-ali'},
  ]})
  assert.equal((await push(keys[A].token(departure(A, 'a-ali')))).status, 202)
  const ali = users.get('kc-ali')
  assert.equal(ali.enabled, true)
  assert.deepEqual(ali.links, [{identityProvider: 'kurum-b-saml', userId: 'b-ali'}])
  assert.equal(ali.attributes.idp_tenant, undefined)
})

test('ID-114-B B kurumundaki geçerli bağlantı: B üzerinden giriş devam eder', async () => {
  const {users, sessions, calls, add, answers, auth, keys, push} = sandbox()
  add('kc-ali', {tenant: A, links: [
    {identityProvider: 'kurum-a-saml', userId: 'a-ali'},
    {identityProvider: 'kurum-b-saml', userId: 'b-ali'},
  ]})

  // A notice signed by A that names B's number changes nothing.
  assert.equal((await push(keys[A].token(departure(A, 'a-ali', B)))).status, 400)
  assert.deepEqual(calls, [])

  assert.equal((await push(keys[A].token(departure(A, 'a-ali')))).status, 202)
  // The account stays open and its session is not ended.
  assert.equal(users.get('kc-ali').enabled, true)
  assert.equal(sessions.get('kc-ali'), 1)
  assert.ok(!calls.some(call => call.endsWith('/logout')))
  assert.ok(!calls.some(call => call.endsWith('/federated-identity/kurum-b-saml')))

  answers.push('b-ali')
  const state = await auth.loginToOrganization(B)
  assert.equal(state.status, 'authenticated')
  assert.deepEqual(auth.identity, {issuer: ISSUER, subject: 'kc-ali', provider: 'kurum-b-saml', organization: B})
  auth.close()
})

test('ID-114 sabit numarası eşleşmeyen sağlayıcıda hiçbir bağlantı kapanmaz', async () => {
  const {users, add} = sandbox()
  add('kc-ali', {tenant: A, links: [{identityProvider: 'kurum-a-saml', userId: 'a-ali'}]})
  const copy = structuredClone(realm)
  const enterprises = new EnterpriseRegistry({[A]: 'kurum-a-saml', [B]: 'kurum-b-saml'})
  const fetch = async () => { throw new Error('istek gönderilmemeli') }
  const providerReader = {
    identityProvider: async alias => copy.identityProviders.find(item => item.alias === alias),
    identityProviderMappers: async alias => copy.identityProviderMappers.filter(item => item.identityProviderAlias === alias),
  }
  const directory = new KeycloakClosureDirectory({url: BASE, realm: copy.realm, token: async () => 'hizmet', fetch, enterprises, providerReader})
  // kurum-a-saml belongs to A by its fixed number. A notice for B through it is refused before any request.
  assert.equal(await directory.close({provider: 'kurum-a-saml', subject: 'a-ali', organization: B}), 'not-found')
  assert.deepEqual(users.get('kc-ali').links, [{identityProvider: 'kurum-a-saml', userId: 'a-ali'}])
})

test('devredilen bağlantı adıyla diğer kurumun kullanıcısı kapatılamaz', async () => {
  const {add, calls, copy, directory} = sandbox()
  add('u1', {tenant: B, links: [{identityProvider: 'kurum-a-saml', userId: 'same'}]})
  const mapper = copy.identityProviderMappers.find(item => item.identityProviderAlias === 'kurum-a-saml')
  mapper.config['attribute.value'] = B
  await assert.rejects(directory.close({provider: 'kurum-a-saml', subject: 'same', organization: A}))
  assert.ok(calls.every(call => call.startsWith('GET ')))
})

test('yerel parolası kalan hesapta kurum alanı bağlantıdan önce silinir', async () => {
  const {add, calls, users, directory} = sandbox()
  add('u1', {tenant: A, credentials: [{}], links: [{identityProvider: 'kurum-a-saml', userId: 'same'}]})
  users.get('u1').attributes.other = ['keep']
  await directory.close({provider: 'kurum-a-saml', subject: 'same', organization: A})
  assert.deepEqual(users.get('u1').attributes, {other: ['keep']})
  assert.equal(users.get('u1').enabled, true)
  const write = calls.findIndex(call => call.startsWith('PUT '))
  assert.ok(write >= 0 && write < calls.findIndex(call => call.startsWith('DELETE ')))
})

test('bağlantı kaldırılırken değişen son giriş alanını yeniden denetler', async () => {
  const {users, add, directory} = sandbox()
  add('u1', {tenant: B, credentials: [{}], links: [{identityProvider: 'kurum-a-saml', userId: 'same'}]})
  const user = users.get('u1')
  let links = user.links
  Object.defineProperty(user, 'links', {
    get: () => links,
    set(value) { links = value; user.attributes.idp_tenant = [A] },
  })
  await directory.close({provider: 'kurum-a-saml', subject: 'same', organization: A})
  assert.equal(user.attributes.idp_tenant, undefined)
})
