import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080'
const issuer = authServerUrl + '/realms/' + realm.realm

// Keycloak replaces ${NAME:default} at import time. The local test uses the defaults only.
const resolve = value => typeof value === 'string'
  ? value.replace(/\$\{(?!vault\.)[A-Z0-9_]+:([^}]*)\}/g, (_, fallback) => fallback)
  : value

// Stands in for Keycloak 26 brokering Microsoft Entra ID. Every rule it follows is read from keycloak.json.
// No real Microsoft account is used: each sandbox gets its own local Microsoft ID-token answer.
class LocalMicrosoftBroker {
  users = new Map()
  links = new Map()

  constructor() {
    this.provider = realm.identityProviders?.find(idp => idp.alias === 'microsoft')
    assert.ok(this.provider, 'keycloak.json must declare the microsoft provider')
    this.config = Object.fromEntries(Object.entries(this.provider.config).map(([k, v]) => [k, resolve(v)]))
    const flow = realm.authenticationFlows?.find(f => f.alias === this.provider.firstBrokerLoginFlowAlias)
    assert.ok(flow, 'the provider must name a first broker login flow from keycloak.json')
    this.steps = flow.authenticationExecutions.filter(s => s.requirement !== 'DISABLED').map(s => s.authenticator)
    this.mappers = (realm.identityProviderMappers ?? []).filter(m => m.identityProviderAlias === this.provider.alias)
    const client = realm.clients.find(c => c.clientId === 'idpass-local')
    this.claims = client.protocolMappers ?? []
  }

  get tenant() { return this.config.issuer.match(/^https:\/\/login\.microsoftonline\.com\/([^/]+)\/v2\.0$/)?.[1] }

  // Keycloak's OIDC broker checks the issuer and the signature. A token from another organization stops here.
  #broker(answer) {
    if (this.config.validateSignature !== 'true') return null
    if (answer.iss !== this.config.issuer) return null
    const key = this.provider.alias + ':' + answer.sub
    let user = this.users.get(this.links.get(key))
    if (!user) {
      const email = answer.email?.toLowerCase()
      if (!email || [...this.users.values()].some(u => u.email === email)) return null
      if (!this.steps.includes('idp-create-user-if-unique')) return null
      user = {id: 'kc-' + (this.users.size + 1), email, emailVerified: this.provider.trustEmail === true, attributes: {}}
      this.users.set(user.id, user)
      this.links.set(key, user.id)
    }
    // The record keeps the organization the provider vouched for at this login.
    for (const mapper of this.mappers) {
      if (mapper.identityProviderMapper === 'oidc-user-attribute-idp-mapper' && mapper.config.syncMode === 'FORCE') {
        user.attributes[mapper.config['user.attribute']] = answer[mapper.config.claim]
      }
    }
    return user
  }

  adapter(answer, requests = []) {
    const client = {
      authServerUrl, realm: realm.realm, clientId: 'idpass-local', authenticated: false,
      init: async () => false,
      login: async options => {
        requests.push(options)
        if (options.idpHint !== this.provider.alias || !this.provider.enabled) return
        const user = this.#broker(answer)
        if (!user) return
        const exp = Math.floor(Date.now() / 1000) + 300
        client.authenticated = true
        client.token = 'access-secret'
        client.tokenParsed = {iss: issuer, sub: user.id, azp: 'idpass-local', exp, email: user.email, email_verified: user.emailVerified}
        client.idTokenParsed = {iss: issuer, sub: user.id, aud: 'idpass-local', exp}
        for (const m of this.claims) {
          const value = m.protocolMapper === 'oidc-usersessionmodel-note-mapper' && m.config['user.session.note'] === 'identity_provider'
            ? this.provider.alias
            : m.protocolMapper === 'oidc-usermodel-attribute-mapper' ? user.attributes[m.config['user.attribute']] : undefined
          if (value === undefined) continue
          if (m.config['access.token.claim'] === 'true') client.tokenParsed[m.config['claim.name']] = value
          if (m.config['id.token.claim'] === 'true') client.idTokenParsed[m.config['claim.name']] = value
        }
      },
      clearToken() { client.authenticated = false; client.token = client.tokenParsed = client.idTokenParsed = undefined },
    }
    return client
  }
}

const otherTenant = '22222222-2222-4222-8222-222222222222'
const answerFrom = (tenant, sub, email) => ({iss: `https://login.microsoftonline.com/${tenant}/v2.0`, tid: tenant, sub, oid: sub + '-oid', email})

// Each example gets its own broker, client and view. Nothing is shared between them.
function sandbox(answer, tenant) {
  const broker = new LocalMicrosoftBroker()
  const requests = []
  const client = broker.adapter(typeof answer === 'function' ? answer(broker.tenant) : answer, requests)
  const auth = new Idpass(client, {returnTo, providers: ['microsoft'], organizations: {microsoft: [tenant ?? broker.tenant]}})
  return {broker, client, auth, requests}
}

test('Microsoft sağlayıcısı yalnız izinli kuruluşun adresini kabul eder', () => {
  const broker = new LocalMicrosoftBroker()
  assert.equal(broker.provider.providerId, 'oidc')
  assert.equal(broker.config.validateSignature, 'true')
  assert.equal(broker.config.useJwksUrl, 'true')
  assert.ok(broker.tenant && broker.tenant !== 'common' && broker.tenant !== 'organizations')
  for (const key of ['authorizationUrl', 'tokenUrl', 'jwksUrl']) {
    assert.ok(broker.config[key].startsWith(`https://login.microsoftonline.com/${broker.tenant}/`), key)
  }
  assert.equal(broker.provider.config.clientSecret, '${vault.idpass_microsoft_client_secret}')
  assert.equal(broker.provider.storeToken, false)
  // Only admins may change the organization in the user record.
  const profile = JSON.parse(realm.components['org.keycloak.userprofile.UserProfileProvider'][0].config['kc.user.profile.config'][0])
  const attribute = profile.attributes.find(a => a.name === 'idp_tenant')
  assert.deepEqual(attribute?.permissions, {view: ['admin', 'user'], edit: ['admin']})
})

test('ID-106-A izinli kuruluş yanıtı doğru kurumsal hesabı açar', async () => {
  const {auth, requests, broker} = sandbox(tenant => answerFrom(tenant, 'ms-sub-ayse', 'ayse@kurum.example'))
  await auth.start()
  const state = await auth.loginWith('microsoft')
  assert.equal(requests.at(-1).idpHint, 'microsoft')
  assert.deepEqual(state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(auth.identity, {issuer, subject: 'kc-1', provider: 'microsoft', organization: broker.tenant})
  assert.equal(broker.users.get('kc-1').attributes.idp_tenant, broker.tenant)
  assert.equal(JSON.stringify(auth.state).includes('access-secret'), false)
  auth.close()
})

test('ID-106-B farklı kuruluş yanıtında kurumsal erişim tanınmaz', async () => {
  const {auth, client, broker} = sandbox(answerFrom(otherTenant, 'ms-sub-dis', 'dis@baska.example'))
  await auth.start()
  const state = await auth.loginWith('microsoft')
  assert.equal(state.authenticated, false)
  assert.equal(auth.identity, null)
  assert.equal(client.authenticated, false)
  assert.equal(broker.users.size, 0, 'Keycloak must not create an account for another organization')
  await assert.rejects(auth.authorize(), /Giriş gerekli/)
  auth.close()
})

test('ID-106-B kayıttaki kuruluş izinli listede değilse istemci girişi reddeder', async () => {
  // Keycloak let the login through, but this app allows only one organization. The record does not match.
  const {auth, client} = sandbox(tenant => answerFrom(tenant, 'ms-sub-ali', 'ali@kurum.example'), otherTenant)
  await auth.start()
  const state = await auth.loginWith('microsoft')
  assert.deepEqual(state, {status: 'rejected', authenticated: false})
  assert.equal(auth.identity, null)
  assert.equal(client.authenticated, false, 'the rejected tokens are cleared')
  auth.close()
})

test('kuruluş bilgisi eksik ya da kimlik jetonuyla çelişirse giriş reddedilir', async () => {
  for (const change of [
    token => { delete token.tokenParsed.idp_tenant },
    token => { token.idTokenParsed.idp_tenant = otherTenant },
  ]) {
    const {auth, client} = sandbox(tenant => answerFrom(tenant, 'ms-sub-x', 'x@kurum.example'))
    const login = client.login
    client.login = async options => { await login(options); if (client.authenticated) change(client) }
    await auth.start()
    assert.equal((await auth.loginWith('microsoft')).status, 'rejected')
    auth.close()
  }
})

test('izinli olmayan sağlayıcı ve geçersiz kuruluş ayarı kabul edilmez', async () => {
  const client = new LocalMicrosoftBroker().adapter({})
  assert.throws(() => new Idpass(client, {returnTo, providers: ['microsoft'], organizations: {google: ['x']}}), /Geçersiz kuruluş/)
  assert.throws(() => new Idpass(client, {returnTo, providers: ['microsoft'], organizations: {microsoft: []}}), /Geçersiz kuruluş/)
  assert.throws(() => new Idpass(client, {returnTo, providers: ['microsoft'], organizations: {microsoft: ['a b']}}), /Geçersiz kuruluş/)
  const auth = new Idpass(client, {returnTo})
  await assert.rejects(auth.loginWith('microsoft'), /Sağlayıcı izinli değil/)
  auth.close()
})
