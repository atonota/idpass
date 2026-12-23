import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080'
const issuer = authServerUrl + '/realms/' + realm.realm

// Stands in for Keycloak 26.8 identity brokering. Every rule it follows is read from keycloak.json.
// No real social account is used: each test hands it a local Google answer.
class LocalBroker {
  users = new Map()
  links = new Map()
  sessions = 0

  constructor(alias) {
    this.provider = realm.identityProviders?.find(idp => idp.alias === alias)
    assert.ok(this.provider, `keycloak.json must declare the ${alias} provider`)
    const flow = realm.authenticationFlows?.find(f => f.alias === this.provider.firstBrokerLoginFlowAlias)
    assert.ok(flow, 'the provider must name a first broker login flow from keycloak.json')
    this.steps = flow.authenticationExecutions
      .filter(step => step.requirement !== 'DISABLED')
      .map(step => step.authenticator)
    const client = realm.clients.find(c => c.clientId === 'idpass-local')
    this.claim = client.protocolMappers?.find(m =>
      m.protocolMapper === 'oidc-usersessionmodel-note-mapper' &&
      m.config['user.session.note'] === 'identity_provider')?.config['claim.name']
  }

  addUser(email) {
    const user = {id: 'kc-' + (this.users.size + 1), email, emailVerified: true}
    this.users.set(user.id, user)
    return user
  }

  // Returns the Keycloak user for a Google answer, or null when the flow stops.
  #broker(answer) {
    const key = this.provider.alias + ':' + answer.sub
    const linked = this.links.get(key)
    if (linked) return this.users.get(linked)
    const email = answer.email.toLowerCase()
    const existing = [...this.users.values()].find(user => user.email === email)
    if (existing) {
      // Only idp-auto-link joins an existing account without asking the user.
      // Other link steps need the user's action, so this local broker stops there.
      if (this.steps.includes('idp-auto-link')) { this.links.set(key, existing.id); return existing }
      return null
    }
    if (!this.steps.includes('idp-create-user-if-unique')) return null
    const user = this.addUser(email)
    user.emailVerified = this.provider.trustEmail === true && answer.email_verified === true
    this.links.set(key, user.id)
    return user
  }

  adapter(answer, requests) {
    const client = {
      authServerUrl, realm: realm.realm, clientId: 'idpass-local', authenticated: false,
      init: async () => false,
      login: async options => {
        requests.push(options)
        if (options.idpHint !== this.provider.alias || !this.provider.enabled) return
        const user = this.#broker(answer)
        if (!user) return
        this.sessions++
        const exp = Math.floor(Date.now() / 1000) + 300
        client.authenticated = true
        client.token = 'access-secret'
        client.tokenParsed = {iss: issuer, sub: user.id, azp: 'idpass-local', exp, email_verified: user.emailVerified}
        client.idTokenParsed = {iss: issuer, sub: user.id, aud: 'idpass-local', exp}
        if (this.claim) client.tokenParsed[this.claim] = client.idTokenParsed[this.claim] = this.provider.alias
      },
      clearToken() { client.authenticated = false; client.token = client.tokenParsed = client.idTokenParsed = undefined },
    }
    return client
  }
}

const google = {sub: '109876543210987654321', email: 'ayse@example.test', email_verified: true}

test('Google sağlayıcısı Keycloak ayarında güvenli tanımlıdır', () => {
  const provider = realm.identityProviders.find(idp => idp.alias === 'google')
  assert.equal(provider.providerId, 'google')
  assert.equal(provider.enabled, true)
  assert.equal(provider.trustEmail, true)
  assert.match(provider.config.clientSecret, /^\$\{vault\.[a-z_]+\}$/, 'the secret stays in the Keycloak vault')
  const flow = realm.authenticationFlows.find(f => f.alias === provider.firstBrokerLoginFlowAlias)
  const steps = flow.authenticationExecutions.map(step => step.authenticator)
  assert.deepEqual(steps, ['idp-create-user-if-unique'])
  assert.equal(flow.authenticationExecutions[0].requirement, 'REQUIRED')
})

test('ID-104-A doğrulanmış Google örneği tek dış kimlik oluşturur', async () => {
  const broker = new LocalBroker('google')
  const requests = []
  const first = new Idpass(broker.adapter(google, requests), {returnTo, providers: ['google']})
  assert.equal((await first.loginWith('google')).status, 'authenticated')
  assert.deepEqual(requests, [{redirectUri: returnTo, idpHint: 'google'}])
  assert.equal(broker.users.size, 1)
  assert.equal(broker.links.size, 1)
  const [user] = broker.users.values()
  assert.equal(user.emailVerified, true)
  assert.deepEqual(first.identity, {issuer, subject: user.id, provider: 'google'})
  assert.deepEqual(Object.keys(first.state), ['status', 'authenticated'])
  first.close()

  // The same Google account returns to the same Keycloak user and the same subject.
  const again = new Idpass(broker.adapter({...google}, []), {returnTo, providers: ['google']})
  await again.loginWith('google')
  assert.deepEqual(again.identity, {issuer, subject: user.id, provider: 'google'})
  assert.equal(broker.users.size, 1)
  assert.equal(broker.links.size, 1)
})

test('ID-104-B e-postası aynı farklı dış kimlik hesapları otomatik birleştirmez', async () => {
  const broker = new LocalBroker('google')
  const existing = broker.addUser('ayse@example.test')
  const other = {sub: '200000000000000000002', email: 'AYSE@example.test', email_verified: true}
  const app = new Idpass(broker.adapter(other, []), {returnTo, providers: ['google']})
  const state = await app.loginWith('google')
  assert.equal(state.authenticated, false)
  assert.equal(app.identity, null)
  assert.equal(broker.links.size, 0)
  assert.equal(broker.users.size, 1)
  assert.equal(broker.users.get(existing.id).email, 'ayse@example.test')
  assert.equal(broker.sessions, 0)
})

test('Kayıtta olmayan sağlayıcı ile giriş başlatılmaz', async () => {
  const requests = []
  const app = new Idpass(new LocalBroker('google').adapter(google, requests), {returnTo, providers: ['google']})
  await assert.rejects(app.loginWith('github'), /Sağlayıcı izinli değil/)
  await assert.rejects(new Idpass(new LocalBroker('google').adapter(google, requests), {returnTo}).loginWith('google'), /Sağlayıcı izinli değil/)
  assert.deepEqual(requests, [])
  assert.throws(() => new Idpass({}, {returnTo, providers: ['google', '']}), /Geçersiz sağlayıcı/)
})

test('Dönüşteki sağlayıcı adı kayıtla eşleşmezse oturum açılmaz', async () => {
  for (const [label, claim] of [['başka sağlayıcı', 'github'], ['boş değer', ''], ['sayı', 7]]) {
    const broker = new LocalBroker('google')
    const client = broker.adapter(google, [])
    const login = client.login
    client.login = async options => { await login(options); client.tokenParsed.identity_provider = claim }
    const app = new Idpass(client, {returnTo, providers: ['google']})
    const state = await app.loginWith('google')
    assert.equal(state.status, 'rejected', label)
    assert.equal(app.identity, null, label)
    assert.equal(client.token, undefined, label)
  }
})

test('Google ile istenen giriş sağlayıcısız dönerse oturum açılmaz', async () => {
  const broker = new LocalBroker('google')
  const client = broker.adapter(google, [])
  const login = client.login
  client.login = async options => { await login(options); delete client.tokenParsed.identity_provider }
  const app = new Idpass(client, {returnTo, providers: ['google']})
  assert.equal((await app.loginWith('google')).status, 'rejected')
  assert.equal(app.identity, null)
})

test('Yönlendirmeden dönüşte izinli sağlayıcı kimliğe eklenir, izinsiz sağlayıcı reddedilir', async () => {
  for (const [providers, status] of [[['google'], 'authenticated'], [[], 'rejected']]) {
    const broker = new LocalBroker('google')
    const client = broker.adapter(google, [])
    client.init = async () => { await client.login({idpHint: 'google'}); return true }
    const app = new Idpass(client, {returnTo, providers})
    assert.equal((await app.start()).status, status)
    assert.equal(app.identity?.provider, status === 'authenticated' ? 'google' : undefined)
  }
})
