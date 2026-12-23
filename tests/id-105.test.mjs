import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080'
const issuer = authServerUrl + '/realms/' + realm.realm

// Stands in for Keycloak 26.8 brokering Sign in with Apple. Every rule it follows is read from keycloak.json.
// No real Apple account is used: each test hands it a local Apple ID-token answer.
// Apple sends the e-mail only on the first authorization. Later answers may carry just the subject.
class LocalAppleBroker {
  users = new Map()
  links = new Map()
  sessions = 0

  constructor() {
    this.provider = realm.identityProviders?.find(idp => idp.providerId === 'apple')
    assert.ok(this.provider, 'keycloak.json must declare the apple provider')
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

  // Keycloak's own record of a user. Apps keep their data under the Keycloak subject.
  addUser(email) {
    const user = {id: 'kc-' + (this.users.size + 1), email, emailVerified: true}
    this.users.set(user.id, user)
    return user
  }

  // Keycloak looks up the federated identity by provider alias and Apple's subject. The e-mail is not used.
  #broker(answer) {
    const key = this.provider.alias + ':' + answer.sub
    const linked = this.links.get(key)
    if (linked) {
      const user = this.users.get(linked)
      // FORCE would copy the missing e-mail over the stored one. IMPORT keeps the first value.
      if (this.provider.config.syncMode === 'FORCE') user.email = answer.email
      return user
    }
    // First broker login. Without an e-mail the realm profile is incomplete, so the flow stops.
    if (typeof answer.email !== 'string' || !answer.email) return null
    const email = answer.email.toLowerCase()
    const existing = [...this.users.values()].find(user => user.email === email)
    if (existing) {
      if (this.steps.includes('idp-auto-link')) { this.links.set(key, existing.id); return existing }
      return null
    }
    if (!this.steps.includes('idp-create-user-if-unique')) return null
    const user = this.addUser(email)
    user.emailVerified = this.provider.trustEmail === true && answer.email_verified === true
    this.links.set(key, user.id)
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
        if (!user || typeof user.email !== 'string') return
        this.sessions++
        const exp = Math.floor(Date.now() / 1000) + 300
        client.authenticated = true
        client.token = 'access-secret'
        client.tokenParsed = {iss: issuer, sub: user.id, azp: 'idpass-local', exp, email: user.email, email_verified: user.emailVerified}
        client.idTokenParsed = {iss: issuer, sub: user.id, aud: 'idpass-local', exp}
        if (this.claim) client.tokenParsed[this.claim] = client.idTokenParsed[this.claim] = this.provider.alias
      },
      clearToken() { client.authenticated = false; client.token = client.tokenParsed = client.idTokenParsed = undefined },
    }
    return client
  }
}

// Apple's private relay address. Apple's subject is the stable user number for one team.
const relay = 'x7k2p9q4mz@privaterelay.appleid.com'
const firstAnswer = {sub: '001234.0a1b2c3d4e5f60718293a4b5c6d7e8f9.1234', email: relay, email_verified: true, is_private_email: true}

test('Apple sağlayıcısı Keycloak ayarında kalıcı kimlikle tanımlıdır', () => {
  const provider = realm.identityProviders.find(idp => idp.providerId === 'apple')
  assert.equal(provider.alias, 'apple')
  assert.equal(provider.enabled, true)
  assert.equal(provider.trustEmail, true)
  assert.equal(provider.storeToken, false)
  assert.equal(provider.config.syncMode, 'IMPORT', 'a later answer without e-mail must not change the account')
  assert.equal(provider.config.tokenExchangeAccountLinkingEnabled, 'false', 'token exchange must not link by e-mail')
  assert.match(provider.config.clientSecret, /^\$\{vault\.[a-z_]+\}$/, 'the Apple key stays in the Keycloak vault')
  const flow = realm.authenticationFlows.find(f => f.alias === provider.firstBrokerLoginFlowAlias)
  assert.deepEqual(flow.authenticationExecutions.map(step => [step.authenticator, step.requirement]),
    [['idp-create-user-if-unique', 'REQUIRED']])
})

test('Keycloak imajı apple sağlayıcısını sabit sürüm ve özetle kurar', () => {
  const image = read('Dockerfile')
  const add = image.match(/^ADD --checksum=sha256:([0-9a-f]{64}) (?:--chown=\S+ )?https:\/\/github\.com\/klausbetz\/apple-identity-provider-keycloak\/releases\/download\/([\d.]+)\/apple-identity-provider-\2\.jar \/opt\/keycloak\/providers\/\S+\.jar$/m)
  assert.ok(add, 'the Apple extension jar is pinned by version and checksum')
  const [major, minor] = add[2].split('.').map(Number)
  assert.ok(major > 1 || minor >= 18, 'Keycloak 26.7 and later need extension 1.18 or newer')
  assert.match(image, /^# syntax=docker\/dockerfile:1/, 'ADD --checksum needs the Dockerfile 1.6+ frontend')
})

test('ID-105-A ikinci dönüşte e-posta yokluğu: aynı kullanıcı bulunur', async () => {
  const broker = new LocalAppleBroker()
  const requests = []
  const first = new Idpass(broker.adapter(firstAnswer, requests), {returnTo, providers: ['apple']})
  assert.equal((await first.loginWith('apple')).status, 'authenticated')
  assert.deepEqual(requests, [{redirectUri: returnTo, idpHint: 'apple'}])
  const [user] = broker.users.values()
  assert.deepEqual(first.identity, {issuer, subject: user.id, provider: 'apple'})
  first.close()

  // Second return: Apple sends only the subject. Keycloak finds the link, not a new account.
  const second = new Idpass(broker.adapter({sub: firstAnswer.sub}), {returnTo, providers: ['apple']})
  assert.equal((await second.loginWith('apple')).status, 'authenticated')
  assert.deepEqual(second.identity, {issuer, subject: user.id, provider: 'apple'})
  assert.equal(broker.users.size, 1, 'the repeated login is bound to the existing account')
  assert.equal(broker.links.size, 1)
  assert.equal(broker.users.get(user.id).email, relay, 'the missing e-mail does not clear the stored address')
  assert.deepEqual(Object.keys(second.state), ['status', 'authenticated'])
})

test('ID-105-B değişmiş kullanıcı numarası: eski hesaba erişilemez', async () => {
  for (const [label, changed] of [
    ['aynı gizli adres', {sub: '001234.ffffffffffffffffffffffffffffffff.9999', email: relay.toUpperCase(), email_verified: true}],
    ['e-postasız dönüş', {sub: '001234.ffffffffffffffffffffffffffffffff.9999'}],
  ]) {
    const broker = new LocalAppleBroker()
    const owner = new Idpass(broker.adapter(firstAnswer), {returnTo, providers: ['apple']})
    await owner.loginWith('apple')
    const old = owner.identity
    owner.close()

    const app = new Idpass(broker.adapter(changed), {returnTo, providers: ['apple']})
    const state = await app.loginWith('apple')
    assert.equal(state.authenticated, false, label)
    assert.equal(app.identity, null, label)
    assert.equal(broker.links.size, 1, label + ': the new number is not linked to the old account')
    assert.equal(broker.users.size, 1, label)
    assert.equal(broker.sessions, 1, label + ': only the owner got a session')
    assert.notEqual(app.identity?.subject, old.subject, label)
    await assert.rejects(app.authorize(), /Giriş gerekli/, label)
  }
})

test('Apple girişi bu uygulamada izinli değilse yönlendirme yapılmaz', async () => {
  const requests = []
  const app = new Idpass(new LocalAppleBroker().adapter(firstAnswer, requests), {returnTo})
  await assert.rejects(app.loginWith('apple'), /Sağlayıcı izinli değil/)
  assert.deepEqual(requests, [])
  assert.throws(() => new Idpass({}, {returnTo, providers: ['apple', 'a b']}), /Geçersiz sağlayıcı/)
})

test('Apple ile istenen giriş başka sağlayıcıyla dönerse oturum açılmaz', async () => {
  const broker = new LocalAppleBroker()
  const client = broker.adapter(firstAnswer)
  const login = client.login
  client.login = async options => { await login(options); client.tokenParsed.identity_provider = 'google' }
  const app = new Idpass(client, {returnTo, providers: ['apple', 'google']})
  assert.equal((await app.loginWith('apple')).status, 'rejected')
  assert.equal(app.identity, null)
  assert.equal(client.token, undefined)
})
