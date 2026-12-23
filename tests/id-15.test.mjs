import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080'
const issuer = `${authServerUrl}/realms/${realm.realm}`
const email = 'ayse@example.com'

// Stands in for Keycloak. The first broker login runs the flow that keycloak.json declares.
function keycloak({reauthPassword}) {
  const users = [{id: 'local-1', email, password: 'dogru-parola', links: new Map()}]
  const providers = structuredClone(realm.identityProviders)
  const local = providers.find(item => item.alias === 'deneme')
  assert.equal(local.enabled, false)
  local.enabled = true
  const external = {alias: 'deneme', userId: 'ext-77', email}
  const calls = []

  function flow(alias) {
    const found = realm.authenticationFlows.find(item => item.alias === alias)
    assert.ok(found, 'Bağlama akışı tanımlı olmalı: ' + alias)
    return found.authenticationExecutions.filter(step => step.requirement !== 'DISABLED')
  }

  // Each step must pass. An unknown step fails the test instead of passing silently.
  function firstBrokerLogin(provider) {
    let user = null
    let confirmed = false
    for (const step of flow(provider.firstBrokerLoginFlowAlias)) {
      if (step.requirement !== 'REQUIRED') throw new Error('Desteklenmeyen adım türü: ' + step.requirement)
      switch (step.authenticator) {
        case 'idp-detect-existing-broker-user':
          user = users.find(item => item.email === external.email)
          if (!user) throw new Error('Eşleşen hesap yok')
          break
        case 'idp-confirm-link':
          confirmed = true
          break
        case 'idp-username-password-form':
          if (reauthPassword() !== user.password) throw new Error('Yeniden doğrulama başarısız')
          break
        case 'idp-auto-link':
          break
        default:
          throw new Error('Bilinmeyen adım: ' + step.authenticator)
      }
    }
    if (!user) throw new Error('Hesap bulunamadı')
    user.links.set(provider.alias, {confirmed, userId: external.userId})
    return user
  }

  function issue(client, user) {
    client.authenticated = true
    client.tokenParsed = {
      iss: issuer, sub: user.id, ...(calls.at(-1).idpHint ? {identity_provider: external.alias} : {}), azp: realm.clients[0].clientId,
      exp: Math.floor(Date.now() / 1000) + 300, email_verified: true,
    }
  }

  const client = {
    authServerUrl, realm: realm.realm, clientId: realm.clients[0].clientId,
    authenticated: false,
    init: async () => false,
    async login(options) {
      calls.push(options)
      if (!options.idpHint) return issue(client, users[0])
      const provider = providers.find(item => item.alias === options.idpHint && item.enabled)
      if (!provider) throw new Error('Sağlayıcı yok')
      const linked = users.find(user => user.links.get(provider.alias)?.userId === external.userId)
      issue(client, linked ?? firstBrokerLogin(provider))
    },
    async logout() { client.authenticated = false },
    clearToken() { client.authenticated = false; client.tokenParsed = undefined },
  }
  return {client, users, calls}
}

test('ID-15-A Onaylı kullanıcı iki giriş yolundan aynı hesaba girer', async () => {
  let asked = 0
  const kc = keycloak({reauthPassword: () => { asked++; return 'dogru-parola' }})
  const app = new Idpass(kc.client, {returnTo, providers: ['deneme']})

  await app.login()
  const local = app.identity
  assert.deepEqual(local, {issuer, subject: 'local-1'})
  await app.logout()

  await app.loginWith('deneme')
  assert.equal(app.state.status, 'authenticated')
  assert.deepEqual(app.identity, {...local, provider: 'deneme'})
  assert.equal(kc.calls.at(-1).idpHint, 'deneme')
  assert.equal(asked, 1)
  assert.equal(kc.users[0].links.get('deneme').confirmed, true)
  await app.logout()

  // Once linked, the external sign-in reaches the same account without asking again.
  await app.loginWith('deneme')
  assert.deepEqual(app.identity, {...local, provider: 'deneme'})
  assert.equal(asked, 1)
  assert.equal(kc.users.length, 1)
})

test('ID-15-B Yeniden doğrulama başarısızsa hesaplar ayrı kalır', async () => {
  let asked = 0
  const kc = keycloak({reauthPassword: () => { asked++; return 'yanlis-parola' }})
  const app = new Idpass(kc.client, {returnTo, providers: ['deneme']})

  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(app.loginWith('deneme'), {message: 'Kimlik işlemi tamamlanamadı'})
    assert.equal(app.state.status, 'error')
    assert.equal(app.identity, null)
  }
  assert.equal(asked, 2)
  assert.equal(kc.users.length, 1)
  assert.equal(kc.users[0].links.size, 0)

  await app.login()
  assert.deepEqual(app.identity, {issuer, subject: 'local-1'})
})

test('Bağlama akışı yalnız e-postaya bakarak hesap açmaz ve bağlamaz', () => {
  const provider = realm.identityProviders.find(item => item.alias === 'deneme')
  assert.equal(provider.trustEmail, false)
  const steps = realm.authenticationFlows
    .find(item => item.alias === provider.firstBrokerLoginFlowAlias)
    .authenticationExecutions.map(step => step.authenticator)
  assert.ok(!steps.includes('idp-auto-link'))
  assert.ok(!steps.includes('idp-create-user-if-unique'))
  assert.ok(steps.indexOf('idp-username-password-form') > steps.indexOf('idp-confirm-link'))
  assert.match(provider.config.clientSecret, /^\$\{vault\.[a-z0-9_]+\}$/)
})

test('Tanımlanmamış sağlayıcıya yönlendirme yapılmaz', async () => {
  const kc = keycloak({reauthPassword: () => 'dogru-parola'})
  const app = new Idpass(kc.client, {returnTo, providers: ['deneme']})
  await assert.rejects(app.loginWith('baska'), {message: 'Sağlayıcı izinli değil'})
  assert.equal(kc.calls.length, 0)
  assert.throws(() => new Idpass(kc.client, {returnTo, providers: ['kötü ad']}), TypeError)
})
