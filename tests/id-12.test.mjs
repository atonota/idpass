import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, ProtectedPage} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const [first, second] = ['idpass-local', 'idpass-local-second'].map(id => realm.clients.find(client => client.clientId === id))

// Stands in for one Keycloak realm and one browser. The SSO cookie is shared by every client of the realm.
// Only this class checks the password. The apps never see it.
class LocalRealm {
  passwordPrompts = 0
  #user = Object.freeze({subject: 'user-1', password: 'gecici-parola'})
  #ssoSession = null
  #seq = 0

  endSharedSession() { this.#ssoSession = null }

  #client(clientId) {
    const client = realm.clients.find(c => c.clientId === clientId)
    assert.ok(client, 'client is registered in keycloak.json')
    return client
  }

  // A person types the password on the Keycloak page.
  #askPassword() {
    this.passwordPrompts++
    this.#ssoSession = {id: 'sso-' + (++this.#seq), subject: this.#user.subject}
  }

  #issue(adapter, clientId) {
    const exp = Math.floor(Date.now() / 1000) + 300
    adapter.authenticated = true
    adapter.sid = this.#ssoSession.id
    adapter.tokenParsed = {iss: issuer, sub: this.#ssoSession.subject, azp: clientId, exp, email_verified: true, sid: this.#ssoSession.id}
  }

  // keycloak-js 26 surface for one client.
  adapter(clientId) {
    const kc = this
    const client = this.#client(clientId)
    const checkRedirect = uri => assert.ok(client.redirectUris.includes(uri), `${uri} is not registered for ${clientId}`)
    const adapter = {
      authServerUrl: origin, realm: realm.realm, clientId, authenticated: false, inits: [],
      async init(config) {
        adapter.inits.push(config)
        checkRedirect(config.redirectUri)
        // check-sso sends prompt=none: Keycloak never shows a password page here.
        if (config.onLoad === 'check-sso' && kc.#ssoSession) kc.#issue(adapter, clientId)
        return adapter.authenticated
      },
      async login(options) {
        checkRedirect(options.redirectUri)
        if (!kc.#ssoSession || options.prompt === 'login') kc.#askPassword()
        kc.#issue(adapter, clientId)
      },
      async updateToken() {
        if (!adapter.authenticated || kc.#ssoSession?.id !== adapter.sid) throw new Error('invalid_grant')
        kc.#issue(adapter, clientId)
        return true
      },
      async logout(options) {
        assert.equal(options.redirectUri, client.attributes['post.logout.redirect.uris'])
        kc.endSharedSession()
      },
      clearToken() {
        adapter.authenticated = false
        adapter.tokenParsed = undefined
        adapter.sid = undefined
      },
    }
    return adapter
  }
}

function openApp(kc, client) {
  const adapter = kc.adapter(client.clientId)
  const auth = new Idpass(adapter, {returnTo: client.redirectUris[0], sharedSession: true})
  const page = new ProtectedPage(auth, async () => ({app: client.clientId}))
  return {adapter, auth, page}
}

test('İki uygulama aynı Keycloak alanında ayrı istemci ve ayrı dönüş adresi kullanır', () => {
  assert.ok(first && second)
  assert.notEqual(first.clientId, second.clientId)
  assert.notDeepEqual(first.redirectUris, second.redirectUris)
  for (const client of [first, second]) {
    assert.equal(client.publicClient, true)
    assert.equal(client.directAccessGrantsEnabled, false)
    assert.equal(client.implicitFlowEnabled, false)
    assert.equal(client.attributes['pkce.code.challenge.method'], 'S256')
    assert.equal(client.attributes['post.logout.redirect.uris'], client.redirectUris[0])
  }
})

test('ID-12-A İkinci uygulama ortak oturumu kullanır ve parola istemez', async () => {
  const kc = new LocalRealm()
  const one = openApp(kc, first)
  assert.equal(await one.page.open(), null)
  assert.equal(kc.passwordPrompts, 1)
  assert.deepEqual(await one.page.open(), {app: first.clientId})

  const two = openApp(kc, second)
  assert.deepEqual(await two.page.open(), {app: second.clientId})
  assert.equal(kc.passwordPrompts, 1)
  assert.equal(two.adapter.inits[0].onLoad, 'check-sso')
  assert.equal(two.adapter.inits[0].redirectUri, second.redirectUris[0])
  assert.deepEqual(two.auth.identity, one.auth.identity)
  assert.deepEqual(two.auth.state, {status: 'authenticated', authenticated: true})
  assert.equal(JSON.stringify(two.auth.state).includes('gecici-parola'), false)
})

test('ID-12-B Ortak oturum bitince ikinci uygulama yeniden doğrulama ister', async () => {
  const kc = new LocalRealm()
  const one = openApp(kc, first)
  await one.page.open()
  const two = openApp(kc, second)
  assert.deepEqual(await two.page.open(), {app: second.clientId})
  assert.equal(kc.passwordPrompts, 1)

  await one.auth.logout()

  // The app that is still open loses its content and must sign in again.
  await assert.rejects(two.auth.authorize(), {message: 'Yeniden giriş gerekli'})
  assert.equal(two.page.content, null)
  assert.equal(two.auth.state.status, 'expired')

  // Reopening the second app finds no shared session and does not let the user in silently.
  const reopened = openApp(kc, second)
  assert.equal(await reopened.page.open(), null)
  assert.equal(reopened.adapter.inits[0].onLoad, 'check-sso')
  assert.equal(kc.passwordPrompts, 2)

  await two.page.open()
  assert.equal(kc.passwordPrompts, 3)
})

test('Ortak oturum ayarı ve sessiz denetim adresi doğrulanır', () => {
  const adapter = {init: async () => false}
  assert.throws(() => new Idpass(adapter, {returnTo: 'http://localhost:5174/', sharedSession: 'yes'}))
  assert.throws(() => new Idpass(adapter, {returnTo: 'http://localhost:5174/', sharedSession: true, silentCheckUri: 'http://localhost:5173/silent.html'}))
  assert.throws(() => new Idpass(adapter, {returnTo: 'http://localhost:5174/', silentCheckUri: 'http://localhost:5174/silent.html'}))
})

test('Sessiz denetim adresi Keycloak başlatmasına geçer', async () => {
  const calls = []
  const auth = new Idpass({init: async config => { calls.push(config); return false }},
    {returnTo: 'http://localhost:5174/', sharedSession: true, silentCheckUri: 'http://localhost:5174/silent-check-sso.html'})
  await auth.start()
  assert.equal(calls[0].onLoad, 'check-sso')
  assert.equal(calls[0].silentCheckSsoRedirectUri, 'http://localhost:5174/silent-check-sso.html')
  assert.equal(calls[0].pkceMethod, 'S256')
})
