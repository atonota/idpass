import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const app = realm.clients[0]
const returnTo = app.redirectUris[0]
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`

// Stands in for Keycloak 26 and keycloak-js 26. Each test builds its own isolated instance.
class TestKeycloak {
  authServerUrl = origin
  realm = realm.realm
  clientId = app.clientId
  authenticated = false
  opened = []
  logins = []
  #session = null

  constructor({signedIn}) {
    if (signedIn) this.#session = {sub: 'user-etkin'}
  }

  async init(options) {
    assert.equal(options.redirectUri, returnTo)
    if (!this.#session) return false
    this.authenticated = true
    this.tokenParsed = {iss: issuer, sub: this.#session.sub, azp: this.clientId,
      exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
    return true
  }

  // Same shape as keycloak-js 26 createAccountUrl.
  createAccountUrl(options) {
    return `${issuer}/account?referrer=${encodeURIComponent(this.clientId)}` +
      `&referrer_uri=${encodeURIComponent(options.redirectUri)}`
  }

  // Keycloak's own login flow. The library never sees a password.
  async login(options) {
    assert.equal(options.redirectUri, returnTo)
    assert.equal('password' in options, false)
    this.logins.push(options)
  }

  // Keycloak's account console: shows the account screen only for a live session.
  visit(target) {
    const url = new URL(target)
    if (url.pathname !== `/realms/${this.realm}/account`) return {screen: 'unknown'}
    const client = realm.clients.find(c => c.clientId === url.searchParams.get('referrer'))
    const back = url.searchParams.get('referrer_uri')
    if (!client || !client.redirectUris.includes(back)) return {screen: 'invalid-referrer'}
    if (!this.#session) return {screen: 'login'}
    return {screen: 'account', subject: this.#session.sub, back}
  }
}

function setup(signedIn) {
  const keycloak = new TestKeycloak({signedIn})
  const auth = new Idpass(keycloak, {returnTo, navigate: url => { keycloak.opened.push(keycloak.visit(url)) }})
  return {keycloak, auth}
}

test('ID-56-A etkin kullanıcı Keycloak hesap ekranını açar', async () => {
  const {keycloak, auth} = setup(true)
  await auth.start()
  assert.equal(auth.state.authenticated, true)
  const state = await auth.account()
  assert.equal(state.authenticated, true)
  assert.deepEqual(keycloak.opened, [{screen: 'account', subject: 'user-etkin', back: returnTo}])
  assert.equal(keycloak.logins.length, 0)
})

test('ID-56-B oturumsuz çağrı önce giriş ister', async () => {
  const {keycloak, auth} = setup(false)
  await auth.start()
  assert.equal(auth.state.status, 'guest')
  await auth.account()
  assert.deepEqual(keycloak.opened, [])
  assert.equal(keycloak.logins.length, 1)
  assert.equal(keycloak.logins[0].redirectUri, returnTo)
})

test('Başka adrese giden hesap bağlantısı açılmaz', async () => {
  const {keycloak, auth} = setup(true)
  keycloak.createAccountUrl = () => 'https://evil.example/realms/idpass-local/account?referrer=idpass-local&referrer_uri=' + encodeURIComponent(returnTo)
  await auth.start()
  await assert.rejects(auth.account(), {message: 'Hesap ekranı açılamadı'})
  assert.deepEqual(keycloak.opened, [])
  assert.equal(auth.state.authenticated, true)
})
