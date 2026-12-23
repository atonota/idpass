import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '../headless.mjs'
import {claims} from './provider.mjs'

const returnTo = 'http://localhost:5173/'
const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url)))
const client = realm.clients.find(c => c.clientId === 'idpass-local')

// Stands in for Keycloak. Each test gets its own copy, so the two flows stay isolated.
function keycloak() {
  const opened = []
  const passwordRequests = []
  const adapter = {
    ...claims('user-1'),
    authenticated: false,
    init() { return false },
    login(options) {
      const url = new URL(`${adapter.authServerUrl}/realms/${realm.realm}/protocol/openid-connect/auth`)
      url.searchParams.set('client_id', client.clientId)
      url.searchParams.set('response_type', 'code')
      url.searchParams.set('code_challenge_method', 'S256')
      url.searchParams.set('redirect_uri', options.redirectUri)
      opened.push(url)
    },
    register() {},
    // Token endpoint with grant_type=password. Keycloak refuses it while the client disables direct grants.
    passwordGrant(credentials) {
      passwordRequests.push(credentials)
      if (!client.directAccessGrantsEnabled) throw new Error('unauthorized_client')
      adapter.authenticated = true
    },
    updateToken() {},
    logout() {},
    clearToken() { adapter.authenticated = false },
  }
  return {adapter, opened, passwordRequests}
}

test('ID-75-A tarayıcı üzerinden giriş Keycloak ekranını açar', async () => {
  assert.equal(client.standardFlowEnabled, true)
  const {adapter, opened} = keycloak()
  const app = new Idpass(adapter, {returnTo})
  await app.login()
  assert.equal(opened.length, 1)
  const [url] = opened
  assert.equal(url.origin + url.pathname, 'http://localhost:8080/realms/idpass-local/protocol/openid-connect/auth')
  assert.equal(url.searchParams.get('response_type'), 'code')
  assert.equal(url.searchParams.get('redirect_uri'), returnTo)
  assert.equal(app.state.authenticated, false)
})

test('ID-75-B doğrudan parola isteği istemciye oturum vermez', async () => {
  assert.equal(client.directAccessGrantsEnabled, false)
  const {adapter, opened, passwordRequests} = keycloak()
  const app = new Idpass(adapter, {returnTo})
  await app.start()
  const credentials = {username: 'ayse@example.test', password: 'gizli-parola'}
  await assert.rejects(app.login(credentials), error => !error.message.includes(credentials.password))
  await assert.rejects(app.register(credentials))
  assert.deepEqual(opened, [])
  assert.throws(() => adapter.passwordGrant(credentials), /unauthorized_client/)
  assert.equal(adapter.authenticated, false)
  assert.equal(app.state.authenticated, false)
  assert.equal(app.identity, null)
  assert.equal(app.ticket(), undefined)
  assert.equal(passwordRequests.length, 1)
  assert.ok(!JSON.stringify(app.state).includes(credentials.password))
})
