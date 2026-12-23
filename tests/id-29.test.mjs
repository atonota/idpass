import {claims} from './provider.mjs'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url)))
const minute = 60

// Stands in for Keycloak and keycloak-js. The test owns the clock.
function keycloak() {
  const server = {now: 0, idle: realm.ssoSessionIdleTimeout, tokenLife: 300}
  server.session = () => {
    const client = {authenticated: false, logins: [], refreshes: 0}
    let lastSeen, tokenExp
    const open = () => { Object.assign(client, claims('user-29')); client.authenticated = true; lastSeen = server.now; tokenExp = server.now + server.tokenLife }
    client.init = async () => { open(); return true }
    client.login = async options => { client.logins.push(options); open() }
    client.clearToken = () => { client.authenticated = false }
    client.updateToken = async minValidity => {
      if (minValidity >= 0 && tokenExp - server.now > minValidity) return false
      client.refreshes++
      if (!client.authenticated || server.now - lastSeen > server.idle) {
        client.onAuthRefreshError?.()
        throw new Error('invalid_grant session-private')
      }
      lastSeen = server.now
      tokenExp = server.now + server.tokenLife
      return true
    }
    return client
  }
  return server
}

const open = async client => {
  const app = new Idpass(client, {returnTo: 'http://localhost:5173/'})
  assert.equal((await app.start()).status, 'authenticated')
  return app
}

test('id-29.test.mjs#bir: etkin oturum altıncı dakikada çalışır', async () => {
  assert.equal(realm.ssoSessionIdleTimeout, 5 * minute)
  assert.equal(realm.ssoSessionMaxLifespan, undefined)
  const server = keycloak()
  const first = await open(server.session())
  const second = await open(server.session())
  server.now = 4 * minute
  await first.authorize()
  server.now = 6 * minute
  assert.deepEqual(await first.authorize(), {status: 'authenticated', authenticated: true})
  assert.equal(second.state.status, 'authenticated')
  first.close(); second.close()
})

test('id-29.test.mjs#iki: boş kalan oturum yeni giriş olmadan yenilenmez', async () => {
  const server = keycloak()
  const client = server.session()
  const app = await open(client)
  server.now = 5 * minute + 1
  await assert.rejects(app.authorize(), {message: 'Yeniden giriş gerekli'})
  assert.deepEqual(app.state, {status: 'expired', authenticated: false, reason: 'session-expired', relogin: true})
  await assert.rejects(app.refresh(), {message: 'Yeniden giriş gerekli'})
  await assert.rejects(app.authorize(), {message: 'Yeniden giriş gerekli'})
  assert.equal(client.refreshes, 1)
  await app.login()
  assert.deepEqual(client.logins, [{redirectUri: 'http://localhost:5173/', prompt: 'login'}])
  assert.equal((await app.authorize()).status, 'authenticated')
  app.close()
})

test('id-29: erişim anahtarının süresi dolsa da etkin oturum yenilenir', async () => {
  const server = keycloak()
  const client = server.session()
  const app = await open(client)
  server.now = 4 * minute
  client.onTokenExpired()
  assert.equal((await app.authorize()).status, 'authenticated')
  app.close()
})
