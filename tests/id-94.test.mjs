import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {claims} from './provider.mjs'

const returnTo = 'http://localhost:5173/'

// Stands in for Keycloak and keycloak-js 26. Each test gets its own server and clock.
// Like keycloak-js, clearToken() fires onAuthLogout while a token is held.
function keycloak() {
  const server = {now: 0, idle: 300, ended: false}
  const client = {authenticated: false, logins: []}
  let lastSeen = 0
  const open = () => {
    Object.assign(client, claims('user-94'))
    client.token = 'access-private'
    client.authenticated = true
    lastSeen = server.now
    server.ended = false
  }
  client.init = async () => { open(); return true }
  client.login = async options => { client.logins.push(options); open() }
  client.clearToken = () => {
    const held = client.token
    client.token = undefined
    client.authenticated = false
    if (held) client.onAuthLogout?.()
  }
  client.updateToken = async () => {
    if (server.ended || server.now - lastSeen > server.idle) {
      server.ended = true
      client.onAuthRefreshError?.()
      throw new Error('invalid_grant session-private')
    }
    lastSeen = server.now
    return true
  }
  return {server, client}
}

async function signedIn() {
  const {server, client} = keycloak()
  const auth = new Idpass(client, {returnTo})
  const seen = []
  auth.subscribe(state => seen.push(state))
  assert.equal((await auth.start()).status, 'authenticated')
  seen.length = 0
  return {server, client, auth, seen}
}

const ended = {status: 'expired', authenticated: false, reason: 'session-expired', relogin: true}

test('id-94.test.mjs#bir: süresi geçen oturumda istemci yeniden giriş gerektiğini öğrenir', async () => {
  const {server, client, auth, seen} = await signedIn()
  server.now = 301

  await assert.rejects(auth.authorize(), {message: 'Yeniden giriş gerekli'})

  assert.deepEqual(auth.state, ended)
  assert.deepEqual(seen, [ended])
  assert.equal(auth.ticket(), undefined)
  assert.equal(JSON.stringify(seen).includes('private'), false)

  await auth.login()
  assert.deepEqual(client.logins, [{redirectUri: returnTo, prompt: 'login'}])
  assert.deepEqual(auth.state, {status: 'authenticated', authenticated: true})
  auth.close()
})

test('id-94.test.mjs#iki: tekrarlanan bitiş sinyali tek bildirimle sınırlı kalır', async () => {
  const {server, client, auth, seen} = await signedIn()
  server.ended = true

  // Keycloak reports the same end more than once: two timers and the failed refresh.
  client.onAuthRefreshError()
  client.onAuthRefreshError()
  client.onTokenExpired()
  client.clearToken()
  await assert.rejects(auth.refresh(), {message: 'Yeniden giriş gerekli'})
  await assert.rejects(auth.authorize(), {message: 'Yeniden giriş gerekli'})
  client.onAuthLogout()

  assert.deepEqual(seen, [ended])
  assert.deepEqual(auth.state, ended)
  auth.close()
})
