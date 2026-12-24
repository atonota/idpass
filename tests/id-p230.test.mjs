import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

// IP-B18: the two trial applications use the low trial limit of three sign-in starts a minute.
const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const [first, second] = ['idpass-local', 'idpass-local-second'].map(id => realm.clients.find(client => client.clientId === id))
const LOW = {max: 3, windowSeconds: 60}

// Each example has its own clock and its own browser storage. Nothing is shared between examples.
function trialSpace() {
  let time = 1_800_000_000_000
  const timers = new Map()
  let seq = 0
  const clock = {
    now: () => time,
    setTimeout: (fn, ms) => { const id = ++seq; timers.set(id, {at: time + ms, fn}); return id },
    clearTimeout: id => { timers.delete(id) },
    tick(ms) {
      const end = time + ms
      for (const [id, timer] of [...timers].sort((a, b) => a[1].at - b[1].at)) {
        if (timer.at > end || !timers.has(id)) continue
        time = timer.at
        timers.delete(id)
        timer.fn()
      }
      time = end
    },
  }
  const data = new Map()
  const storage = {
    getItem: key => data.has(key) ? data.get(key) : null,
    setItem: (key, value) => { data.set(key, String(value)) },
    removeItem: key => { data.delete(key) },
  }
  return {clock, storage, data}
}

// Local stand-in for the Keycloak sign-in page. No request leaves this process.
// Known and unknown accounts fail with the same answer, as the realm messages do.
const accounts = new Map([['kayitli@deneme.test', 'Dogru-Parola-1']])
function localKeycloak(client, username, password, now) {
  const adapter = {
    authServerUrl: origin, realm: realm.realm, clientId: client.clientId, authenticated: false, calls: 0,
    init: async () => false,
    login: async options => {
      adapter.calls++
      assert.equal(options.redirectUri, client.redirectUris[0])
      if (accounts.get(username) !== password) throw {error: 'invalid_grant'}
      adapter.authenticated = true
      adapter.token = 'raw-token'
      adapter.tokenParsed = {sub: 'sub-' + client.clientId, iss: issuer, azp: client.clientId,
        exp: Math.floor(now() / 1000) + 300, email_verified: true}
    },
  }
  return adapter
}

// Every attempt is a fresh page of the application, as after a redirect back from Keycloak.
async function attempt(space, client, username, password) {
  const adapter = localKeycloak(client, username, password, space.clock.now)
  const app = new Idpass(adapter, {returnTo: client.redirectUris[0], clock: space.clock, storage: space.storage, loginLimit: LOW})
  const result = await app.login().then(state => ({state}), error => ({error}))
  const state = app.state
  app.close()
  return {adapter, state, ...result}
}

async function fillWithWrongPasswords(space, client, username) {
  for (let i = 0; i < LOW.max; i++) {
    const {adapter, error} = await attempt(space, client, username, 'yanlis-' + i)
    assert.equal(adapter.calls, 1)
    assert.ok(error)
    space.clock.tick(1_000)
  }
}

test('id-p230.test.mjs#bir: bekleme süresi dolunca doğru giriş çalışır ve öteki uygulama durmaz', async () => {
  const space = trialSpace()
  await fillWithWrongPasswords(space, first, 'kayitli@deneme.test')

  // The first application is at the low limit. Even the right password does not reach Keycloak.
  const blocked = await attempt(space, first, 'kayitli@deneme.test', 'Dogru-Parola-1')
  assert.equal(blocked.adapter.calls, 0)
  assert.equal(blocked.error.message, 'Yeniden denemeden önce bekleyin')
  assert.equal(blocked.error.retryAfter, LOW.windowSeconds - 3)
  assert.equal(blocked.state.status, 'throttled')
  assert.equal(blocked.state.authenticated, false)

  // The second application signs in during the wait. One application does not stop the other.
  const other = await attempt(space, second, 'kayitli@deneme.test', 'Dogru-Parola-1')
  assert.equal(other.error, undefined)
  assert.equal(other.adapter.calls, 1)
  assert.equal(other.state.status, 'authenticated')

  // One second before the end the first application still waits.
  space.clock.tick((LOW.windowSeconds - 4) * 1_000)
  const early = await attempt(space, first, 'kayitli@deneme.test', 'Dogru-Parola-1')
  assert.equal(early.adapter.calls, 0)
  assert.equal(early.error.retryAfter, 1)

  // After the wait the right password signs in on the first application.
  space.clock.tick(1_000)
  const open = await attempt(space, first, 'kayitli@deneme.test', 'Dogru-Parola-1')
  assert.equal(open.error, undefined)
  assert.equal(open.adapter.calls, 1)
  assert.equal(open.state.status, 'authenticated')
  assert.equal(open.state.authenticated, true)

  // The counter keeps only times. No account, password or token is stored.
  assert.doesNotMatch(JSON.stringify([...space.data]), /deneme\.test|Parola|yanlis|raw-token|sub-/)
})

test('id-p230.test.mjs#iki: sınırdaki yanıt hesabın var olup olmadığını açıklamaz', async () => {
  const run = async username => {
    const space = trialSpace()
    const failures = []
    for (let i = 0; i < LOW.max; i++) {
      const {error, state} = await attempt(space, second, username, 'yanlis-' + i)
      failures.push({error: error.message, state})
      space.clock.tick(1_000)
    }
    const over = await attempt(space, second, username, 'yanlis-son')
    assert.equal(over.adapter.calls, 0)
    return {failures, over: {error: over.error.message, retryAfter: over.error.retryAfter, state: over.state}}
  }

  const known = await run('kayitli@deneme.test')
  const unknown = await run('kayitsiz@deneme.test')
  assert.deepEqual(unknown, known)
  assert.equal(unknown.over.state.status, 'throttled')
  const text = JSON.stringify(unknown).toLowerCase()
  for (const leak of ['kayitsiz', 'kayitli', 'deneme.test', 'not_found', 'hesap']) {
    assert.equal(text.includes(leak), false, leak)
  }
})
