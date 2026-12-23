import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, LoginLimit} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
// Application A and application B are two clients of the same realm.
const [clientA, clientB] = ['idpass-local', 'idpass-portal'].map(id => realm.clients.find(client => client.clientId === id))
const LIMIT = {max: 3, windowSeconds: 60}

// Each example gets its own trial space: its own clock and its own shared browser storage.
// Nothing is shared between the two examples.
function trialSpace() {
  let time = 1_700_000_000_000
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

// Local stand-in for Keycloak. No request leaves this process.
// 'cancel' answers like a person who closed the sign-in page.
function localAdapter(client, outcome) {
  const adapter = {
    authServerUrl: origin, realm: realm.realm, clientId: client.clientId, authenticated: false, calls: 0,
    init: async () => false,
    login: async options => {
      adapter.calls++
      assert.equal(options.redirectUri, client.redirectUris[0])
      assert.equal(options.password, undefined)
      if (outcome === 'cancel') throw {error: 'access_denied'}
      adapter.authenticated = true
      adapter.token = 'raw-token-' + client.clientId
      adapter.tokenParsed = {sub: 'user-' + client.clientId, iss: issuer, azp: client.clientId,
        exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
    },
  }
  return adapter
}

// Every attempt is a fresh page of the application, as after a redirect.
async function attempt(space, client, outcome) {
  const adapter = localAdapter(client, outcome)
  const app = new Idpass(adapter, {returnTo: client.redirectUris[0], clock: space.clock, storage: space.storage, loginLimit: LIMIT})
  const result = await app.login().then(state => ({state}), error => ({error}))
  return {app, adapter, ...result}
}

async function fillQuota(space, client) {
  for (let i = 0; i < LIMIT.max; i++) {
    const {app, adapter, error} = await attempt(space, client, 'cancel')
    assert.equal(adapter.calls, 1)
    assert.equal(error.message, 'Giriş iptal edildi')
    app.close()
  }
}

test('id-125.test.mjs#bir: A kotası dolu ve B boş iken B uygulamasının girişi sürer', async () => {
  const space = trialSpace()
  await fillQuota(space, clientA)

  const b = await attempt(space, clientB, 'success')
  assert.equal(b.error, undefined)
  assert.equal(b.adapter.calls, 1)
  assert.equal(b.state.status, 'authenticated')
  assert.equal(b.app.state.authenticated, true)
  b.app.close()

  // Each application has its own counter. B used one start, A is still full.
  const limit = new LoginLimit(LIMIT, {storage: space.storage, now: space.clock.now})
  assert.deepEqual(limit.status(LoginLimit.keyFor(localAdapter(clientB))), {allowed: true, remaining: LIMIT.max - 1})
  assert.equal(limit.status(LoginLimit.keyFor(localAdapter(clientA))).allowed, false)
  // The counter keeps only times. No account, token or password is stored.
  assert.doesNotMatch(JSON.stringify([...space.data]), /user-|raw-token|password/)
})

test('id-125.test.mjs#iki: A için yeni istek sınırın ötesine geçemez ve bekleme süresini alır', async () => {
  const space = trialSpace()
  space.clock.tick(10_000)
  await fillQuota(space, clientA)

  const over = await attempt(space, clientA, 'success')
  // Keycloak is not called. The client gets the wait in the rejection and in the state.
  assert.equal(over.adapter.calls, 0)
  assert.equal(over.error.message, 'Yeniden denemeden önce bekleyin')
  assert.equal(over.error.retryAfter, LIMIT.windowSeconds)
  assert.equal(over.app.state.status, 'throttled')
  assert.equal(over.app.state.retryAfter, LIMIT.windowSeconds)
  assert.equal(over.app.state.retryAt, space.clock.now() + LIMIT.windowSeconds * 1000)
  assert.equal(over.app.state.authenticated, false)
  assert.match(over.app.state.message, /60 saniye bekleyin/)

  // A second press on the same page waits too and still does not reach Keycloak.
  await assert.rejects(over.app.login(), /Yeniden denemeden önce bekleyin/)
  assert.equal(over.adapter.calls, 0)
  over.app.close()

  // Another fresh page of A is still blocked. The wait shrinks with time.
  space.clock.tick(20_000)
  const later = await attempt(space, clientA, 'success')
  assert.equal(later.adapter.calls, 0)
  assert.equal(later.error.retryAfter, LIMIT.windowSeconds - 20)
  later.app.close()

  // After the window the oldest start leaves the count and A may sign in again.
  space.clock.tick(40_000)
  const open = await attempt(space, clientA, 'success')
  assert.equal(open.adapter.calls, 1)
  assert.equal(open.state.status, 'authenticated')
  open.app.close()
})

test('Aynı sayfada yapılan yeni deneme kalan süreyi bildirir', async () => {
  const space = trialSpace()
  await fillQuota(space, clientA)
  const {app} = await attempt(space, clientA, 'success')
  space.clock.tick(20_000)
  await assert.rejects(app.login(), {retryAfter: 40})
  app.close()
})

test('Depolama alanı dolarsa sayaç son denemeleri korur', () => {
  const space = trialSpace()
  const limit = new LoginLimit(LIMIT, {storage: space.storage, now: space.clock.now})
  const key = LoginLimit.keyFor(localAdapter(clientA))
  limit.take(key)
  space.storage.setItem = () => { throw new Error('Alan dolu') }
  limit.take(key)
  limit.take(key)
  assert.equal(limit.take(key).allowed, false)
})
