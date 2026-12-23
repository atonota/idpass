import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, LoginTimings} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const client = realm.clients[0]
const returnTo = client.redirectUris[0]
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`

// Virtual clock. Time moves only when the local Keycloak below answers.
class Clock {
  #time = 1_700_000_000_000
  #timers = new Map()
  #seq = 0
  now = () => this.#time
  setTimeout = (fn, ms) => { const id = ++this.#seq; this.#timers.set(id, {at: this.#time + ms, fn}); return id }
  clearTimeout = id => { this.#timers.delete(id) }
  // Runs each due timer at its own moment, then stops at the end of the step.
  tick(ms) {
    const end = this.#time + ms
    for (const [id, timer] of [...this.#timers].sort((a, b) => a[1].at - b[1].at)) {
      if (timer.at > end || !this.#timers.has(id)) continue
      this.#time = timer.at
      this.#timers.delete(id)
      timer.fn()
    }
    this.#time = end
  }
}

// Local stand-in for Keycloak under load. No request leaves this process.
// Each answer takes the given time. A slow answer arrives only after the app gave up.
function localAdapter(clock, subject, {delay, outcome = 'success'}) {
  const adapter = {
    authServerUrl: origin, realm: realm.realm, clientId: client.clientId, authenticated: false,
    init: async () => false,
    login: options => {
      assert.equal(options.redirectUri, returnTo)
      assert.equal(options.password, undefined)
      clock.tick(delay)
      if (outcome === 'denied') return Promise.reject({error: 'access_denied'})
      if (outcome === 'slow') return new Promise(resolve => { adapter.answer = () => { grant(); resolve() } })
      grant()
      return Promise.resolve()
    },
  }
  function grant() {
    adapter.authenticated = true
    adapter.token = 'raw-token-' + subject
    adapter.tokenParsed = {sub: subject, iss: issuer, azp: client.clientId,
      exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
  }
  return adapter
}

const adapters = new WeakMap()
const slowAdapter = app => adapters.get(app)

async function signIn(clock, timings, subject, answer) {
  const adapter = localAdapter(clock, subject, answer)
  const app = new Idpass(adapter, {returnTo, clock, timings, loginTimeout: 2000})
  adapters.set(app, adapter)
  const result = await app.login().then(state => state.status, error => error.message)
  return {app, result}
}

test('id-35.test.mjs#bir: yüz girişin doksan beşi hedef sürede tamamlanır', async () => {
  const clock = new Clock()
  const timings = new LoginTimings({target: 500})
  const results = []
  for (let i = 0; i < 100; i++) {
    const slow = i % 20 === 19
    const {app, result} = await signIn(clock, timings, 'user-' + i, slow ? {delay: 5000, outcome: 'slow'} : {delay: 120 + (i % 7) * 40})
    results.push(result)
    app.close()
  }
  assert.equal(results.filter(status => status === 'authenticated').length, 95)
  const report = timings.report()
  assert.equal(report.total, 100)
  assert.equal(report.success, 95)
  assert.equal(report.withinTarget, 95)
  assert.equal(report.targetRate, 0.95)
  assert.equal(report.target, 500)
  assert.ok(report.slowestSuccess <= 500)
  // Only outcome and duration are kept. No account, token or address enters the report.
  assert.doesNotMatch(JSON.stringify(report), /user-|raw-token|localhost/)
})

test('id-35.test.mjs#iki: beş yavaş yanıt zaman aşımı olarak kalır', async () => {
  const clock = new Clock()
  const timings = new LoginTimings({target: 500})
  for (let i = 0; i < 95; i++) (await signIn(clock, timings, 'user-' + i, {delay: 150})).app.close()
  const slow = []
  for (let i = 0; i < 5; i++) slow.push(await signIn(clock, timings, 'slow-' + i, {delay: 5000, outcome: 'slow'}))
  for (const {app, result} of slow) {
    assert.equal(result, 'Kimlik işlemi tamamlanamadı')
    assert.equal(app.state.status, 'error')
    assert.equal(app.state.authenticated, false)
    assert.equal(app.identity, null)
    assert.match(app.notice, /yanıt vermiyor/)
  }
  // The slow answers arrive after the limit. They still open no session.
  for (const {app} of slow) slowAdapter(app).answer()
  await new Promise(resolve => setImmediate(resolve))
  for (const {app} of slow) {
    assert.equal(slowAdapter(app).authenticated, false)
    assert.equal(app.state.authenticated, false)
    assert.equal(app.identity, null)
  }
  const denied = await signIn(clock, timings, 'denied-0', {delay: 80, outcome: 'denied'})
  assert.equal(denied.app.state.authenticated, false)

  const report = timings.report()
  assert.equal(report.total, 101)
  assert.equal(report.success, 95)
  assert.equal(report.timeout, 5)
  assert.equal(report.failure, 1)
  assert.equal(report.withinTarget, 95)
  const timeouts = timings.entries.filter(entry => entry.outcome === 'timeout')
  assert.equal(timeouts.length, 5)
  assert.ok(timeouts.every(entry => entry.ms === 2000))
})

test('id-35.test.mjs#dönüş: yönlendirmeden dönüş süresi ölçülür', async () => {
  const clock = new Clock()
  const timings = new LoginTimings({target: 500})
  const store = new Map()
  const storage = {getItem: key => store.get(key) ?? null, setItem: (key, value) => store.set(key, String(value)), removeItem: key => store.delete(key)}
  // keycloak-js leaves the page on login. The promise never settles.
  const leaving = {authServerUrl: origin, realm: realm.realm, clientId: client.clientId, authenticated: false,
    init: async () => false, login: () => new Promise(() => {})}
  const before = new Idpass(leaving, {returnTo, clock, timings, storage})
  before.login().catch(() => {})
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(store.size, 1)
  assert.deepEqual([...store.values()].map(Number), [clock.now()])

  clock.tick(300)
  const back = {authServerUrl: origin, realm: realm.realm, clientId: client.clientId, authenticated: true,
    token: 'raw-token-back', tokenParsed: {sub: 'back', iss: issuer, azp: client.clientId,
      exp: Math.floor(Date.now() / 1000) + 300, email_verified: true},
    init: async () => true}
  const after = new Idpass(back, {returnTo, clock, timings, storage, loginTimeout: 2000})
  assert.equal((await after.start()).status, 'authenticated')
  assert.equal(store.size, 0)
  assert.deepEqual(timings.entries, [{outcome: 'success', ms: 300}])

  // A return later than the limit is a timeout, never a success.
  const slow = new Idpass({...leaving}, {returnTo, clock, timings, storage})
  slow.login().catch(() => {})
  await new Promise(resolve => setImmediate(resolve))
  clock.tick(9000)
  const late = new Idpass({...back, tokenParsed: {...back.tokenParsed, exp: Math.floor(Date.now() / 1000) + 300}},
    {returnTo, clock, timings, storage, loginTimeout: 2000})
  assert.equal((await late.start()).authenticated, false)
  assert.deepEqual(timings.entries.at(-1), {outcome: 'timeout', ms: 9000})
  assert.equal(timings.report().success, 1)
})

test('Süresi dolan giriş bitmeden aynı istemciyi yeniden kullanma', async () => {
  const clock = new Clock(), work = Promise.withResolvers()
  const adapter = {init: async () => false, login: () => work.promise, clearToken() { this.authenticated = false }}
  const app = new Idpass(adapter, {returnTo, clock, loginTimeout: 2000})
  const first = app.login()
  await new Promise(resolve => setImmediate(resolve))
  clock.tick(3000)
  await assert.rejects(first)
  assert.throws(() => new Idpass(adapter, {returnTo}))
  await assert.rejects(app.login())
  adapter.authenticated = true
  work.resolve()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(adapter.authenticated, false)
  app.close()
})
