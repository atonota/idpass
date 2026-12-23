import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const client = realm.clients[0]
const returnTo = client.redirectUris[0]
const origin = 'http://localhost:8080'

// Each example gets its own trial space: its own clock, page, tab channels and adapters.
// The clock records every timer, so an open timer stays visible after close().
class Clock {
  #time = 1_700_000_000_000
  #timers = new Map()
  #seq = 0
  now = () => this.#time
  setTimeout = (fn, ms) => { const id = ++this.#seq; this.#timers.set(id, {at: this.#time + ms, fn}); return id }
  clearTimeout = id => { this.#timers.delete(id) }
  get open() { return this.#timers.size }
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

class Page {
  visibilityState = 'visible'
  listeners = new Set()
  addEventListener(type, fn) { if (type === 'visibilitychange') this.listeners.add(fn) }
  removeEventListener(type, fn) { if (type === 'visibilitychange') this.listeners.delete(fn) }
}

function trialSpace() {
  const clock = new Clock()
  const page = new Page()
  const channels = []
  const tabs = name => {
    const channel = {name, closed: false, onmessage: null, postMessage() {}, close() { this.closed = true }}
    channels.push(channel)
    return channel
  }
  return {clock, page, channels, tabs}
}

// Local stand-in for Keycloak. No request leaves this process.
// 'slow': the sign-in page never answers. 'busy': Keycloak asks the user to wait 30 seconds.
function localAdapter(mode) {
  return {
    authServerUrl: origin, realm: realm.realm, clientId: client.clientId, authenticated: false,
    init: async () => false,
    login: () => mode === 'slow'
      ? new Promise(() => {})
      : Promise.reject({error: 'temporarily_unavailable', retryAfter: 30}),
    logout: async () => {},
    clearToken() {},
  }
}

test('id-102.test.mjs#bir: on kez açılıp kapanan istemci açık zamanlayıcı bırakmaz', {timeout: 5000}, async () => {
  const {clock, page, channels, tabs} = trialSpace()
  const results = []
  for (let i = 0; i < 10; i++) {
    const mode = i % 2 === 0 ? 'slow' : 'busy'
    const app = new Idpass(localAdapter(mode), {returnTo, clock, document: page, tabs, loginTimeout: 2000})
    const seen = []
    app.subscribe(state => seen.push(state.status))
    const login = app.login().then(state => state.status, error => error.message)
    await new Promise(resolve => setImmediate(resolve))
    // A slow sign-in holds the time limit. A busy server holds the wait timer.
    assert.ok(clock.open > 0, 'deneme zamanlayıcıyı başlatmalı')
    assert.equal(page.listeners.size, 1)
    app.logout().catch(() => {})
    app.close()
    assert.equal(clock.open, 0, 'kapatmadan sonra açık zamanlayıcı kalmamalı')
    assert.equal(page.listeners.size, 0, 'sayfa dinleyicisi kalmamalı')
    assert.equal(app.state.status, 'closed')
    results.push(await login)
    const before = seen.length
    clock.tick(60_000)
    assert.equal(seen.length, before, 'kapalı istemci yeni durum yaymamalı')
  }
  assert.equal(results.length, 10)
  assert.ok(channels.every(channel => channel.closed && channel.onmessage === null))
  assert.equal(clock.open, 0)
})

test('id-102.test.mjs#iki: ikinci kapatma yeni hata üretmez', {timeout: 5000}, async () => {
  const {clock, page, tabs} = trialSpace()
  const adapter = localAdapter('slow')
  const app = new Idpass(adapter, {returnTo, clock, document: page, tabs, loginTimeout: 2000})
  const seen = []
  app.subscribe(state => seen.push(state.status))
  const errors = []
  const onError = error => errors.push(error)
  process.on('unhandledRejection', onError)
  try {
    const login = app.login().then(state => state.status, error => error.message)
    await new Promise(resolve => setImmediate(resolve))
    assert.doesNotThrow(() => app.close())
    const afterFirst = seen.slice()
    assert.doesNotThrow(() => app.close())
    assert.deepEqual(seen, afterFirst, 'ikinci kapatma dinleyicileri yeniden çağırmamalı')
    assert.equal(seen.at(-1), 'closed')
    await login
    clock.tick(60_000)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(clock.open, 0)
    assert.deepEqual(errors, [])
    assert.deepEqual(seen, afterFirst)
    // The adapter is free again: a new client on it does not report an unfinished sign-in.
    const next = new Idpass(adapter, {returnTo, clock, document: page, tabs})
    assert.equal(page.listeners.size, 1)
    next.close()
    next.close()
    assert.equal(page.listeners.size, 0)
  } finally {
    process.off('unhandledRejection', onError)
  }
})
