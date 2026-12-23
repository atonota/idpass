import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, RefreshRate} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const client = realm.clients.find(entry => entry.clientId === 'idpass-local')
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const returnTo = client.redirectUris[0]

// Each example gets its own trial space: its own clock, adapter and refresh record.
// Nothing is shared between the two examples.
function trialSpace() {
  let time = 1_700_000_000_000
  const clock = {
    now: () => time,
    setTimeout: () => 0,
    clearTimeout: () => {},
    advance(ms) { time += ms },
  }
  // Local stand-in for Keycloak. No request leaves this process.
  // failOn lists the refresh request numbers that Keycloak refuses.
  const adapter = {
    authServerUrl: origin, realm: realm.realm, clientId: client.clientId,
    authenticated: false, refreshes: 0, failOn: new Set(),
    init: async () => {
      adapter.authenticated = true
      adapter.token = 'access-private'
      adapter.refreshToken = 'refresh-private'
      adapter.tokenParsed = {sub: 'user-127', iss: issuer, azp: client.clientId,
        exp: Math.floor(time / 1000) + 300, email_verified: true}
      return true
    },
    login: async () => {},
    clearToken: () => { adapter.token = undefined; adapter.authenticated = false },
    updateToken: async () => {
      adapter.refreshes++
      if (adapter.failOn.has(adapter.refreshes)) throw new Error('invalid_grant refresh-private')
      return true
    },
  }
  const rate = new RefreshRate({}, {now: clock.now})
  const auth = new Idpass(adapter, {returnTo, clock, refreshRate: rate, storage: memoryStorage()})
  return {clock, adapter, rate, auth}
}

function memoryStorage() {
  const data = new Map()
  return {
    getItem: key => data.has(key) ? data.get(key) : null,
    setItem: (key, value) => { data.set(key, String(value)) },
    removeItem: key => { data.delete(key) },
  }
}

test('id-127.test.mjs#bir: on istekte bir hata yüzde on hata oranı verir', async () => {
  const {clock, adapter, rate, auth} = trialSpace()
  assert.equal((await auth.start()).status, 'authenticated')

  // One refresh before the range. It must not enter the rate.
  await auth.refresh()
  clock.advance(60_000)
  const from = clock.now()

  // Ten refresh requests inside the range. Keycloak refuses the tenth one.
  adapter.failOn.add(11)
  for (let i = 0; i < 9; i++) {
    await auth.refresh()
    clock.advance(1_000)
  }
  await assert.rejects(auth.refresh(), {message: 'Yeniden giriş gerekli'})
  clock.advance(1_000)
  const to = clock.now()

  // A refused call after the session ended never reaches Keycloak and is not counted.
  await assert.rejects(auth.refresh())
  assert.equal(adapter.refreshes, 11)

  const report = rate.report({from, to})
  assert.equal(report.total, 10)
  assert.equal(report.success, 9)
  assert.equal(report.failure, 1)
  assert.equal(report.measured, true)
  assert.equal(report.failureRate, 0.1)
  assert.equal(report.successRate, 0.9)
  assert.equal(JSON.stringify(report).includes('private'), false)
  auth.close()
})

test('id-127.test.mjs#iki: isteksiz ölçüm aralığı sahte yüzde yüz başarı göstermez', async () => {
  const {clock, rate, auth} = trialSpace()
  assert.equal((await auth.start()).status, 'authenticated')

  // A successful refresh exists, but outside the measured range.
  await auth.refresh()
  clock.advance(60_000)
  const from = clock.now()
  clock.advance(60_000)
  const to = clock.now()

  const report = rate.report({from, to})
  assert.equal(report.total, 0)
  assert.equal(report.success, 0)
  assert.equal(report.failure, 0)
  assert.equal(report.measured, false)
  assert.equal(report.failureRate, null)
  assert.equal(report.successRate, null)
  assert.notEqual(report.successRate, 1)

  // The same record still shows the earlier refresh in its own range.
  assert.equal(rate.report({from: from - 60_000, to: from}).successRate, 1)
  assert.throws(() => rate.report({from: to, to: from}), {message: 'Geçersiz ölçüm aralığı'})
  auth.close()
})
