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
function trialSpace(sessionStore) {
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
  const auth = new Idpass(adapter, {returnTo, clock, sessionStore, refreshRate: rate, storage: memoryStorage()})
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

test('Geçerli oturum yenilenmediyse sayaç değişmez', async () => {
  const {adapter, auth, rate, clock} = trialSpace()
  await auth.start()
  adapter.updateToken = async () => false
  await auth.refresh()
  assert.equal(rate.report({from: clock.now() - 1, to: clock.now() + 1}).total, 0)
  auth.close()
})

test('Yeni kayıt gelmese bile eski ölçüm silinir', () => {
  let time = 0
  const rate = new RefreshRate({retention: 10}, {now: () => time})
  rate.record('success')
  time = 11
  assert.equal(rate.report({from: 0}).total, 0)
})

test('Ölçüm yazılamazsa başarılı oturum açık kalır', async () => {
  const {rate, auth} = trialSpace()
  await auth.start()
  rate.record = () => { throw new Error('Ölçüm yazılamadı') }
  assert.equal((await auth.refresh()).authenticated, true)
  auth.close()
})

test('Kesinti sonrası yenilenmeyen oturum erişim vermez', async () => {
  const {adapter, auth} = trialSpace()
  await auth.start()
  adapter.updateToken = async () => { throw Object.assign(new Error('Kesinti'), {status: 503}) }
  await assert.rejects(auth.authorize())
  assert.equal(auth.state.authenticated, false)
  adapter.updateToken = async () => false
  await assert.rejects(auth.authorize())
  assert.equal(auth.state.authenticated, false)
  auth.close()
})

test('Kesinti sonrası aynı kullanıcının farklı veya eksik oturum numarası reddedilir', async () => {
  for (const sid of ['ikinci', undefined]) {
    const store = new EventTarget()
    const {adapter, auth} = trialSpace(store)
    const init = adapter.init
    adapter.init = async () => {
      await init()
      adapter.tokenParsed.sid = 'ilk'
      return true
    }
    await auth.start()
    store.dispatchEvent(new Event('down'))
    adapter.updateToken = async () => {
      adapter.tokenParsed.sid = sid
      return true
    }
    await auth.refresh()
    assert.equal(auth.state.status, 'rejected')
    assert.equal(auth.state.authenticated, false)
    auth.close()
  }
})

test('Doğrulama sürerken yeni kesinti olursa eski yanıt erişimi açamaz', async () => {
  const store = new EventTarget()
  const {adapter, auth} = trialSpace(store)
  await auth.start()
  store.dispatchEvent(new Event('down'))
  adapter.updateToken = async () => {
    store.dispatchEvent(new Event('down'))
    return true
  }
  await assert.rejects(auth.refresh())
  assert.equal(auth.state.status, 'unavailable')
  assert.equal(auth.state.authenticated, false)
  auth.close()
})
