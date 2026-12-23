import {claims} from './provider.mjs'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const messages = lang => Object.fromEntries(read(`theme/login/messages/messages_${lang}.properties`)
  .split('\n').filter(line => line.includes('=') && !line.startsWith('#'))
  .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]))

// Stands in for Keycloak's login form and its per-user brute force detector.
// The realm settings come from keycloak.json. The trial lowers only the threshold to three.
function keycloak(overrides = {}) {
  const policy = {...realm, ...overrides}
  const text = messages(policy.defaultLocale)
  const users = new Map([['a@deneme.test', 'Dogru-Parola-1'], ['b@deneme.test', 'Dogru-Parola-2']])
  const records = new Map()
  const server = {now: 0, sessions: [], shown: []}
  server.submit = (username, password) => {
    const record = records.get(username) ?? {failures: 0, notBefore: 0, last: 0}
    records.set(username, record)
    if (policy.bruteForceProtected && server.now < record.notBefore) {
      server.shown.push(text.accountTemporarilyDisabledMessage)
      return false
    }
    if (users.get(username) === password) {
      record.failures = 0
      server.sessions.push(username)
      return true
    }
    if (server.now - record.last > policy.maxDeltaTimeSeconds) record.failures = 0
    record.failures++
    record.last = server.now
    if (policy.bruteForceProtected && record.failures % policy.failureFactor === 0) {
      const wait = policy.waitIncrementSeconds * (record.failures / policy.failureFactor)
      record.notBefore = server.now + Math.min(wait, policy.maxFailureWaitSeconds)
    }
    server.shown.push(text.invalidUserMessage)
    return false
  }
  // keycloak-js redirects to the form. The person types on the Keycloak page, never in the app.
  server.client = (username, typed) => {
    const client = {authenticated: false}
    client.init = async () => false
    client.login = async () => {
      if (server.submit(username, typed.shift())) {
        Object.assign(client, claims('sub-' + username))
        client.authenticated = true
      }
    }
    return client
  }
  return server
}

const app = client => new Idpass(client, {returnTo: 'http://localhost:5173/'})

test('id-11: Keycloak girişi tanımlı eşiklerle geçici olarak sınırlar', () => {
  assert.equal(realm.bruteForceProtected, true)
  assert.equal(realm.bruteForceStrategy, 'MULTIPLE')
  assert.equal(realm.failureFactor, 5)
  assert.equal(realm.waitIncrementSeconds, 300)
  assert.equal(realm.maxFailureWaitSeconds, 900)
  assert.equal(realm.maxDeltaTimeSeconds, 43200)
  assert.equal(realm.quickLoginCheckMilliSeconds, 1000)
  assert.equal(realm.minimumQuickLoginWaitSeconds, 60)
  // Kapsam dışı: kalıcı hesap kapatma yok.
  assert.equal(realm.permanentLockout, false)
  assert.equal(realm.maxTemporaryLockouts, 0)
  for (const lang of realm.supportedLocales) {
    const text = messages(lang)
    assert.equal(text.accountTemporarilyDisabledMessage, text.invalidUserMessage)
    assert.equal(text.accountPermanentlyDisabledMessage, text.invalidUserMessage)
  }
})

test('id-11.test.mjs#bir: süre sonunda doğru bilgilerle giriş yapılır', async () => {
  const server = keycloak({failureFactor: 3})
  const view = app(server.client('a@deneme.test', ['yanlis-1', 'yanlis-2', 'yanlis-3', 'Dogru-Parola-1', 'Dogru-Parola-1']))
  await view.start()
  for (let i = 0; i < 3; i++) {
    await view.login()
    assert.deepEqual(view.state, {status: 'guest', authenticated: false})
    server.now += 1
  }
  await view.login()
  assert.deepEqual(view.state, {status: 'guest', authenticated: false})
  assert.deepEqual(server.sessions, [])
  const generic = messages('tr').invalidUserMessage
  assert.deepEqual(server.shown, [generic, generic, generic, generic])

  server.now += realm.waitIncrementSeconds
  await view.login()
  assert.deepEqual(view.state, {status: 'authenticated', authenticated: true})
  assert.equal(view.identity.subject, 'sub-a@deneme.test')
  assert.deepEqual(server.sessions, ['a@deneme.test'])
  view.close()
})

test('id-11.test.mjs#iki: bekleme sırasında oturum açılmaz, ikinci hesap etkilenmez', async () => {
  const server = keycloak({failureFactor: 3})
  const locked = app(server.client('a@deneme.test', ['yanlis-1', 'yanlis-2', 'yanlis-3', 'Dogru-Parola-1']))
  const other = app(server.client('b@deneme.test', ['Dogru-Parola-2']))
  await locked.start(); await other.start()
  for (let i = 0; i < 3; i++) { await locked.login(); server.now += 1 }

  server.now += 10
  await locked.login()
  await other.login()
  assert.deepEqual(locked.state, {status: 'guest', authenticated: false})
  assert.equal(locked.identity, null)
  assert.equal(server.shown.at(-1), messages('tr').invalidUserMessage)
  assert.deepEqual(other.state, {status: 'authenticated', authenticated: true})
  assert.equal(other.identity.subject, 'sub-b@deneme.test')
  assert.deepEqual(server.sessions, ['b@deneme.test'])
  locked.close(); other.close()
})
