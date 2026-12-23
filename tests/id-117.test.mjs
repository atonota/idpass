import assert from 'node:assert/strict'
import test from 'node:test'
import {PendingAccountCleanup, KeycloakUserDirectory} from '@atonota/idpass/cleanup'

const HOUR = 3600_000, NOW = Date.UTC(2026, 11, 23, 12)

// Separate in-memory realm for each example. Stands in for the Keycloak Admin API.
function realm(users, {beforeGet} = {}) {
  const store = new Map(users.map(u => [u.id, {...u}]))
  const removed = []
  return {
    store, removed,
    async list({emailVerified, first, max}) {
      return [...store.values()].filter(u => u.emailVerified === emailVerified).slice(first, first + max).map(u => ({...u}))
    },
    async get(id) { beforeGet?.(id, store); const u = store.get(id); return u ? {...u} : null },
    async remove(id) { store.delete(id); removed.push(id) },
  }
}

test('ID-117-A süresi geçen boş kayıt: yalnız geçici hesap temizlenir', async () => {
  const dir = realm([
    {id: 'stale', emailVerified: false, createdTimestamp: NOW - 25 * HOUR},
    {id: 'fresh', emailVerified: false, createdTimestamp: NOW - 1 * HOUR},
    {id: 'member', emailVerified: true, createdTimestamp: NOW - 400 * HOUR},
    {id: 'ldap', emailVerified: false, federationLink: 'ldap-1', createdTimestamp: NOW - 400 * HOUR},
  ])
  const result = await new PendingAccountCleanup(dir, {maxAge: 24 * HOUR, now: () => NOW, pageSize: 2}).run()
  assert.deepEqual(result.removed, ['stale'])
  assert.deepEqual(dir.removed, ['stale'])
  assert.deepEqual([...dir.store.keys()].sort(), ['fresh', 'ldap', 'member'])
})

test('ID-117-B son anda doğrulanmış hesap: doğrulanmış hesap korunur', async () => {
  const dir = realm([{id: 'late', emailVerified: false, createdTimestamp: NOW - 48 * HOUR}], {
    // The person clicks the link after the list was read and before removal.
    beforeGet: (id, store) => { store.get(id).emailVerified = true },
  })
  const result = await new PendingAccountCleanup(dir, {maxAge: 24 * HOUR, now: () => NOW}).run()
  assert.deepEqual(result.removed, [])
  assert.deepEqual(result.kept, ['late'])
  assert.deepEqual(dir.removed, [])
  assert.equal(dir.store.get('late').emailVerified, true)
})

test('Keycloak dizini Admin API adreslerini kullanır ve anahtarı hatada göstermez', async () => {
  const calls = []
  const replies = [
    {status: 200, body: [{id: 'u/1', emailVerified: false, createdTimestamp: NOW - 30 * HOUR}]},
    {status: 200, body: {id: 'u/1', emailVerified: false, createdTimestamp: NOW - 30 * HOUR}},
    {status: 204},
  ]
  const fetch = async (url, init) => {
    calls.push([init.method, url, init.headers.authorization])
    const r = replies.shift()
    return {status: r.status, ok: r.status < 300, json: async () => r.body}
  }
  const directory = new KeycloakUserDirectory({url: 'http://localhost:8080/', realm: 'idpass-local', token: async () => 'secret-token', fetch})
  const result = await new PendingAccountCleanup(directory, {maxAge: 24 * HOUR, now: () => NOW}).run()
  assert.deepEqual(result.removed, ['u/1'])
  const base = 'http://localhost:8080/admin/realms/idpass-local/users'
  assert.deepEqual(calls.map(c => c.slice(0, 2)), [
    ['GET', base + '?emailVerified=false&first=0&max=100&briefRepresentation=true'],
    ['GET', base + '/u%2F1'],
    ['DELETE', base + '/u%2F1'],
  ])
  assert.ok(calls.every(c => c[2] === 'Bearer secret-token'))

  const failing = new KeycloakUserDirectory({url: 'http://localhost:8080', realm: 'idpass-local', token: async () => 'secret-token',
    fetch: async () => ({status: 403, ok: false})})
  await assert.rejects(failing.list({emailVerified: false, first: 0, max: 1}), err => !err.message.includes('secret-token'))
  assert.throws(() => new KeycloakUserDirectory({url: 'http://idp.example.test', realm: 'r', token: async () => 't'}), TypeError)
})

test('Temizleme geçersiz süre ile başlamaz', () => {
  assert.throws(() => new PendingAccountCleanup(realm([]), {maxAge: 0}), TypeError)
  assert.throws(() => new PendingAccountCleanup({}, {maxAge: HOUR}), TypeError)
})
