// ID-P269: the account sign-in starts on server A and ends on server B.
// Both servers keep sessions and waiting sign-ins in one shared store.
// The store below is an isolated stand-in for Redis. It accepts only strings, like a network store,
// so no object can pass from server A to server B in memory.
// This is a simulation. It does not prove a live Redis or two real hosts.
import test from 'node:test'
import assert from 'node:assert/strict'
import {AccountCenter, MemoryBrowserSessions, MemoryEntryTransactions, SharedBrowserSessions, SharedEntryTransactions} from '../account/entry.mjs'

const ISSUER = 'https://id.p269.example/realms/idpass-p269'
const CLIENT = 'idpass-account'
const ORIGIN = 'https://account.p269.example'
const CALLBACK = ORIGIN + '/callback'
const NOW = Date.UTC(2026, 11, 24, 10, 0, 0)

const jwt = payload => [{alg: 'RS256'}, payload].map(part => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.') + '.sig'
const claims = token => JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString())

// Isolated Redis stand-in with SET PX, GET, GETDEL and DEL. Values must be strings.
class IsolatedRedis {
  #items = new Map()
  calls = []
  constructor(time) { this.time = time }
  #live(key) {
    const item = this.#items.get(key)
    if (item && item.expires <= this.time()) { this.#items.delete(key); return undefined }
    return item
  }
  async set(key, value, {PX, XX, KEEPTTL} = {}) {
    if (typeof key !== 'string' || typeof value !== 'string') throw new TypeError('Redis yalnız metin kabul eder')
    const current = this.#live(key)
    if (XX && !current) return null
    if (KEEPTTL) PX = current.expires - this.time()
    if (!Number.isSafeInteger(PX) || PX < 1) throw new TypeError('PX gerekli')
    this.calls.push('SET')
    this.#items.set(key, {value, expires: this.time() + PX})
    return 'OK'
  }
  async get(key) { this.calls.push('GET'); return this.#live(key)?.value ?? null }
  async getDel(key) {
    this.calls.push('GETDEL')
    const item = this.#live(key)
    this.#items.delete(key)
    return item?.value ?? null
  }
  async del(key) { this.calls.push('DEL'); return this.#items.delete(key) ? 1 : 0 }
  keys() { return [...this.#items.keys()] }
  values() { return [...this.#items.values()].map(item => item.value) }
}

// Isolated Keycloak stand-in. It issues one code per state and keeps the nonce of that sign-in.
function keycloak() {
  const codes = new Map()
  let seq = 0
  const idp = {
    exchanges: 0,
    approve(location, subject) {
      const url = new URL(location)
      const code = `code-p269-${++seq}`
      codes.set(code, {subject, nonce: url.searchParams.get('nonce')})
      return CALLBACK + '?' + new URLSearchParams({state: url.searchParams.get('state'), code, iss: ISSUER})
    },
    tokens: {
      exchange: async ({code}) => {
        idp.exchanges++
        const found = codes.get(code)
        codes.delete(code)
        if (!found) throw new Error('invalid_grant')
        const body = {iss: ISSUER, aud: CLIENT, azp: CLIENT, sub: found.subject, exp: Math.floor(NOW / 1000) + 300}
        return {access_token: jwt(body), id_token: jwt({...body, nonce: found.nonce})}
      },
    },
  }
  return idp
}

// One server process. It has its own objects and talks to the others only through redis.
function server(idp, stores) {
  return new AccountCenter({
    issuer: ISSUER, clientId: CLIENT, redirectUri: CALLBACK, tokens: idp.tokens,
    verifyIdToken: async token => ({issuer: ISSUER, subject: claims(token).sub}),
    verifyAccessToken: async token => claims(token),
    now: () => NOW, ...stores,
  })
}

const shared = redis => ({
  sessions: new SharedBrowserSessions({client: redis, now: () => NOW}),
  transactions: new SharedEntryTransactions({client: redis, now: () => NOW}),
})

const get = (center, path, cookie) => center.respond(new Request(path.startsWith('http') ? path : ORIGIN + path, {
  headers: cookie ? {cookie, accept: 'application/json'} : {accept: 'application/json'},
}))
const cookieOf = response => response.headers.get('set-cookie').split(';')[0]

test('ID-P269-A A sunucusunda başlayan giriş B sunucusunda bir kez tamamlanır', async () => {
  const redis = new IsolatedRedis(() => NOW)
  const idp = keycloak()
  const serverA = server(idp, shared(redis))
  const serverB = server(idp, shared(redis))

  const begin = await get(serverA, '/')
  assert.equal(begin.status, 303)
  const cookie = cookieOf(begin)
  const back = idp.approve(begin.headers.get('location'), 'user-p269')

  const done = await get(serverB, back, cookie)
  assert.equal(done.status, 303)
  assert.equal(done.headers.get('location'), ORIGIN + '/security')

  const screen = await get(serverB, '/security', cookie)
  assert.equal(screen.status, 200)
  assert.deepEqual(await screen.json(), {screen: 'security', issuer: ISSUER, subject: 'user-p269'})
  // Server A sees the same signed-in session from the shared store.
  assert.equal((await get(serverA, '/security', cookie)).status, 200)

  // The same return cannot be used a second time, on either server.
  assert.equal((await get(serverB, back, cookie)).status, 403)
  assert.equal((await get(serverA, back, cookie)).status, 403)
  assert.ok(redis.calls.includes('GETDEL'), 'bekleyen giriş tek adımda alınıp silinmeli')
  // The store keeps no cookie value. Cookies are kept only as hashes.
  const stored = redis.values().join('\n') + redis.keys().join('\n')
  assert.ok(!stored.includes(cookie.split('=')[1]))
})

test('ID-P269-B başka tarayıcı aynı dönüşü B sunucusunda kullanamaz', async () => {
  const redis = new IsolatedRedis(() => NOW)
  const idp = keycloak()
  const serverA = server(idp, shared(redis))
  const serverB = server(idp, shared(redis))

  const begin = await get(serverA, '/')
  const owner = cookieOf(begin)
  const back = idp.approve(begin.headers.get('location'), 'user-p269')

  // The other browser has its own session, made on server B.
  const other = cookieOf(await get(serverB, '/'))
  assert.equal((await get(serverB, back, other)).status, 403)
  assert.equal((await get(serverB, '/security', other)).status, 403)
  // A browser with no cookie or a made-up cookie is refused too.
  assert.equal((await get(serverB, back)).status, 403)
  assert.equal((await get(serverB, back, '__Host-idpass-account=' + 'x'.repeat(43))).status, 403)
  assert.equal(idp.exchanges, 0)

  // The other browser's tries did not burn the owner's sign-in.
  assert.equal((await get(serverB, back, owner)).status, 303)
  assert.equal((await get(serverB, '/security', owner)).status, 200)
})

test('ID-P269-C ortak depo olmadan B sunucusu A sunucusunun girişini tanımaz', async () => {
  const idp = keycloak()
  const serverA = server(idp, {sessions: new MemoryBrowserSessions({now: () => NOW}), transactions: new MemoryEntryTransactions({now: () => NOW})})
  const serverB = server(idp, {sessions: new MemoryBrowserSessions({now: () => NOW}), transactions: new MemoryEntryTransactions({now: () => NOW})})
  const begin = await get(serverA, '/')
  const back = idp.approve(begin.headers.get('location'), 'user-p269')
  assert.equal((await get(serverB, back, cookieOf(begin))).status, 403)
})

test('ID-P269-D diğer sunucuda kapanan oturumu geç gelen yanıt açamaz', async () => {
  const now = () => NOW
  const client = new IsolatedRedis(now)
  const a = new SharedBrowserSessions({client, now})
  const b = new SharedBrowserSessions({client, now})
  const {cookie, session} = await a.issue()
  const waiting = await b.resolve(cookie)
  await a.end(session)
  await assert.rejects(b.bind(waiting, {token: 'late', subject: 'test', expires: NOW + 5000}))
  assert.equal(b.access(waiting), null)
  assert.equal(await a.resolve(cookie), null)
})
