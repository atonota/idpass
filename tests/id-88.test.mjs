import assert from 'node:assert/strict'
import test from 'node:test'
import {OwnDeletionRequests} from '../deletion-requests.mjs'

const issuer = 'http://localhost:8080/realms/idpass'
const AUDIENCE = 'idpass-account'
const NOW = Date.parse('2026-12-23T10:00:00.000Z')
const WINDOW = 14 * 24 * 60 * 60 * 1000
const AYSE = '11111111-8888-4111-8111-000000000001'
const BORA = '22222222-8888-4222-8222-000000000002'
const REQUESTED = 'idpassDeletionRequestedAt'
const VERIFIED = 'idpassDeletionVerifiedAt'
const CANCEL_BEFORE = 'idpassDeletionCancelBefore'
const DELETION = [REQUESTED, VERIFIED, CANCEL_BEFORE]

// Stands in for the server's per-account lock. One holder per {issuer, subject} at a time.
class TrialLocks {
  #tails = new Map()
  #held = new Set()
  log = []

  isHeld(lockIssuer, subject) { return this.#held.has(`${lockIssuer}\n${subject}`) }

  withAccountLock = async (key, work) => {
    const id = `${key.issuer}\n${key.subject}`
    const before = this.#tails.get(id) ?? Promise.resolve()
    let release
    this.#tails.set(id, new Promise(resolve => { release = resolve }))
    await before
    this.#held.add(id)
    this.log.push(['acquire', key.issuer, key.subject])
    try {
      return await work({signal: new AbortController().signal})
    } finally {
      this.#held.delete(id)
      release()
    }
  }
}

// Stands in for the trusted Keycloak connection of the server. Every trial gets its own accounts.
class TrialProvider {
  issuer = issuer
  users = new Map()
  calls = []
  beforeRead = []
  afterUpdate = null

  constructor(locks) { this.locks = locks }

  read = async ({issuer: at, subject}) => {
    this.calls.push(['read', subject, this.locks.isHeld(at, subject)])
    await this.beforeRead.shift()?.()
    const attributes = this.users.get(subject)
    if (!attributes) return null
    const fields = {}
    for (const name of DELETION) if (Object.hasOwn(attributes, name)) fields[name] = attributes[name]
    return {issuer: at, subject, fields}
  }

  update = async ({issuer: at, subject, set, remove}) => {
    this.calls.push(['update', subject, this.locks.isHeld(at, subject), {...set}, [...remove]])
    const attributes = this.users.get(subject)
    if (!attributes) throw new Error('no such user')
    for (const name of remove) delete attributes[name]
    Object.assign(attributes, set)
    this.afterUpdate?.(attributes)
  }

  writes() { return this.calls.filter(call => call[0] === 'update') }
}

function trial({now = () => NOW} = {}) {
  const locks = new TrialLocks()
  const provider = new TrialProvider(locks)
  provider.users.set(AYSE, {locale: 'tr', idpassDeletionHold: 'legal'})
  provider.users.set(BORA, {locale: 'en'})
  // Stands in for the server's token check. A token is known only when Keycloak signed it.
  const tokens = new Map()
  const verified = []
  const requests = new OwnDeletionRequests({
    verifyAccessToken: async token => {
      verified.push(token)
      if (!tokens.has(token)) throw new Error('bad signature')
      return tokens.get(token)
    },
    provider,
    withAccountLock: locks.withAccountLock,
    audience: AUDIENCE,
    cancelWindowMs: WINDOW,
    now,
  })
  const claims = (sub, more = {}) => ({iss: issuer, aud: [AUDIENCE, 'account'], sub, auth_time: NOW / 1000 - 30, iat: NOW / 1000, ...more})
  tokens.set('ayse', claims(AYSE))
  tokens.set('bora', claims(BORA))
  return {locks, provider, tokens, claims, requests, verified}
}

test('ID-88 A: the user sees one pending request after a fresh sign-in', async () => {
  const {locks, provider, requests} = trial()

  const first = await requests.request({token: 'ayse'})
  assert.deepEqual(first, {
    status: 'pending',
    created: true,
    issuer,
    subject: AYSE,
    requestedAt: '2026-12-23T10:00:00.000Z',
    cancelBefore: '2027-01-06T10:00:00.000Z',
  })
  // Only the named fields changed. The hold and the other attributes are as they were.
  assert.deepEqual(provider.users.get(AYSE), {
    locale: 'tr',
    idpassDeletionHold: 'legal',
    [REQUESTED]: '2026-12-23T10:00:00.000Z',
    [CANCEL_BEFORE]: '2027-01-06T10:00:00.000Z',
  })
  assert.deepEqual(provider.writes().map(call => [call[3], call[4]]), [[
    {[REQUESTED]: '2026-12-23T10:00:00.000Z', [CANCEL_BEFORE]: '2027-01-06T10:00:00.000Z'},
    [VERIFIED],
  ]])
  // Every read and the write ran inside the lock that deletion.mjs takes.
  assert.deepEqual(locks.log, [['acquire', issuer, AYSE]])
  assert.ok(provider.calls.every(call => call[2] === true))
  assert.deepEqual(provider.calls.map(call => call[0]), ['read', 'read', 'update', 'read'])

  // Asking again shows the same request. The deadline does not move and nothing is written.
  const again = await requests.request({token: 'ayse', subject: AYSE})
  assert.deepEqual(again, {...first, created: false})
  assert.equal(provider.writes().length, 1)
})

test('ID-88 B: a user cannot target another account', async () => {
  const {provider, requests, tokens, claims} = trial()
  const before = structuredClone([...provider.users])

  await assert.rejects(requests.request({token: 'bora', subject: AYSE}), /Başka hesap için işlem yapılamaz/)
  // A token of another realm or another application is not accepted either.
  tokens.set('other-realm', claims(AYSE, {iss: 'http://localhost:8080/realms/other'}))
  tokens.set('other-app', claims(AYSE, {aud: 'another-app'}))
  tokens.set('no-subject', claims(undefined))
  for (const token of ['other-realm', 'other-app', 'no-subject', 'forged']) {
    await assert.rejects(requests.request({token, subject: AYSE}), /Oturum doğrulanamadı/)
  }
  await assert.rejects(requests.request({subject: AYSE}), /Geçersiz oturum/)

  assert.deepEqual(provider.calls, [])
  assert.deepEqual([...provider.users], before)

  // Without a named subject the request lands on the token owner only.
  const own = await requests.request({token: 'bora'})
  assert.equal(own.subject, BORA)
  assert.equal(Object.hasOwn(provider.users.get(AYSE), REQUESTED), false)
})

test('ID-88: only auth_time proves a fresh sign-in', async () => {
  const {provider, requests, tokens, claims} = trial()
  // A refreshed token is new by iat, but the sign-in is old.
  tokens.set('refreshed', claims(AYSE, {auth_time: NOW / 1000 - 301, iat: NOW / 1000}))
  tokens.set('no-auth-time', claims(AYSE, {auth_time: undefined}))
  tokens.set('text-auth-time', claims(AYSE, {auth_time: String(NOW / 1000)}))
  tokens.set('future', claims(AYSE, {auth_time: NOW / 1000 + 61}))
  for (const token of ['refreshed', 'no-auth-time', 'text-auth-time', 'future']) {
    await assert.rejects(requests.request({token}), /Yeniden giriş gerekli/)
  }
  assert.deepEqual(provider.calls, [])

  tokens.set('edge', claims(AYSE, {auth_time: NOW / 1000 - 300, iat: NOW / 1000 - 300}))
  assert.equal((await requests.request({token: 'edge'})).created, true)
})

test('ID-88: a new request never approves the final deletion', async () => {
  const {provider, requests} = trial()
  // Left over from an earlier, cancelled request. It must not count for the new one.
  provider.users.get(AYSE)[VERIFIED] = '2027-06-01T00:00:00.000Z'
  provider.users.get(AYSE)[CANCEL_BEFORE] = '2026-01-01T00:00:00.000Z'

  await requests.request({token: 'ayse'})

  const saved = provider.users.get(AYSE)
  assert.equal(Object.hasOwn(saved, VERIFIED), false)
  assert.equal(saved[CANCEL_BEFORE], '2027-01-06T10:00:00.000Z')
  assert.equal(saved.idpassDeletionHold, 'legal')
  assert.ok(provider.writes().every(call => !Object.hasOwn(call[3], VERIFIED)))
})

test('ID-88: a missing account is not created and a changed or unsaved record stops the request', async () => {
  const gone = trial()
  gone.provider.users.delete(AYSE)
  await assert.rejects(gone.requests.request({token: 'ayse'}), /Kullanıcı bulunamadı/)
  assert.equal(gone.provider.users.has(AYSE), false)
  assert.deepEqual(gone.provider.writes(), [])

  // The record changes between the first read and the last check.
  const moved = trial()
  moved.provider.beforeRead = [null, () => { moved.provider.users.get(AYSE)[REQUESTED] = '2026-12-01T00:00:00.000Z' }]
  await assert.rejects(moved.requests.request({token: 'ayse'}), /Hesap verisi değişti/)
  assert.deepEqual(moved.provider.writes(), [])

  // The provider answers, but the saved record is not the one that was asked for.
  const lost = trial()
  lost.provider.afterUpdate = attributes => { attributes[VERIFIED] = '2026-12-23T10:00:00.000Z' }
  await assert.rejects(lost.requests.request({token: 'ayse'}), /Silme talebi kaydedilemedi/)

  const broken = trial()
  broken.provider.users.get(AYSE)[REQUESTED] = '2026-02-30T10:00:00.000Z'
  await assert.rejects(broken.requests.request({token: 'ayse'}), /Geçersiz hesap verisi/)
  assert.deepEqual(broken.provider.writes(), [])
})

test('ID-88: no lock, no request', async () => {
  const {provider, locks} = trial()
  const base = {verifyAccessToken: async () => ({}), provider, audience: AUDIENCE, cancelWindowMs: WINDOW}
  assert.throws(() => new OwnDeletionRequests(base), /Hesap kilidi zorunludur/)
  assert.throws(() => new OwnDeletionRequests({...base, withAccountLock: locks.withAccountLock, cancelWindowMs: 0}), /Geçersiz iptal süresi/)
  assert.throws(() => new OwnDeletionRequests({...base, withAccountLock: locks.withAccountLock, provider: {issuer, read: provider.read}}), /Geçersiz hesap bağlantısı/)

  // A lock that never runs the work proves nothing.
  const idle = trial()
  const skipped = new OwnDeletionRequests({
    verifyAccessToken: async () => idle.claims(AYSE),
    provider: idle.provider,
    withAccountLock: async () => {},
    audience: AUDIENCE,
    cancelWindowMs: WINDOW,
    now: () => NOW,
  })
  await assert.rejects(skipped.request({token: 'ayse'}), /Hesap kilidi alınamadı/)

  // A lock that was lost stops the next call to Keycloak.
  const lostLock = new OwnDeletionRequests({
    verifyAccessToken: async () => idle.claims(AYSE),
    provider: idle.provider,
    withAccountLock: async (key, work) => work({signal: AbortSignal.abort()}),
    audience: AUDIENCE,
    cancelWindowMs: WINDOW,
    now: () => NOW,
  })
  await assert.rejects(lostLock.request({token: 'ayse'}), /Hesap kilidi geçerli değil/)
  assert.deepEqual(idle.provider.calls, [])
})

test('Talep durumu yeni talep açmadan okunur', async () => {
  const {provider, requests} = trial()
  const caller = {token: 'ayse'}
  assert.deepEqual(await requests.status(caller), {status: 'none'})
  assert.equal(provider.writes().length, 0)
  const saved = await requests.request(caller)
  assert.deepEqual(await requests.status(caller), {...saved, created: false})
  assert.equal(provider.writes().length, 1)
})

test('Kilit beklerken doğrulama eskirse talep açılmaz', async () => {
  let time = NOW
  const {provider, requests} = trial({now: () => time})
  const read = provider.read.bind(provider)
  provider.read = args => { time += 300_000; return read(args) }
  await assert.rejects(requests.request({token: 'ayse'}), /Yeniden giriş/)
  assert.equal(provider.writes().length, 0)
})

test('Sağlayıcı hatası hesap bilgisini açığa çıkarmaz', async () => {
  for (const operation of ['read', 'update']) {
    const {provider, requests} = trial()
    provider[operation] = async () => { throw new Error('private-value') }
    await assert.rejects(requests.request({token: 'ayse'}), {message: 'Kimlik sağlayıcı yanıt vermedi'})
  }
})
