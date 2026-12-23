import assert from 'node:assert/strict'
import test from 'node:test'
import {OwnDeletionRequests} from '../deletion-requests.mjs'

const issuer = 'http://localhost:8080/realms/idpass'
const AUDIENCE = 'idpass-account'
const NOW = Date.parse('2026-12-23T10:00:00.000Z')
const AYSE = '11111111-8989-4111-8111-000000000001'
const BORA = '22222222-8989-4222-8222-000000000002'
const REQUESTED = 'idpassDeletionRequestedAt'
const VERIFIED = 'idpassDeletionVerifiedAt'
const CANCEL_BEFORE = 'idpassDeletionCancelBefore'
const DELETION = [REQUESTED, VERIFIED, CANCEL_BEFORE]

// Stands in for the server's per-account lock and its trusted Keycloak connection.
// Every trial gets its own accounts.
function trial({now = () => NOW} = {}) {
  const held = new Set()
  const users = new Map()
  const calls = []
  const hooks = {beforeRead: [], afterUpdate: null}
  const withAccountLock = async (key, work) => {
    const id = `${key.issuer}\n${key.subject}`
    assert.equal(held.has(id), false)
    held.add(id)
    try {
      return await work({signal: new AbortController().signal})
    } finally {
      held.delete(id)
    }
  }
  const provider = {
    issuer,
    read: async ({issuer: at, subject}) => {
      calls.push(['read', subject, held.has(`${at}\n${subject}`)])
      await hooks.beforeRead.shift()?.()
      const attributes = users.get(subject)
      if (!attributes) return null
      const fields = {}
      for (const name of DELETION) if (Object.hasOwn(attributes, name)) fields[name] = attributes[name]
      return {issuer: at, subject, fields}
    },
    update: async ({issuer: at, subject, set, remove}) => {
      calls.push(['update', subject, held.has(`${at}\n${subject}`), {...set}, [...remove]])
      const attributes = users.get(subject)
      if (!attributes) throw new Error('no such user')
      for (const name of remove) delete attributes[name]
      Object.assign(attributes, set)
      hooks.afterUpdate?.(attributes)
    },
  }
  // An old sign-in is enough to cancel. Taking a request back must stay easy.
  const claims = sub => ({iss: issuer, aud: AUDIENCE, sub, auth_time: NOW / 1000 - 86_400})
  const tokens = new Map([['ayse', claims(AYSE)], ['bora', claims(BORA)]])
  const requests = new OwnDeletionRequests({
    verifyAccessToken: async token => {
      if (!tokens.has(token)) throw new Error('bad signature')
      return tokens.get(token)
    },
    provider,
    withAccountLock,
    audience: AUDIENCE,
    cancelWindowMs: 60_000,
    now,
  })
  const pending = (subject, more = {}) => users.set(subject, {
    locale: 'tr',
    idpassDeletionHold: 'legal',
    [REQUESTED]: '2026-12-20T10:00:00.000Z',
    [CANCEL_BEFORE]: '2026-12-23T10:00:00.001Z',
    ...more,
  })
  const writes = () => calls.filter(call => call[0] === 'update')
  return {users, calls, hooks, requests, pending, writes}
}

test('ID-89 A: a timely cancel is confirmed', async () => {
  const {users, calls, requests, pending, writes} = trial()
  // Approved already, one millisecond before the deadline.
  pending(AYSE, {[VERIFIED]: '2026-12-21T10:00:00.000Z'})

  assert.deepEqual(await requests.cancel({token: 'ayse', subject: AYSE}), {status: 'cancelled', issuer, subject: AYSE})

  // The request fields are gone. The hold and the other attributes are as they were.
  assert.deepEqual(users.get(AYSE), {locale: 'tr', idpassDeletionHold: 'legal'})
  assert.deepEqual(writes().map(call => [call[3], call[4]]), [[{}, DELETION]])
  assert.deepEqual(calls.map(call => call[0]), ['read', 'read', 'update', 'read'])
  assert.ok(calls.every(call => call[2] === true))

  // A second cancel finds nothing to take back and writes nothing.
  assert.deepEqual(await requests.cancel({token: 'ayse'}), {status: 'kept', reason: 'not-requested', issuer, subject: AYSE})
  assert.equal(writes().length, 1)
})

test('ID-89 B: a completed deletion stays deleted', async () => {
  const {users, requests, writes} = trial()
  // The deletion job already removed the account. The token of the user is still valid.

  assert.deepEqual(await requests.cancel({token: 'ayse'}), {status: 'gone', issuer, subject: AYSE})

  assert.equal(users.has(AYSE), false)
  assert.deepEqual(writes(), [])

  // The account disappears while the cancel waits for its last check.
  const racing = trial()
  racing.pending(AYSE)
  racing.hooks.beforeRead = [null, () => { racing.users.delete(AYSE) }]
  await assert.rejects(racing.requests.cancel({token: 'ayse'}), /Hesap verisi değişti/)
  assert.equal(racing.users.has(AYSE), false)
  assert.deepEqual(racing.writes(), [])
})

test('ID-89: a cancel at or after the deadline changes nothing', async () => {
  for (const more of [
    {[CANCEL_BEFORE]: '2026-12-23T10:00:00.000Z'},
    {[CANCEL_BEFORE]: '2026-12-22T10:00:00.000Z', [VERIFIED]: '2026-12-21T10:00:00.000Z'},
    // A request without a deadline cannot prove that it is still in time.
    {[CANCEL_BEFORE]: undefined},
  ]) {
    const {users, requests, pending, writes} = trial()
    pending(AYSE, more)
    const before = structuredClone(users.get(AYSE))

    assert.deepEqual(await requests.cancel({token: 'ayse'}), {status: 'kept', reason: 'too-late', issuer, subject: AYSE})

    assert.deepEqual(users.get(AYSE), before)
    assert.deepEqual(writes(), [])
  }
})

test('ID-89: a user cannot cancel the request of another account', async () => {
  const {users, calls, requests, pending} = trial()
  pending(AYSE)
  users.set(BORA, {locale: 'en'})
  const before = structuredClone(users.get(AYSE))

  await assert.rejects(requests.cancel({token: 'bora', subject: AYSE}), /Başka hesap için işlem yapılamaz/)
  await assert.rejects(requests.cancel({token: 'forged', subject: AYSE}), /Oturum doğrulanamadı/)
  assert.deepEqual(calls, [])

  // Without a named subject the cancel lands on the token owner only.
  assert.equal((await requests.cancel({token: 'bora'})).reason, 'not-requested')
  assert.deepEqual(users.get(AYSE), before)
})

test('ID-89: a broken record or an unconfirmed write is not reported as cancelled', async () => {
  const broken = trial()
  broken.pending(AYSE, {[CANCEL_BEFORE]: '2026-12-24 10:00:00'})
  await assert.rejects(broken.requests.cancel({token: 'ayse'}), /Geçersiz hesap verisi/)
  assert.deepEqual(broken.writes(), [])

  const kept = trial()
  kept.pending(AYSE)
  kept.hooks.afterUpdate = attributes => { attributes[REQUESTED] = '2026-12-20T10:00:00.000Z' }
  await assert.rejects(kept.requests.cancel({token: 'ayse'}), /Silme talebi iptal edilemedi/)

  const clock = trial({now: () => Number.NaN})
  clock.pending(AYSE)
  await assert.rejects(clock.requests.cancel({token: 'ayse'}), /Geçersiz saat/)
  assert.deepEqual(clock.writes(), [])
})

test('Eski talebin iptali yeni talebi etkilemez', async () => {
  const {requests, pending, writes} = trial()
  pending(AYSE)
  const result = await requests.cancel({token: 'ayse', requestedAt: '2026-12-19T10:00:00.000Z'})
  assert.equal(result.reason, 'request-changed')
  assert.equal(writes().length, 0)
})
