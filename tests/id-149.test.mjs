import assert from 'node:assert/strict'
import test from 'node:test'
import {FIRST_DAY_MS, KeycloakRegistrations, RetainedReturns, isCountableReturn} from '../cloud/retained.mjs'

const REALM_ID = 'realm-idpass'
const AYSE = '11111111-1491-4111-8111-000000000001'
// Late in the evening in UTC. In Istanbul (UTC+3) this is already the next calendar day.
const REGISTERED = Date.parse('2026-12-01T22:30:00.000Z')
const NOW = Date.parse('2026-12-23T10:00:00.000Z')

// Stands in for the trusted Keycloak read of the registration time.
function trial({registered = new Map([[AYSE, REGISTERED]]), read} = {}) {
  const reads = []
  const returns = new RetainedReturns({
    realmId: REALM_ID,
    readRegisteredAt: read ?? (async ({subject}) => {
      reads.push(subject)
      return registered.has(subject) ? registered.get(subject) : null
    }),
    now: () => NOW,
  })
  return {returns, reads}
}

const login = (time, more = {}) => ({type: 'LOGIN', realmId: REALM_ID, clientId: 'web', userId: AYSE, time, ...more})

test('ID-149 A: a successful return exactly 24 hours after registration counts for that month', async () => {
  const {returns, reads} = trial()
  assert.equal(FIRST_DAY_MS, 86_400_000)

  assert.deepEqual(await returns.evaluate(login(REGISTERED + FIRST_DAY_MS)), {status: 'countable', subject: AYSE, month: '2026-12'})
  assert.deepEqual(reads, [AYSE])
  assert.equal(isCountableReturn({registeredAt: REGISTERED, returnedAt: REGISTERED + FIRST_DAY_MS}), true)
})

test('ID-149 B: a successful return 23 hours 59 minutes after registration stays free', async () => {
  const {returns} = trial()
  const early = REGISTERED + 23 * 3_600_000 + 59 * 60_000

  assert.deepEqual(await returns.evaluate(login(early)), {status: 'free', reason: 'first-day', subject: AYSE})
  // One millisecond before the boundary is still the first day.
  assert.deepEqual(await returns.evaluate(login(REGISTERED + FIRST_DAY_MS - 1)), {status: 'free', reason: 'first-day', subject: AYSE})
  assert.equal(isCountableReturn({registeredAt: REGISTERED, returnedAt: early}), false)
})

test('ID-149: the month comes from UTC, not from a local time zone', async () => {
  const registered = Date.parse('2026-11-30T23:00:00.000Z')
  const {returns} = trial({registered: new Map([[AYSE, registered]])})
  assert.deepEqual(await returns.evaluate(login(registered + FIRST_DAY_MS)), {status: 'countable', subject: AYSE, month: '2026-12'})
})

test('ID-149: a background refresh or a failed sign-in is not a return', async () => {
  const {returns, reads} = trial()
  const later = REGISTERED + 2 * FIRST_DAY_MS
  for (const event of [
    login(later, {type: 'REFRESH_TOKEN'}),
    login(later, {type: 'LOGIN_ERROR', error: 'invalid_user_credentials'}),
    login(later, {error: 'invalid_user_credentials'}),
    login(later, {type: 'CLIENT_LOGIN'}),
  ]) {
    assert.deepEqual(await returns.evaluate(event), {status: 'free', reason: 'not-activity', subject: AYSE})
  }
  assert.deepEqual(reads, [])
})

test('ID-149: the registration time comes from Keycloak, never from the event', async () => {
  const {returns} = trial()
  // The caller claims an old registration. The trusted value still says first day.
  const result = await returns.evaluate(login(REGISTERED + 3_600_000, {registeredAt: 1, createdTimestamp: 1, billable: true}))
  assert.deepEqual(result, {status: 'free', reason: 'first-day', subject: AYSE})
})

test('ID-149: broken input or a broken answer is rejected, never counted', async () => {
  const {returns} = trial()
  const later = REGISTERED + 2 * FIRST_DAY_MS
  await assert.rejects(returns.evaluate(null), /Geçersiz olay/)
  await assert.rejects(returns.evaluate(login(later, {realmId: 'other'})), /Geçersiz olay/)
  await assert.rejects(returns.evaluate(login(later, {userId: '../admin'})), /Geçersiz olay/)
  // A time without a zone would be read as local time.
  await assert.rejects(returns.evaluate(login('2026-12-03 10:00:00')), /Geçersiz olay zamanı/)
  await assert.rejects(returns.evaluate(login(REGISTERED - 1)), /Geçersiz olay zamanı/)
  await assert.rejects(returns.evaluate(login(NOW + 3_600_000)), /Geçersiz olay zamanı/)

  const unknown = trial({registered: new Map()})
  await assert.rejects(unknown.returns.evaluate(login(later)), /Kullanıcı bulunamadı/)

  const broken = trial({read: async () => '2026-12-01T22:30:00.000Z'})
  await assert.rejects(broken.returns.evaluate(login(later)), /Geçersiz kullanıcı yanıtı/)

  const down = trial({read: async () => { throw new Error('timeout') }})
  await assert.rejects(down.returns.evaluate(login(later)), /Kimlik sağlayıcı yanıt vermedi/)

  assert.throws(() => isCountableReturn({registeredAt: REGISTERED, returnedAt: Number.NaN}), /Geçersiz olay zamanı/)
})

test('ID-149: the Keycloak reader returns createdTimestamp of the named user only', async () => {
  const requests = []
  const answers = {
    [AYSE]: () => Response.json({id: AYSE, createdTimestamp: REGISTERED}),
    gone: () => new Response(null, {status: 404}),
    wrong: () => Response.json({id: AYSE, createdTimestamp: REGISTERED}),
    text: () => Response.json({id: 'text', createdTimestamp: '1'}),
    denied: () => new Response(null, {status: 403}),
  }
  const registrations = new KeycloakRegistrations({
    url: 'http://localhost:8080',
    realm: 'idpass',
    token: async () => 'service-token',
    fetch: async (url, init) => {
      requests.push([url, init.method, init.headers.authorization, init.redirect])
      return answers[decodeURIComponent(new URL(url).pathname.split('/').pop())]()
    },
  })

  assert.equal(await registrations.registeredAt({subject: AYSE}), REGISTERED)
  assert.deepEqual(requests[0], [`http://localhost:8080/admin/realms/idpass/users/${AYSE}`, 'GET', 'Bearer service-token', 'error'])
  assert.equal(await registrations.registeredAt({subject: 'gone'}), null)
  await assert.rejects(registrations.registeredAt({subject: 'wrong'}), /Geçersiz kullanıcı yanıtı/)
  await assert.rejects(registrations.registeredAt({subject: 'text'}), /Geçersiz kullanıcı yanıtı/)
  await assert.rejects(registrations.registeredAt({subject: 'denied'}), /Kimlik sağlayıcı izin vermedi/)
  await assert.rejects(registrations.registeredAt({subject: '..'}), /Geçersiz kullanıcı numarası/)

  // The reader plugs straight into RetainedReturns.
  const returns = new RetainedReturns({realmId: REALM_ID, readRegisteredAt: registrations.registeredAt.bind(registrations), now: () => NOW})
  assert.equal((await returns.evaluate(login(REGISTERED + FIRST_DAY_MS))).status, 'countable')
})
