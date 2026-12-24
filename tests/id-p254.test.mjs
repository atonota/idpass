import assert from 'node:assert/strict'
import test from 'node:test'
import {UsageExclusions} from '../cloud/exclusions.mjs'
import {FIRST_DAY_MS, KeycloakRegistrations, RetainedReturns} from '../cloud/retained.mjs'
import {MonthlyUniqueUsers} from '../cloud/unique.mjs'

// IP-B42: the same person signs in at registration, at hour 23 and at hour 24.
// The customer account must show that person once, in the right UTC month.
// The real filter, the real first-day rule and the real monthly counter run together.
// Keycloak and the database are stood in by test doubles. No live service is used.

const REALM_ID = 'realm-idpass'
const AYSE = '11111111-2541-4111-8111-000000000001'
const BORA = '22222222-2541-4222-8222-000000000002'
const HOUR = 3_600_000
// Late on the last day of November. The 24th hour falls on 1 December.
const REGISTERED = Date.parse('2026-11-30T22:30:00.000Z')
const CLIENTS = new Map([['acme-web', 'acme'], ['acme-mobile', 'acme'], ['beta-web', 'beta']])

function memoryStore() {
  const rows = new Set()
  return {
    rows,
    async insertOnce({customer, month, subject}) {
      const key = `${customer}\n${month}\n${subject}`
      const added = !rows.has(key)
      rows.add(key)
      return added
    },
    async total({customer, month}) {
      return [...rows].filter(key => key.startsWith(`${customer}\n${month}\n`)).length
    },
  }
}

function meter({environment = 'production', registered = new Map([[AYSE, REGISTERED], [BORA, REGISTERED]])} = {}) {
  let now = REGISTERED
  const clock = () => now
  // Stands in for the Keycloak 26 Admin REST user read.
  const registrations = new KeycloakRegistrations({
    url: 'http://localhost:8080',
    realm: 'idpass',
    token: async () => 'test-token',
    fetch: async url => {
      const subject = decodeURIComponent(new URL(url).pathname.split('/').pop())
      if (!registered.has(subject)) return new Response(null, {status: 404})
      return Response.json({id: subject, createdTimestamp: registered.get(subject)})
    },
  })
  const retention = new RetainedReturns({realmId: REALM_ID, readRegisteredAt: registrations.registeredAt.bind(registrations), now: clock})
  const store = memoryStore()
  const monthly = new MonthlyUniqueUsers({customerOf: clientId => CLIENTS.get(clientId) ?? null, store, now: clock})
  const filter = new UsageExclusions({environment, realmId: REALM_ID})
  return {
    monthly,
    store,
    async at(time, more = {}) {
      now = time
      const event = {id: `e-${time}-${Math.random()}`, time, type: 'LOGIN', realmId: REALM_ID, clientId: 'acme-web', userId: AYSE, ...more}
      return (await filter.measure(event, {retention, monthly})).status
    },
  }
}

test('ID-P254 A: registration, hour 23 and hour 24 show the returning person once in December', async () => {
  const run = meter()

  assert.equal(await run.at(REGISTERED), 'free')
  assert.equal(await run.at(REGISTERED + 23 * HOUR), 'free')
  assert.equal(await run.monthly.total({customer: 'acme', month: '2026-11'}), 0)

  assert.equal(await run.at(REGISTERED + 24 * HOUR), 'counted')
  // A second sign-in in the same month from another app of the same customer adds nothing.
  assert.equal(await run.at(REGISTERED + 25 * HOUR, {clientId: 'acme-mobile'}), 'already-counted')

  assert.equal(await run.monthly.total({customer: 'acme', month: '2026-12'}), 1)
  assert.equal(await run.monthly.total({customer: 'acme', month: '2026-11'}), 0)
  assert.equal(await run.monthly.total({customer: 'beta', month: '2026-12'}), 0)
  assert.deepEqual([...run.store.rows], ['acme\n2026-12\n' + AYSE])
})

test('ID-P254 B: failed sign-ins, refreshes and trial environments after hour 24 are not counted', async () => {
  const run = meter()
  const later = REGISTERED + 30 * HOUR

  assert.equal(await run.at(later, {type: 'LOGIN_ERROR', error: 'invalid_user_credentials'}), 'excluded')
  assert.equal(await run.at(later, {error: 'invalid_user_credentials'}), 'excluded')
  assert.equal(await run.at(later, {type: 'REFRESH_TOKEN'}), 'excluded')
  assert.equal(await run.at(later, {type: 'CODE_TO_TOKEN'}), 'excluded')
  assert.equal(await run.at(later, {userId: BORA, type: 'LOGIN_ERROR', error: 'invalid_user_credentials'}), 'excluded')
  assert.equal(await run.monthly.total({customer: 'acme', month: '2026-12'}), 0)

  for (const environment of ['test', 'staging', 'development']) {
    const trial = meter({environment})
    assert.equal(await trial.at(later), 'excluded')
    assert.equal(await trial.monthly.total({customer: 'acme', month: '2026-12'}), 0)
  }

  // The same person's real sign-in still counts once after the noise.
  assert.equal(await run.at(later), 'counted')
  assert.equal(await run.monthly.total({customer: 'acme', month: '2026-12'}), 1)
  assert.equal(FIRST_DAY_MS, 24 * HOUR)
})
