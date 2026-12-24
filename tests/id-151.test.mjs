import assert from 'node:assert/strict'
import test from 'node:test'
import {UsageExclusions} from '../cloud/exclusions.mjs'

const REALM_ID = 'realm-idpass'
const AYSE = '11111111-1511-4111-8111-000000000001'
const TIME = Date.parse('2026-12-20T08:00:00.000Z')

// Keycloak 26 user event representation, as the server receives it from Keycloak.
const event = (type, more = {}) => ({id: `${type}-${Math.random()}`, time: TIME, type, realmId: REALM_ID, clientId: 'acme-web', userId: AYSE, ...more})

test('ID-151 A: a verified sign-in in the live environment gives one candidate', () => {
  const usage = new UsageExclusions({environment: 'production', realmId: REALM_ID})

  assert.deepEqual(usage.classify(event('LOGIN')), {status: 'candidate', candidate: {realmId: REALM_ID, clientId: 'acme-web', userId: AYSE, time: TIME}})
  assert.deepEqual(usage.candidates([event('LOGIN')]), [{realmId: REALM_ID, clientId: 'acme-web', userId: AYSE, time: TIME}])
})

test('ID-151 B: failed sign-ins, attacks, refreshes and trial environments leave the total unchanged', () => {
  const live = new UsageExclusions({environment: 'production', realmId: REALM_ID})
  const attack = Array.from({length: 50}, () => event('LOGIN_ERROR', {error: 'invalid_user_credentials', userId: undefined}))
  const noise = [
    event('LOGIN_ERROR', {error: 'invalid_user_credentials'}),
    // Keycloak brute force detection locks the account and still reports a failed sign-in.
    event('LOGIN_ERROR', {error: 'user_temporarily_disabled'}),
    ...attack,
    event('REFRESH_TOKEN'),
    event('CODE_TO_TOKEN'),
    event('CLIENT_LOGIN', {userId: 'service-account-acme'}),
    // An administrator signed in as the user. The user did not come back.
    event('LOGIN', {details: {impersonator: 'admin', impersonator_id: 'admin-id'}}),
    // A LOGIN that still carries an error is not a success.
    event('LOGIN', {error: 'expired_code'}),
  ]

  assert.deepEqual(live.candidates(noise), [])
  assert.equal(live.candidates([...noise, event('LOGIN')]).length, 1)
  assert.deepEqual(live.classify(event('REFRESH_TOKEN')), {status: 'excluded', reason: 'not-login'})
  assert.deepEqual(live.classify(noise[0]), {status: 'excluded', reason: 'failed'})
  assert.deepEqual(live.classify(noise.at(-2)), {status: 'excluded', reason: 'impersonated'})

  for (const environment of ['staging', 'development', 'test']) {
    const trial = new UsageExclusions({environment, realmId: REALM_ID})
    assert.deepEqual(trial.candidates([event('LOGIN')]), [])
    assert.deepEqual(trial.classify(event('LOGIN')), {status: 'excluded', reason: 'not-live'})
  }
})

test('ID-151: the price or environment an event claims is ignored', () => {
  const trial = new UsageExclusions({environment: 'staging', realmId: REALM_ID})
  assert.deepEqual(trial.candidates([event('LOGIN', {environment: 'production', billable: true, details: {billable: 'true'}})]), [])

  const live = new UsageExclusions({environment: 'production', realmId: REALM_ID})
  // The candidate carries only the four fields the server trusts.
  assert.deepEqual(live.candidates([event('LOGIN', {billable: false, price: 0, environment: 'test'})]),
    [{realmId: REALM_ID, clientId: 'acme-web', userId: AYSE, time: TIME}])
  assert.deepEqual(live.classify(event('REFRESH_TOKEN', {billable: true})), {status: 'excluded', reason: 'not-login'})
})

test('ID-151: a broken event or setting is rejected, never counted', () => {
  const live = new UsageExclusions({environment: 'production', realmId: REALM_ID})
  assert.throws(() => live.classify(null), /Geçersiz olay/)
  assert.throws(() => live.classify(event('LOGIN', {realmId: 'other'})), /Geçersiz olay/)
  assert.throws(() => live.classify(event('LOGIN', {userId: undefined})), /Geçersiz olay/)
  assert.throws(() => live.classify(event('LOGIN', {clientId: '../x'})), /Geçersiz olay/)
  assert.throws(() => live.classify(event('LOGIN', {time: '2026-12-20 08:00'})), /Geçersiz olay/)
  assert.throws(() => live.classify(event('LOGIN', {details: 'x'})), /Geçersiz olay/)
  // One broken event stops the whole batch, so nothing is counted twice when it is retried.
  assert.throws(() => live.candidates([event('LOGIN'), {type: 'LOGIN'}]), /Geçersiz olay/)
  assert.throws(() => live.candidates('LOGIN'), /Geçersiz olay listesi/)

  assert.throws(() => new UsageExclusions({environment: 'Production', realmId: REALM_ID}), /Geçersiz ortam/)
  assert.throws(() => new UsageExclusions({realmId: REALM_ID}), /Geçersiz ortam/)
  assert.throws(() => new UsageExclusions({environment: 'production'}), /Geçersiz kimlik alanı/)
})

test('ID-151: only a retained production login reaches the monthly store', async () => {
  const seen = new Set()
  const registered = TIME - 24 * 3600000
  const retention = {
    async evaluate(login) {
      assert.equal(login.type, 'LOGIN')
      return {subject: login.userId, status: login.time - registered >= 86400000 ? 'countable' : 'free'}
    }
  }
  const monthly = {
    async record({userId}) {
      if (seen.has(userId)) return {status: 'already-counted'}
      seen.add(userId)
      return {status: 'counted'}
    }
  }
  const meter = async (environment, login) =>
    (await new UsageExclusions({environment, realmId: REALM_ID}).measure(login, {retention, monthly})).status
  assert.equal(await meter('test', event('LOGIN')), 'excluded')
  assert.equal(await meter('production', event('LOGIN', {time: TIME - 3600000})), 'free')
  assert.equal(seen.size, 0)
  assert.equal(await meter('production', event('LOGIN')), 'counted')
  assert.equal(await meter('production', event('LOGIN')), 'already-counted')
  assert.equal(seen.size, 1)
})
