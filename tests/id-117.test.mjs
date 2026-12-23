import assert from 'node:assert/strict'
import test from 'node:test'
import {TemporarySignupCleanup, isExpiredTemporarySignup} from '@atonota/idpass/cleanup'

const HOUR = 3600_000, NOW = Date.UTC(2026, 11, 23, 12), REALM = 'idpass-local'
const options = {realm: REALM, maxAge: 24 * HOUR, now: () => NOW}

const signup = (id, ageHours, extra = {}) =>
  ({id, realm: REALM, temporary: true, emailVerified: false, empty: true, createdTimestamp: NOW - ageHours * HOUR, ...extra})

// Transactional in-memory account store. Each example builds its own.
// listExpired returns every account on purpose. The job must not trust the list.
// removeIfEligible checks and deletes in one synchronous step, as a database transaction would.
function store(accounts, hooks = {}) {
  const rows = new Map(accounts.map(account => [account.id, {...account}]))
  const attempts = []
  return {
    rows, attempts,
    async listExpired({after, max}) {
      const page = [...rows.values()].filter(row => after === null || row.id > after)
        .sort((a, b) => (a.id < b.id ? -1 : 1)).slice(0, max).map(row => ({...row}))
      hooks.afterList?.(rows)
      return page
    },
    async get({id}) {
      hooks.beforeGet?.(id, rows)
      const row = rows.get(id)
      return row ? {...row} : null
    },
    async removeIfEligible({realm, id, createdTimestamp, createdBefore}) {
      attempts.push(id)
      hooks.beforeRemove?.(id, rows)
      const row = rows.get(id)
      if (!row || row.createdTimestamp !== createdTimestamp || !isExpiredTemporarySignup(row, {realm, createdBefore})) return false
      return rows.delete(id)
    },
  }
}

test('ID-117-A süresi geçen boş kayıt: yalnız geçici hesap temizlenir', async () => {
  const accounts = store([
    signup('stale', 25),
    signup('fresh', 1),
    signup('member', 400, {emailVerified: true}),
    signup('ordinary', 400, {temporary: undefined}),
    signup('used', 400, {empty: false}),
    signup('ldap', 400, {federationLink: 'ldap-1'}),
    signup('other-realm', 400, {realm: 'baska-alan'}),
    signup('marker-text', 400, {temporary: 'true'}),
    signup('no-date', 400, {createdTimestamp: undefined}),
    signup('no-verify-field', 400, {emailVerified: undefined}),
  ])
  const result = await new TemporarySignupCleanup(accounts, {...options, pageSize: 3}).run()
  assert.deepEqual(result, {removed: ['stale'], kept: []})
  assert.deepEqual(accounts.attempts, ['stale'])
  assert.equal(accounts.rows.size, 9)
  assert.equal(accounts.rows.has('stale'), false)
})

test('ID-117-B son anda doğrulanmış hesap: doğrulanmış hesap korunur', async () => {
  // The person verifies after the second read and before the removal. Only the store can see this.
  const late = store([signup('late', 48)], {beforeRemove: (id, rows) => { rows.get(id).emailVerified = true }})
  assert.deepEqual(await new TemporarySignupCleanup(late, options).run(), {removed: [], kept: ['late']})
  assert.deepEqual(late.attempts, ['late'])
  assert.equal(late.rows.get('late').emailVerified, true)

  // The person verifies after the list and before the second read. The job does not even try to remove.
  const earlier = store([signup('late', 48)], {beforeGet: (id, rows) => { rows.get(id).emailVerified = true }})
  assert.deepEqual(await new TemporarySignupCleanup(earlier, options).run(), {removed: [], kept: ['late']})
  assert.deepEqual(earlier.attempts, [])

  // The account is deleted and created again with the same id. The new account is kept.
  const replaced = store([signup('late', 48)], {beforeGet: (id, rows) => { rows.get(id).createdTimestamp += HOUR }})
  assert.deepEqual(await new TemporarySignupCleanup(replaced, options).run(), {removed: [], kept: ['late']})
  assert.deepEqual(replaced.attempts, [])

  const reborn = store([signup('late', 48)], {beforeRemove: (id, rows) => { rows.get(id).createdTimestamp -= HOUR }})
  assert.deepEqual(await new TemporarySignupCleanup(reborn, options).run(), {removed: [], kept: ['late']})
  assert.equal(reborn.rows.has('late'), true)
})

test('Sayfalar arasında hesap silinirse kalan hesaplar atlanmaz', async () => {
  let pages = 0
  const accounts = store(['a', 'b', 'c', 'd', 'e'].map(id => signup(id, 30)), {
    afterList: rows => { if (++pages === 1) rows.delete('a') },
  })
  const result = await new TemporarySignupCleanup(accounts, {...options, pageSize: 2}).run()
  assert.deepEqual(result, {removed: ['b', 'c', 'd', 'e'], kept: []})
  assert.equal(accounts.rows.size, 0)
})

test('Tutarsız liste veya belirsiz silme sonucu işi durdurur', async () => {
  const repeating = store([signup('a', 30), signup('b', 30)])
  repeating.listExpired = async () => [signup('a', 30), signup('b', 30)]
  await assert.rejects(new TemporarySignupCleanup(repeating, {...options, pageSize: 2}).run(), /tutarsız/)
  assert.equal(repeating.rows.size, 2)

  const oversized = store([signup('a', 30), signup('b', 30)])
  await assert.rejects(new TemporarySignupCleanup({...oversized, listExpired: async () => [signup('a', 30), signup('b', 30)]},
    {...options, pageSize: 1}).run(), /okunamadı/)

  const vague = store([signup('a', 30)])
  await assert.rejects(new TemporarySignupCleanup({...vague, removeIfEligible: async () => undefined}, options).run(), /Silme sonucu/)

  await assert.rejects(new TemporarySignupCleanup(store([signup('a', 30)]), {...options, now: () => NaN}).run(), /Saat/)
})

test('Temizleme koşulsuz silme sunan depoyla veya geçersiz ayarla başlamaz', () => {
  const accounts = store([])
  const legacy = {list: async () => [], get: async () => null, remove: async () => {}}
  assert.throws(() => new TemporarySignupCleanup(legacy, options), TypeError)
  assert.throws(() => new TemporarySignupCleanup({}, options), TypeError)
  assert.throws(() => new TemporarySignupCleanup(accounts), TypeError)
  assert.throws(() => new TemporarySignupCleanup(accounts, {...options, realm: ''}), TypeError)
  assert.throws(() => new TemporarySignupCleanup(accounts, {...options, maxAge: 0}), TypeError)
  assert.throws(() => new TemporarySignupCleanup(accounts, {...options, maxAge: 1.5}), TypeError)
  assert.throws(() => new TemporarySignupCleanup(accounts, {...options, pageSize: 0}), TypeError)
  assert.throws(() => new TemporarySignupCleanup(accounts, {...options, now: NOW}), TypeError)
})

test('Depo kısa sayfa döndürse bile sonraki hesaplar taranır', async () => {
  const accounts = store([signup('a', 30), signup('b', 30)])
  const list = accounts.listExpired
  accounts.listExpired = args => list({...args, max: 1})
  const result = await new TemporarySignupCleanup(accounts, options).run()
  assert.deepEqual(result.removed, ['a', 'b'])
})
