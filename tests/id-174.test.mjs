import assert from 'node:assert/strict'
import test from 'node:test'
import {UsageReplay, MAX_UNITS} from '../cloud/replay.mjs'

const issuer = 'http://localhost:8080/realms/idpass'
const CLIENT = 'idpass-usage-replay'
const audience = 'idpass-usage-api'
const SCOPE = 'idpass:usage-replay'

const event = (tenant, sequence, application, units, at = '2026-12-10T08:00:00.000Z') =>
  ({tenant, sequence, application, units, at})

// Five numbered events of acme. The units are powers of two, so a double count is always visible.
const ACME = [
  event('acme', 1, 'portal', 1),
  event('acme', 2, 'portal', 2),
  event('acme', 3, 'portal', 4),
  event('acme', 4, 'mobile', 8),
  event('acme', 5, 'portal', 16),
]
const ACME_TOTALS = {'2026-12': {mobile: 8, portal: 23}}

// Stands in for the trusted token check, the usage source, the application registry and the store.
// Every trial gets its own data.
function trial({events = {acme: ACME, beta: []}, batchSize = 2, maxBatches} = {}) {
  const log = new Map(Object.entries(events).map(([tenant, list]) => [tenant, list.map(item => ({...item}))]))
  const records = new Map()
  const calls = []
  const hooks = {beforeRead: null, read: null, failCommit: null}
  let commits = 0

  const source = {
    read: async ({tenant, after, limit}) => {
      calls.push(['read', tenant, after, limit])
      await hooks.beforeRead?.()
      if (hooks.read) return hooks.read({tenant, after, limit})
      return (log.get(tenant) ?? []).filter(item => item.sequence > after).slice(0, limit).map(item => ({...item}))
    },
  }
  // commit is one atomic compare-and-set of the totals and the position together.
  const store = {
    load: async ({tenant}) => {
      calls.push(['load', tenant])
      const saved = records.get(tenant)
      return saved ? structuredClone({tenant, ...saved}) : null
    },
    commit: async ({tenant, expected, position, totals}) => {
      commits++
      calls.push(['commit', tenant, expected, position])
      if (hooks.failCommit?.(commits)) throw new Error('disk gone at /var/lib/usage')
      const current = records.get(tenant)?.position ?? 0
      if (current !== expected) return false
      records.set(tenant, {position, totals: structuredClone(totals)})
      return true
    },
  }
  const claims = (tenant, more = {}) => ({iss: issuer, aud: audience, azp: CLIENT, scope: `openid ${SCOPE}`, idp_tenant: tenant, ...more})
  const tokens = new Map([
    ['acme-job', claims('acme')],
    ['beta-job', claims('beta', {aud: ['account', audience]})],
    ['wrong-audience', claims('acme', {aud: CLIENT})],
    ['no-audience', claims('acme', {aud: undefined})],
    ['invalid-audience', claims('acme', {aud: [audience, 42]})],
    ['no-scope', claims('acme', {scope: 'openid'})],
    ['other-client', claims('acme', {azp: 'idpass-account'})],
    ['other-issuer', claims('acme', {iss: 'http://localhost:8080/realms/other'})],
    ['no-tenant', claims(undefined)],
  ])
  const replay = new UsageReplay({
    verifyServiceToken: async (token, policy) => {
      assert.deepEqual(policy, {issuer, audience})
      if (!tokens.has(token)) throw new Error('bad signature')
      return tokens.get(token)
    },
    issuer,
    audience,
    clients: [CLIENT],
    applicationsOf: async tenant => ({acme: ['portal', 'mobile'], beta: ['beta-app']})[tenant] ?? [],
    source,
    store,
    batchSize,
    maxBatches,
  })
  const count = kind => calls.filter(call => call[0] === kind).length
  return {log, records, calls, hooks, replay, count}
}

test('ID-174 A: after an interruption the three missing events are each counted once', async () => {
  const {records, calls, hooks, replay} = trial()
  // The first batch (events 1 and 2) is saved. Saving the second batch breaks off.
  hooks.failCommit = n => n === 2
  await assert.rejects(replay.run({token: 'acme-job'}), {message: 'Kullanım kaydı yazılamadı'})
  // The position never moved ahead of the totals.
  assert.deepEqual(records.get('acme'), {position: 2, totals: {'2026-12': {portal: 3}}})

  hooks.failCommit = null
  calls.length = 0
  const report = await replay.run({token: 'acme-job'})
  assert.deepEqual(report, {tenant: 'acme', status: 'done', position: 5, processed: 3})
  assert.deepEqual(records.get('acme'), {position: 5, totals: ACME_TOTALS})
  // The resumed run reads on from the saved position.
  assert.deepEqual(calls.find(call => call[0] === 'read'), ['read', 'acme', 2, 2])
})

test('ID-174 A: a failed read keeps the last saved position', async () => {
  const {records, hooks, replay} = trial()
  let reads = 0
  hooks.beforeRead = async () => {
    if (++reads === 2) throw new Error('connection reset by 10.0.0.7')
  }
  await assert.rejects(replay.run({token: 'acme-job'}), {message: 'Kullanım kaynağı yanıt vermedi'})
  assert.deepEqual(records.get('acme'), {position: 2, totals: {'2026-12': {portal: 3}}})

  hooks.beforeRead = null
  const report = await replay.run({token: 'acme-job'})
  assert.equal(report.processed, 3)
  assert.deepEqual(records.get('acme'), {position: 5, totals: ACME_TOTALS})
})

test('ID-174 B: the last processed event coming again does not raise the monthly total', async () => {
  const {log, records, hooks, replay, count} = trial()
  await replay.run({token: 'acme-job'})
  assert.deepEqual(records.get('acme'), {position: 5, totals: ACME_TOTALS})
  const commits = count('commit')

  // The source ignores the position and sends event 5 again, twice.
  hooks.read = () => [{...log.get('acme')[4]}, {...log.get('acme')[4]}]
  const report = await replay.run({token: 'acme-job'})
  assert.deepEqual(report, {tenant: 'acme', status: 'done', position: 5, processed: 0})
  assert.deepEqual(records.get('acme'), {position: 5, totals: ACME_TOTALS})
  assert.equal(count('commit'), commits)
})

test('ID-174 B: an old event inside a new batch is skipped and the new one is counted', async () => {
  const {log, records, hooks, replay} = trial({batchSize: 5})
  await replay.run({token: 'acme-job'})
  log.get('acme').push(event('acme', 6, 'mobile', 32))
  hooks.read = ({after}) => after === 5
    ? [{...log.get('acme')[4]}, {...log.get('acme')[5]}, {...log.get('acme')[5]}]
    : []
  const report = await replay.run({token: 'acme-job'})
  assert.equal(report.processed, 1)
  assert.deepEqual(records.get('acme'), {position: 6, totals: {'2026-12': {mobile: 40, portal: 23}}})
})

test('ID-174: two runs at the same time count every event once', async () => {
  const {records, hooks, replay, count} = trial()
  // Both runs read before either one saves.
  let release
  const gate = new Promise(resolve => { release = resolve })
  let waiting = 0
  hooks.beforeRead = async () => {
    waiting++
    if (waiting === 2) release()
    if (waiting <= 2) await gate
  }
  const reports = await Promise.all([replay.run({token: 'acme-job'}), replay.run({token: 'acme-job'})])
  assert.equal(reports[0].processed + reports[1].processed, 5)
  assert.deepEqual(records.get('acme'), {position: 5, totals: ACME_TOTALS})
  // One save lost the race and was not written.
  assert.ok(count('commit') > 3)
})

test('ID-174: a run for another organization is refused before anything is read', async () => {
  const {records, replay, count} = trial()
  await assert.rejects(replay.run({token: 'beta-job', tenant: 'acme'}), {message: 'Başka kurum için işlem yapılamaz'})
  assert.equal(count('read'), 0)
  assert.equal(count('load'), 0)
  assert.equal(records.has('acme'), false)
})

test('ID-174: an event of another organization in the stream stops the run without saving', async () => {
  const {records, hooks, replay, count} = trial()
  records.set('beta', {position: 1, totals: {'2026-12': {'beta-app': 7}}})
  hooks.read = () => [event('acme', 1, 'portal', 1), event('beta', 2, 'beta-app', 100)]
  await assert.rejects(replay.run({token: 'acme-job'}), {message: 'Başka kurumun kullanım olayı geldi'})
  assert.equal(count('commit'), 0)
  assert.equal(records.has('acme'), false)
  assert.deepEqual(records.get('beta'), {position: 1, totals: {'2026-12': {'beta-app': 7}}})
})

test('ID-174: the organization comes only from the verified server token', async () => {
  const {replay, count} = trial()
  for (const token of ['forged', 'no-scope', 'other-client', 'other-issuer', 'no-tenant']) {
    await assert.rejects(replay.run({token}), {message: 'Yetki doğrulanamadı'}, token)
  }
  await assert.rejects(replay.run({}), {message: 'Geçersiz yetki'})
  await assert.rejects(replay.run(), {message: 'Geçersiz yetki'})
  assert.equal(count('read'), 0)
  // The same organization may be named. It changes nothing.
  const report = await replay.run({token: 'acme-job', tenant: 'acme'})
  assert.equal(report.tenant, 'acme')
})

test('ID-174: an application that is not registered for the organization is refused', async () => {
  const {records, hooks, replay} = trial()
  hooks.read = () => [event('acme', 1, 'beta-app', 1)]
  await assert.rejects(replay.run({token: 'acme-job'}), {message: 'Uygulama bu kuruma kayıtlı değil'})
  assert.equal(records.has('acme'), false)
})

test('ID-174: a gap in the numbers stops the run and nothing is estimated', async () => {
  const {records, replay} = trial({
    events: {acme: [event('acme', 1, 'portal', 1), event('acme', 2, 'portal', 2), event('acme', 4, 'portal', 8)]},
    batchSize: 5,
  })
  const report = await replay.run({token: 'acme-job'})
  assert.deepEqual(report, {tenant: 'acme', status: 'gap', position: 2, processed: 2})
  assert.deepEqual(records.get('acme'), {position: 2, totals: {'2026-12': {portal: 3}}})
})

test('ID-174: unit limits are checked at the edges', async () => {
  const largest = trial({events: {acme: [event('acme', 1, 'portal', MAX_UNITS)]}})
  await largest.replay.run({token: 'acme-job'})
  assert.deepEqual(largest.records.get('acme'), {position: 1, totals: {'2026-12': {portal: MAX_UNITS}}})

  for (const bad of [
    event('acme', 1, 'portal', 0),
    event('acme', 1, 'portal', MAX_UNITS + 1),
    event('acme', 1, 'portal', 1.5),
    event('acme', 1.5, 'portal', 1),
    event('acme', 1, 'portal', 1, '2026-02-30T08:00:00.000Z'),
    event('acme', 1, 'portal', 1, '2026-12-10T08:00:00'),
  ]) {
    const {records, replay} = trial({events: {acme: [bad]}})
    await assert.rejects(replay.run({token: 'acme-job'}), {message: 'Geçersiz kullanım olayı'}, JSON.stringify(bad))
    assert.equal(records.has('acme'), false)
  }
})

test('ID-174: a total that would pass the safe limit is refused', async () => {
  const position = 10_000_000_000
  const {records, replay} = trial({events: {acme: [event('acme', position + 1, 'portal', MAX_UNITS)]}})
  records.set('acme', {position, totals: {'2026-12': {portal: Number.MAX_SAFE_INTEGER - 1}}})
  await assert.rejects(replay.run({token: 'acme-job'}), {message: 'Kullanım toplamı sınırı aştı'})
  assert.deepEqual(records.get('acme'), {position, totals: {'2026-12': {portal: Number.MAX_SAFE_INTEGER - 1}}})
})

test('ID-174: service credentials must target the usage API', async () => {
  const {replay, count} = trial()
  for (const token of ['wrong-audience', 'no-audience', 'invalid-audience']) {
    await assert.rejects(replay.run({token}), {message: 'Yetki doğrulanamadı'})
  }
  assert.equal(count('load'), 0)
  assert.equal((await replay.run({token: 'beta-job'})).tenant, 'beta')
})

test('ID-174: impossible totals cannot be resumed or committed', async () => {
  const {records, replay, count} = trial()
  for (const saved of [
    {position: 0, totals: {'2026-12': {portal: 1}}},
    {position: 0, totals: {'2026-12': {}}},
    {position: 2, totals: {}},
    {position: 2, totals: {'2026-12': {portal: 1}}},
    {position: 1, totals: {'2026-12': {portal: 1, mobile: 1}}},
    {position: 2, totals: {'2026-12': {portal: MAX_UNITS}, '2026-11': {portal: MAX_UNITS + 1}}},
    {position: 9_007_199_256, totals: {'2026-12': {portal: 9_007_199_254_000_000, mobile: 2_000_001}}},
  ]) {
    records.set('acme', saved)
    await assert.rejects(replay.run({token: 'acme-job'}), {message: 'Geçersiz kullanım kaydı'})
    assert.deepEqual(records.get('acme'), saved)
  }
  assert.equal(count('read'), 0)
  assert.equal(count('commit'), 0)
  const position = 9_007_199_256
  records.set('acme', {position, totals: {'2026-12': {portal: 9_007_199_254_000_000, mobile: 2_000_000}}})
  assert.equal((await replay.run({token: 'acme-job'})).position, position)
})

test('ID-174: a broken saved record is not read as an empty one', async () => {
  const {records, replay, count} = trial()
  records.set('acme', {position: -1, totals: {}})
  await assert.rejects(replay.run({token: 'acme-job'}), {message: 'Geçersiz kullanım kaydı'})
  records.set('acme', {position: 1, totals: {'2026-13': {portal: 1}}})
  await assert.rejects(replay.run({token: 'acme-job'}), {message: 'Geçersiz kullanım kaydı'})
  assert.equal(count('read'), 0)
})

test('ID-174: a run stops after the batch limit and says there is more', async () => {
  const {records, replay} = trial({maxBatches: 1})
  const report = await replay.run({token: 'acme-job'})
  assert.deepEqual(report, {tenant: 'acme', status: 'more', position: 2, processed: 2})
  assert.equal(records.get('acme').position, 2)
})

test('ID-174: missing connections are refused', () => {
  const base = {
    verifyServiceToken: async () => ({}), issuer, audience, clients: [CLIENT], applicationsOf: async () => [],
    source: {read: async () => []}, store: {load: async () => null, commit: async () => true},
  }
  assert.throws(() => new UsageReplay({...base, verifyServiceToken: undefined}), {message: 'Geçersiz yetki doğrulayıcı'})
  assert.throws(() => new UsageReplay({...base, store: {load: async () => null}}), {message: 'Geçersiz kullanım kaydı bağlantısı'})
  assert.throws(() => new UsageReplay({...base, audience: ''}), {message: 'Geçersiz hizmet hedefi'})
  assert.throws(() => new UsageReplay({...base, clients: []}), {message: 'Geçersiz sunucu uygulaması'})
  assert.throws(() => new UsageReplay({...base, batchSize: 0}), {message: 'Geçersiz okuma boyutu'})
  assert.doesNotThrow(() => new UsageReplay(base))
})
