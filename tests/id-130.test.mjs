import test from 'node:test'
import assert from 'node:assert/strict'
import {
  MemoryOrganizationEvents, MemoryRetentionHolds, OrganizationEventRetention,
} from '@atonota/idpass/retention'

const DAY = 24 * 60 * 60 * 1000
const now = Date.UTC(2026, 11, 23, 12, 0)
const at = (daysAgo, hour = 9) => Date.UTC(2026, 11, 23 - daysAgo, hour, 0)

// Each example builds its own trial area. Nothing is shared between the two examples.
function trial(prefix) {
  const events = new MemoryOrganizationEvents()
  const holds = new MemoryRetentionHolds()
  const id = name => prefix + ':' + name
  return {events, holds, id}
}

test('ID-130-A süresi geçen giriş kaydı: yalnız uygun olay kaldırılır', async () => {
  const {events, holds, id} = trial('id-130-a')
  events.record({id: id('eski-giris'), organization: 'kurum-a', type: 'LOGIN', time: at(31)})
  events.record({id: id('yeni-giris'), organization: 'kurum-a', type: 'LOGIN', time: at(5)})
  events.record({id: id('sinirda'), organization: 'kurum-a', type: 'LOGIN', time: now - 30 * DAY})
  // Another organization keeps its events longer. The same old date does not expire there.
  events.record({id: id('diger-kurum'), organization: 'kurum-b', type: 'LOGIN', time: at(31)})
  // An organization without a retention rule is never touched.
  events.record({id: id('kuralsiz'), organization: 'kurum-c', type: 'LOGIN', time: at(400)})

  const retention = new OrganizationEventRetention({
    events, holds, policies: {'kurum-a': 30, 'kurum-b': 90}, now: () => now,
  })
  const report = await retention.apply()

  assert.deepEqual(report, [
    {organization: 'kurum-a', cutoff: '2026-11-23T12:00:00.000Z', removed: [id('eski-giris')], held: []},
    {organization: 'kurum-b', cutoff: '2026-09-24T12:00:00.000Z', removed: [], held: []},
  ])
  assert.deepEqual(events.list().map(event => event.id).sort(), [
    id('diger-kurum'), id('kuralsiz'), id('sinirda'), id('yeni-giris'),
  ])

  // A second run finds nothing more to remove.
  assert.deepEqual((await retention.apply()).map(entry => entry.removed), [[], []])

  // Wrong rules stop the job before any event is touched.
  for (const policies of [{'kurum-a': 0}, {'kurum-a': 1.5}, {'kurum-a': '30'}, {'': 30}]) {
    assert.throws(() => new OrganizationEventRetention({events, holds, policies}), TypeError)
  }
})

test('ID-130-B aynı günün korunan olayı silinmez', async () => {
  const {events, holds, id} = trial('id-130-b')
  // Two expired events of the same organization on the same day. Only one of them is under a hold.
  events.record({id: id('korunan'), organization: 'kurum-a', type: 'LOGIN', time: at(40, 9)})
  events.record({id: id('korumasiz'), organization: 'kurum-a', type: 'LOGIN_ERROR', time: at(40, 10)})
  // A hold that covers a date range protects every event inside it.
  events.record({id: id('aralikta'), organization: 'kurum-a', type: 'LOGIN', time: at(50)})
  // A hold of another organization does not protect this organization's event.
  events.record({id: id('baska-karar'), organization: 'kurum-a', type: 'LOGIN', time: at(60)})

  holds.add({organization: 'kurum-a', events: [id('korunan')]})
  holds.add({organization: 'kurum-a', from: at(51), until: at(49)})
  holds.add({organization: 'kurum-b', events: [id('baska-karar')], from: at(70), until: at(55)})

  const retention = new OrganizationEventRetention({events, holds, policies: {'kurum-a': 30}, now: () => now})
  const [report] = await retention.apply()

  assert.deepEqual(report.removed.sort(), [id('baska-karar'), id('korumasiz')])
  assert.deepEqual(report.held.sort(), [id('aralikta'), id('korunan')])
  assert.deepEqual(events.list().map(event => event.id).sort(), [id('aralikta'), id('korunan')])

  // When the holds cannot be read, nothing is removed.
  events.record({id: id('belirsiz'), organization: 'kurum-a', type: 'LOGIN', time: at(45)})
  const broken = new OrganizationEventRetention({
    events, holds: {active: async () => { throw new Error('koruma kaydı okunamadı') }},
    policies: {'kurum-a': 30}, now: () => now,
  })
  await assert.rejects(broken.apply())
  assert.ok(events.list().some(event => event.id === id('belirsiz')))
})

test('aynı olay numarası başka kurumun kaydını değiştirmez', async () => {
  const events = new MemoryOrganizationEvents()
  events.record({id: 'same', organization: 'a', time: at(14)})
  events.record({id: 'same', organization: 'b', time: at(20)})
  assert.equal(events.list().length, 2)
  const service = new OrganizationEventRetention({events, holds: new MemoryRetentionHolds(),
    policies: {a: 7}, now: () => now})
  await service.apply()
  assert.deepEqual(events.list().map(event => event.organization), ['b'])
})

test('silme anında yeni koruma ve güncel kaydın tarihi geçerlidir', async () => {
  const events = new MemoryOrganizationEvents()
  const holds = new MemoryRetentionHolds()
  for (const id of ['held', 'recent']) events.record({id, organization: 'a', time: at(20)})
  const config = {events, holds, policies: {a: 7}, now: () => now}
  await assert.rejects(new OrganizationEventRetention({...config, now: () => Number.MAX_VALUE}).apply())
  assert.equal(events.list().length, 2)
  const pending = new OrganizationEventRetention(config).apply()
  holds.add({organization: 'a', events: ['held']})
  events.record({id: 'recent', organization: 'a', time: now})
  const [report] = await pending
  assert.deepEqual(report.removed, [])
  assert.deepEqual(report.held, ['held'])
  assert.equal(events.list().length, 2)
})

test('yanlış tarih veya numara listesi hiçbir olayı silmez', () => {
  const events = new MemoryOrganizationEvents()
  for (const id of ['a', 'b']) events.record({id, organization: 'x', time: at(2)})
  const query = {organization: 'x', before: now, ids: ['a', 'b'], holds: new MemoryRetentionHolds()}
  for (const invalid of [{before: undefined}, {before: NaN}, {before: Number.MAX_VALUE}, {ids: 'ab'}, {ids: ['a', null]}]) {
    assert.throws(() => events.removeExpired({...query, ...invalid}), TypeError)
    assert.equal(events.list().length, 2)
  }
})
