import test from 'node:test'
import assert from 'node:assert/strict'
import {MemoryOrganizationEvents, MemoryRetentionHolds} from '../retention.mjs'
import {RecordRetentionLimit} from '../cloud/retention-policy.mjs'

const day = 86_400_000
const now = Date.UTC(2026, 11, 24)

function trial() {
  const events = new MemoryOrganizationEvents()
  const holds = new MemoryRetentionHolds()
  for (const organization of ['ada', 'deniz']) {
    events.record({organization, id: 'old', time: now - 40 * day, type: 'LOGIN'})
  }
  events.record({organization: 'ada', id: 'protected', time: now - 50 * day, type: 'LOGIN_ERROR'})
  events.record({organization: 'ada', id: 'recent', time: now - day, type: 'LOGIN'})
  holds.add({organization: 'ada', events: ['protected'], retainUntil: now + 3 * day})
  const exportChecks = []
  const service = new RecordRetentionLimit({
    issuer: 'https://issuer.example', audience: 'trial', now: () => now,
    verifyAccessToken: async token => ({
      iss: 'https://issuer.example', aud: 'trial', sub: token, organization: ['ada'],
      resource_access: {trial: {roles: ['retention-admin']}},
    }),
    authorizeRetention: async () => true,
    authorizeContractExport: async ({subject, organization}) => {
      exportChecks.push({subject, organization})
      return subject === 'admin'
    },
    approved: {days: async () => 30}, legal: {maxDays: async () => 90}, events, holds,
  })
  return {events, service, exportChecks}
}

test('ID-P346-A Kurum yöneticisi kayıtları alır. Sistem silme sonucunu ve kalan süreyi kaydeder.', async () => {
  const {events, service} = trial()
  const before = events.list()
  const result = await service.closeContract({organization: 'ada', token: 'admin'})
  assert.deepEqual(result.records, before.filter(event => event.organization === 'ada'))
  assert.deepEqual(events.deliveries('ada'), [{
    organization: 'ada', exportedAt: now, count: 3, removed: ['old'],
    retained: [{id: 'protected', remainingMs: 3 * day}, {id: 'recent', remainingMs: 29 * day}],
  }])
  assert.deepEqual(events.list(), before.filter(event => event.organization !== 'ada' || event.id !== 'old'))
  assert.deepEqual(events.deliveries('deniz'), [])
})

test('ID-P346-B Başka kurumun isteği veya eksik teslim yetkisi hiçbir kaydı değiştirmez.', async () => {
  const {events, service, exportChecks} = trial()
  const before = events.list()
  await assert.rejects(service.closeContract({organization: 'deniz', token: 'admin'}), /yetki yok/)
  assert.deepEqual(exportChecks, [])
  await assert.rejects(service.closeContract({organization: 'ada', token: 'operator'}), /yetki yok/)
  assert.deepEqual(exportChecks, [{subject: 'operator', organization: 'ada'}])
  assert.deepEqual(events.list(), before)
  assert.deepEqual(events.deliveries('ada'), [])
  assert.deepEqual(events.deliveries('deniz'), [])
})
