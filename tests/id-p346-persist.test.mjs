import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp, readdir, readFile, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {MemoryOrganizationEvents, MemoryRetentionHolds} from '../retention.mjs'
import {FileContractDeliveries, RecordRetentionLimit} from '../cloud/retention-policy.mjs'

const day = 86_400_000
const now = Date.UTC(2026, 11, 24)

// Synthetic trial data only. Each token names the subject and the one organization of a member.
function server({directory, clock}) {
  const events = new MemoryOrganizationEvents()
  const holds = new MemoryRetentionHolds()
  for (const organization of ['ada', 'deniz']) {
    events.record({organization, id: 'old', time: now - 40 * day, type: 'LOGIN'})
    events.record({organization, id: 'recent', time: now - day, type: 'LOGIN'})
  }
  events.record({organization: 'ada', id: 'protected', time: now - 50 * day, type: 'LOGIN_ERROR'})
  holds.add({organization: 'ada', events: ['protected'], retainUntil: now + 3 * day})
  const service = new RecordRetentionLimit({
    issuer: 'https://issuer.example', audience: 'trial', now: () => clock.now,
    verifyAccessToken: async token => {
      const [sub, organization] = token.split('@')
      return {
        iss: 'https://issuer.example', aud: 'trial', sub, organization: [organization],
        resource_access: {trial: {roles: ['retention-admin']}},
      }
    },
    authorizeRetention: async () => true,
    authorizeContractExport: async ({subject}) => subject === 'admin',
    approved: {days: async () => 30}, legal: {maxDays: async () => 90}, events, holds,
    deliveries: new FileContractDeliveries({directory}),
  })
  return {events, service}
}

async function trialDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), 'idpass-p346-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  return directory
}

test('ID-P346-C Teslim özeti ve kalan saklama süresi sunucu yeniden açılınca okunur.', async t => {
  const directory = await trialDirectory(t)
  const clock = {now}
  const first = server({directory, clock})
  await first.service.closeContract({organization: 'ada', token: 'admin@ada'})

  // A new process: new stores and a new service read the same directory one day later.
  clock.now = now + day
  const reopened = server({directory, clock})
  const result = await reopened.service.deliveries({organization: 'ada', token: 'admin@ada'})
  assert.deepEqual(result, {organization: 'ada', deliveries: [{
    organization: 'ada', exportedAt: now, count: 3, removed: ['old'],
    retained: [
      {id: 'recent', retainUntil: now + 29 * day, remainingMs: 28 * day},
      {id: 'protected', retainUntil: now + 3 * day, remainingMs: 2 * day},
    ],
  }]})
  assert.deepEqual(await reopened.service.deliveries({organization: 'deniz', token: 'admin@deniz'}),
    {organization: 'deniz', deliveries: []})
  // The other organization's events were not touched by the first server.
  assert.deepEqual(first.events.list().filter(event => event.organization === 'deniz').map(event => event.id),
    ['old', 'recent'])
  assert.equal((await readdir(directory)).length, 1)
})

test('ID-P346-D Bir kurum diğer kurumun teslim kaydını okuyamaz ve karışmış kayıt reddedilir.', async t => {
  const directory = await trialDirectory(t)
  const clock = {now}
  const {service} = server({directory, clock})
  await service.closeContract({organization: 'ada', token: 'admin@ada'})
  await service.closeContract({organization: 'deniz', token: 'admin@deniz'})

  const reopened = server({directory, clock}).service
  await assert.rejects(reopened.deliveries({organization: 'deniz', token: 'admin@ada'}), /yetki yok/)
  const ada = await reopened.deliveries({organization: 'ada', token: 'admin@ada'})
  const deniz = await reopened.deliveries({organization: 'deniz', token: 'admin@deniz'})
  assert.deepEqual(ada.deliveries.map(entry => entry.organization), ['ada'])
  assert.deepEqual(deniz.deliveries.map(entry => [entry.organization, entry.count, entry.removed]),
    [['deniz', 2, ['old']]])

  // A file that holds another organization's receipt is refused, never shown.
  const files = await readdir(directory)
  const contents = await Promise.all(files.map(file => readFile(join(directory, file), 'utf8')))
  const denizFile = files[contents.findIndex(text => text.includes('"deniz"'))]
  const adaText = contents.find(text => text.includes('"ada"'))
  await writeFile(join(directory, denizFile), adaText)
  await assert.rejects(reopened.deliveries({organization: 'deniz', token: 'admin@deniz'}), /Teslim kaydı okunamadı/)
  assert.equal((await reopened.deliveries({organization: 'ada', token: 'admin@ada'})).deliveries.length, 1)
})
