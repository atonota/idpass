import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {LoginMetrics} from '@atonota/idpass/metrics'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url)))
const clients = ['idpass-local', 'idpass-local-second']

test('ID-20-A hatalı giriş yalnız ilgili uygulamanın sayısını artırır', () => {
  assert.ok(realm.eventsEnabled && realm.enabledEventTypes.includes('LOGIN_ERROR'))
  const metrics = new LoginMetrics({clients})
  const event = {id: 'one', type: 'LOGIN_ERROR', clientId: clients[0], durationMs: 42,
    userId: 'hidden', details: {username: 'hidden', password: 'hidden', code: 'hidden'}}
  assert.equal(metrics.handle(event), true)
  assert.equal(metrics.handle(event), false)
  assert.equal(metrics.handle({...event, id: 'two', clientId: 'unregistered'}), false)
  assert.equal(metrics.forApp(clients[0]).failures, 1)
  assert.equal(metrics.forApp(clients[1]).failures, 0)
  assert.equal(metrics.forApp(clients[0]).averageDurationMs, 42)
  assert.ok(!JSON.stringify(metrics.forApp(clients[0])).includes('hidden'))
})

test('ID-20-B başarılı giriş hata sayılmaz ve süreler birbirine karışmaz', () => {
  assert.ok(realm.enabledEventTypes.includes('LOGIN'))
  for (const id of clients) assert.ok(realm.clients.some(client => client.clientId === id))
  const metrics = new LoginMetrics({clients})
  metrics.handle({type: 'LOGIN_ERROR', clientId: clients[0], durationMs: 100})
  metrics.handle({type: 'LOGIN', clientId: clients[1], durationMs: 40})
  metrics.handle({type: 'LOGIN', clientId: clients[1]})
  assert.equal(metrics.forApp(clients[1]).failures, 0)
  assert.equal(metrics.forApp(clients[1]).successes, 2)
  assert.equal(metrics.forApp(clients[1]).averageDurationMs, 40)
  assert.equal(metrics.forApp(clients[0]).averageDurationMs, 100)
  assert.equal(metrics.handle({type: 'REFRESH_TOKEN', clientId: clients[0]}), false)
  assert.throws(() => metrics.forApp('not-registered'), TypeError)
})

test('uygulama süre göndermediğinde doğrudan giriş çağrısını ölçer', async () => {
  const metrics = new LoginMetrics({clients})
  assert.equal(await metrics.measure(clients[1], async () => 42), 42)
  await assert.rejects(metrics.measure(clients[0], async () => { throw new Error('refused') }), /refused/)
  assert.equal(metrics.forApp(clients[0]).failures, 1)
  assert.equal(metrics.forApp(clients[1]).failures, 0)
  for (const client of clients) assert.equal(metrics.forApp(client).measuredAttempts, 1)
})
