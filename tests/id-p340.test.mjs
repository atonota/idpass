import test from 'node:test'
import assert from 'node:assert/strict'
import {HttpOrganizationSink, OrganizationEventExport} from '@atonota/idpass/event-export'

const from = Date.UTC(2026, 11, 23)
const range = {from, to: from + 1000}
const target = 'https://a.example.test/events'

function trial() {
  const event = {time: from, type: 'LOGIN', userId: 'member', details: {idp_tenant: 'a'}}
  const keycloak = {
    events: async ({first}) => first ? [] : [{...event, id: 'other'}, {...event, id: 'chosen'}],
    user: async id => ({id, attributes: {idp_tenant: ['a']}}),
  }
  const receiver = {online: false, attempts: [], accepted: []}
  const sink = new HttpOrganizationSink({
    async fetch(endpoint, {body}) {
      receiver.attempts.push(endpoint)
      if (endpoint === target && !receiver.online) return new Response(null, {status: 503})
      receiver.accepted.push(JSON.parse(body))
      return new Response(null, {status: 204})
    },
  })
  const exporter = new OrganizationEventExport({keycloak, sink, subscriptions: {
    a: {types: ['LOGIN'], endpoint: target},
    b: {types: ['LOGIN'], endpoint: 'https://b.example.test/events'},
  }})
  return {receiver, exporter}
}

test('ID-P340-A alıcı açılınca yalnız seçilen olay doğru kuruma gider', async () => {
  const {receiver, exporter} = trial()
  const [failed] = await exporter.run(range)
  assert.equal(failed.sent, false)
  assert.equal(failed.events, 2)
  receiver.online = true
  receiver.attempts.length = 0
  receiver.accepted.length = 0
  const report = await exporter.run({...range, retry: {organization: 'a', eventId: 'chosen'}})
  assert.deepEqual(receiver.attempts, [target])
  assert.deepEqual(report, [{organization: 'a', sent: true, events: 1}])
  assert.equal(receiver.accepted.length, 1)
  const [summary] = receiver.accepted
  assert.equal(summary.organization, 'a')
  assert.deepEqual(summary.counts, {LOGIN: 1})
  assert.deepEqual(summary.events.map(event => event.id), ['chosen'])
})

test('ID-P340-B başka kurum seçilirse hiçbir hedefe istek gitmez', async () => {
  const {receiver, exporter} = trial()
  receiver.online = true
  const report = await exporter.run({...range, retry: {organization: 'b', eventId: 'chosen'}})
  assert.deepEqual(receiver.attempts, [])
  assert.deepEqual(report, [])
})
