import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {EmailChangeNotifier, KeycloakEventSource, emailChangedNotice} from '@atonota/idpass/notices'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const OLD = 'ayse@eski.test', NEW = 'ayse@yeni.test'
const OTHER_OLD = 'mehmet@eski.test', OTHER_NEW = 'mehmet@yeni.test'

// Stands in for Keycloak 26 with stored user events and the admin events endpoint.
// It records the same event types Keycloak records for the update-email feature.
class LocalKeycloak {
  events = []
  requests = []
  #seq = 0

  // The link in the new mailbox was opened. The change is finished.
  finished(userId, previous, updated, time) {
    this.events.push({id: 'ev' + (++this.#seq), time, type: 'UPDATE_EMAIL', userId, realmId: 'r1',
      details: {previous_email: previous, updated_email: updated, auth_method: 'openid-connect'}})
  }

  // The person asked for a new address. The link is not opened yet.
  pending(userId, address, time) {
    this.events.push({id: 'ev' + (++this.#seq), time, type: 'SEND_VERIFY_EMAIL', userId, realmId: 'r1',
      details: {email: address, action: 'UPDATE_EMAIL'}})
  }

  fetch = async (address, init) => {
    this.requests.push({address, init})
    const url = new URL(address)
    assert.equal(url.pathname, '/admin/realms/' + realm.realm + '/events')
    assert.equal(init.headers.authorization, 'Bearer admin-test-token')
    const type = url.searchParams.get('type')
    const body = this.events.filter(event => !type || event.type === type)
    return {ok: true, json: async () => structuredClone(body)}
  }
}

function mailboxes(...addresses) {
  const boxes = new Map(addresses.map(address => [address, []]))
  const send = async message => {
    assert.ok(boxes.has(message.to), 'only local mailboxes receive mail')
    boxes.get(message.to).push(message)
  }
  return {boxes, send}
}

function setup(keycloak, send) {
  const source = new KeycloakEventSource({url: 'http://localhost:8080', realm: realm.realm,
    token: async () => 'admin-test-token', fetch: keycloak.fetch, since: 1000})
  return {source, notifier: new EmailChangeNotifier({send})}
}

function assertSafe(message, ...hidden) {
  const all = message.subject + '\n' + message.text
  for (const value of hidden) assert.equal(all.includes(value), false, `message shares "${value}"`)
  assert.doesNotMatch(all, /https?:\/\/|www\.|<a\s/i, 'no link')
  assert.doesNotMatch(all, /\b\d{4,}\b/, 'no code')
}

test('Kimlik alanı adres değişikliği olaylarını saklar', () => {
  assert.equal(realm.eventsEnabled, true)
  assert.ok(realm.enabledEventTypes.includes('UPDATE_EMAIL'))
  assert.ok(realm.eventsExpiration > 0)
})

test('ID-39-A tamamlanmış değişiklik eski kutuya tek ve bağlantısız uyarı gönderir', async () => {
  const keycloak = new LocalKeycloak()
  const {boxes, send} = mailboxes(OLD, NEW)
  const {source, notifier} = setup(keycloak, send)
  keycloak.pending('kc-1', NEW, 2000)
  keycloak.finished('kc-1', OLD, NEW, 3000)

  assert.equal(await notifier.drain(source), 1)
  // The same event read again sends nothing.
  assert.equal(await notifier.drain(source), 0)
  assert.equal(await notifier.handle(structuredClone(keycloak.events[1])), false)

  assert.equal(boxes.get(OLD).length, 1)
  assert.equal(boxes.get(NEW).length, 0)
  const [message] = boxes.get(OLD)
  assert.equal(message.to, OLD)
  assert.deepEqual(Object.keys(message).sort(), ['subject', 'text', 'to'])
  assert.equal(message.subject, emailChangedNotice('tr').subject)
  assertSafe(message, NEW, 'yeni.test', 'kc-1', 'action-token', 'key=')
  assert.equal(new URL(keycloak.requests[0].address).searchParams.get('type'), 'UPDATE_EMAIL')
})

test('ID-39-B beklemede kalan istek için uyarı gönderilmez', async () => {
  const keycloak = new LocalKeycloak()
  const {boxes, send} = mailboxes(OLD, NEW, OTHER_OLD, OTHER_NEW)
  const {source, notifier} = setup(keycloak, send)
  keycloak.pending('kc-2', OTHER_NEW, 2000)

  assert.equal(await notifier.drain(source), 0)
  for (const address of [OLD, NEW, OTHER_OLD, OTHER_NEW]) assert.equal(boxes.get(address).length, 0, address)

  // Even if a pending event reaches the notifier directly, it is ignored.
  for (const event of keycloak.events) assert.equal(await notifier.handle(event), false)
  assert.equal(await notifier.handle({type: 'UPDATE_EMAIL', error: 'expired_code',
    details: {previous_email: OTHER_OLD, updated_email: OTHER_NEW}}), false)
  assert.equal(boxes.get(OTHER_OLD).length, 0)
})

test('Gönderim hatası olayı yeniden denenebilir bırakır ve İngilizce metin de güvenlidir', async () => {
  let fail = true
  const sent = []
  const notifier = new EmailChangeNotifier({locale: 'en-GB', send: async message => {
    if (fail) throw new Error('smtp down')
    sent.push(message)
  }})
  const event = {id: 'e1', time: 1, type: 'UPDATE_EMAIL', details: {previous_email: OLD, updated_email: NEW}}
  await assert.rejects(notifier.handle(event), /Güvenlik bildirimi gönderilemedi/)
  fail = false
  assert.equal(await notifier.handle(event), true)
  assert.equal(sent.length, 1)
  assert.equal(sent[0].subject, emailChangedNotice('en').subject)
  assertSafe(sent[0], NEW, 'yeni.test')
})
