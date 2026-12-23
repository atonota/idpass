import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createServer as createHttp} from 'node:http'
import {createServer as createTcp} from 'node:net'
import test from 'node:test'
import {KeycloakAdmin, MemoryDeviceRegistry, NewDeviceAlerts, SmtpMailer} from '@atonota/idpass/alerts'

const realm = 'idpass-local'
const token = 'service-token'
const browserA = 'Mozilla/5.0 (Macintosh) Firefox/140.0'
const browserB = 'Mozilla/5.0 (Windows NT 10.0) Chrome/142.0'

// Each case opens its own Keycloak stand-in and local inbox. Nothing is shared between cases.
async function sandbox({users, events}) {
  const inbox = []
  const smtp = createTcp(socket => {
    socket.setEncoding('utf8')
    let data = false, body = '', buffer = ''
    socket.write('220 local inbox\r\n')
    socket.on('data', chunk => {
      buffer += chunk
      if (data) {
        const end = buffer.indexOf('\r\n.\r\n')
        if (end < 0) return
        body = buffer.slice(0, end)
        buffer = buffer.slice(end + 5)
        inbox.push(body)
        data = false
        socket.write('250 stored\r\n')
      }
      let index
      while (!data && (index = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, index)
        buffer = buffer.slice(index + 2)
        if (line.startsWith('EHLO')) socket.write('250-local\r\n250 8BITMIME\r\n')
        else if (line === 'DATA') { data = true; socket.write('354 go\r\n') }
        else if (line === 'QUIT') { socket.end('221 bye\r\n') }
        else socket.write('250 ok\r\n')
      }
    })
  })
  const requests = []
  const keycloak = createHttp((request, response) => {
    requests.push(request.url)
    if (request.headers.authorization !== 'Bearer ' + token) {
      response.writeHead(401).end()
      return
    }
    const url = new URL(request.url, 'http://localhost')
    const user = url.pathname.match(/^\/admin\/realms\/idpass-local\/users\/([^/]+)$/)
    let body
    if (url.pathname === '/admin/realms/idpass-local/events' && url.searchParams.get('type') === 'LOGIN') {
      body = [...events].reverse()
    } else if (user && users[decodeURIComponent(user[1])]) {
      body = users[decodeURIComponent(user[1])]
    } else {
      response.writeHead(404).end()
      return
    }
    response.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(body))
  })
  await Promise.all([new Promise(ok => smtp.listen(0, '127.0.0.1', ok)), new Promise(ok => keycloak.listen(0, '127.0.0.1', ok))])
  const admin = new KeycloakAdmin({url: `http://127.0.0.1:${keycloak.address().port}/`, realm, token: async () => token})
  const mailer = new SmtpMailer({host: '127.0.0.1', port: smtp.address().port, from: 'no-reply@idpass.local'})
  const alerts = new NewDeviceAlerts({keycloak: admin, mailer, registry: new MemoryDeviceRegistry()})
  return {
    alerts, inbox, requests, admin, mailer,
    close: () => Promise.all([new Promise(ok => smtp.close(ok)), new Promise(ok => keycloak.close(ok))]),
  }
}

const login = (id, userId, userAgent, ipAddress = '203.0.113.7', extra = {}) => ({
  id, type: 'LOGIN', userId, ipAddress, time: Date.UTC(2026, 11, 23, 11, 46),
  sessionId: 'session-' + id, details: {user_agent: userAgent, code_id: 'code-' + id, auth_method: 'openid-connect'}, ...extra,
})

const decode = raw => {
  const [head, body] = raw.split('\r\n\r\n')
  const subject = head.match(/^Subject: =\?UTF-8\?B\?([^?]+)\?=$/m)
  return {head, subject: Buffer.from(subject[1], 'base64').toString('utf8'), text: Buffer.from(body.replace(/\r\n/g, ''), 'base64').toString('utf8')}
}

test('ID-82-A yeni tarayıcıdan giriş yerel kutuda bir bildirim oluşturur', async () => {
  const box = await sandbox({
    users: {'u-1': {id: 'u-1', email: 'ayse@example.test', emailVerified: true}},
    events: [login('e-1', 'u-1', browserA), login('e-2', 'u-1', browserB)],
  })
  try {
    const results = await box.alerts.poll()
    assert.deepEqual(results.map(r => r.result), ['first-device', 'alerted'])
    assert.equal(box.inbox.length, 1)
    const mail = decode(box.inbox[0])
    assert.match(mail.head, /^To: <ayse@example\.test>$/m)
    assert.equal(mail.subject, 'Hesabınıza yeni bir cihazdan giriş yapıldı')
    assert.match(mail.text, /23 Aralık 2026 Çarşamba/)
    assert.match(mail.text, /Chrome\/142\.0/)
    assert.doesNotMatch(mail.text, /https?:\/\//)
    for (const secret of [token, 'session-e-2', 'code-e-2']) assert.ok(!box.inbox[0].includes(secret) && !mail.text.includes(secret))
    assert.ok(box.requests.every(url => !url.includes(token)))
  } finally {
    await box.close()
  }
})

test('ID-82-B aynı olayın tekrarı yinelenen uyarı oluşturmaz', async () => {
  const repeated = login('e-2', 'u-1', browserB)
  const box = await sandbox({
    users: {'u-1': {id: 'u-1', email: 'ayse@example.test', emailVerified: true}},
    events: [login('e-1', 'u-1', browserA), repeated, {...repeated}],
  })
  try {
    assert.deepEqual((await box.alerts.poll()).map(r => r.result), ['first-device', 'alerted', 'duplicate'])
    assert.deepEqual((await box.alerts.poll()).map(r => r.result), ['duplicate', 'duplicate', 'duplicate'])
    const again = await Promise.all([box.alerts.handle({...repeated}), box.alerts.handle({...repeated})])
    assert.deepEqual(again.map(r => r.result), ['duplicate', 'duplicate'])
    assert.equal(box.inbox.length, 1)
  } finally {
    await box.close()
  }
})

test('ID-82 eşzamanlı gelen aynı yeni olay tek uyarı gönderir', async () => {
  const box = await sandbox({users: {'u-1': {id: 'u-1', email: 'ayse@example.test', emailVerified: true}}, events: []})
  try {
    await box.alerts.handle(login('e-1', 'u-1', browserA))
    const event = login('e-2', 'u-1', browserB)
    const results = await Promise.all([box.alerts.handle(event), box.alerts.handle({...event})])
    assert.deepEqual(results.map(r => r.result).sort(), ['alerted', 'duplicate'])
    assert.equal(box.inbox.length, 1)
  } finally {
    await box.close()
  }
})

test('ID-82 tanımsız cihaz olayı ayrılır ve uyarı göndermez', async () => {
  const box = await sandbox({
    users: {'u-1': {id: 'u-1', email: 'ayse@example.test', emailVerified: true}},
    events: [login('e-1', 'u-1', browserA), login('e-2', 'u-1', undefined, '')],
  })
  try {
    assert.deepEqual((await box.alerts.poll()).map(r => r.result), ['first-device', 'undefined-device'])
    assert.equal(box.inbox.length, 0)
  } finally {
    await box.close()
  }
})

test('ID-82 doğrulanmamış adrese uyarı gönderilmez', async () => {
  const box = await sandbox({
    users: {
      'u-2': {id: 'u-2', email: 'mehmet@example.test', emailVerified: false},
      'u-3': {id: 'u-3', email: 'x@example.test\r\nBcc: y@example.test', emailVerified: true},
    },
    events: [login('e-1', 'u-2', browserA), login('e-2', 'u-2', browserB), login('e-3', 'u-3', browserA), login('e-4', 'u-3', browserB)],
  })
  try {
    assert.deepEqual((await box.alerts.poll()).map(r => r.result), ['first-device', 'unverified', 'first-device', 'unverified'])
    assert.equal(box.inbox.length, 0)
  } finally {
    await box.close()
  }
})

test('ID-82 gönderim düşerse olay sonra yeniden denenir', async () => {
  const box = await sandbox({users: {'u-1': {id: 'u-1', email: 'ayse@example.test', emailVerified: true}}, events: []})
  try {
    let failures = 1
    const flaky = {send: message => failures-- > 0 ? Promise.reject(new Error('down')) : box.mailer.send(message)}
    const alerts = new NewDeviceAlerts({keycloak: box.admin, mailer: flaky, registry: new MemoryDeviceRegistry()})
    await alerts.handle(login('e-1', 'u-1', browserA))
    const event = login('e-2', 'u-1', browserB)
    await assert.rejects(alerts.handle(event), /Uyarı gönderilemedi/)
    assert.equal(box.inbox.length, 0)
    assert.equal((await alerts.handle({...event})).result, 'alerted')
    assert.equal(box.inbox.length, 1)
  } finally {
    await box.close()
  }
})

test('ID-82 Keycloak giriş olaylarını saklar ve kaynak değişmez', () => {
  const config = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
  assert.equal(config.eventsEnabled, true)
  assert.ok(config.enabledEventTypes.includes('LOGIN'))
  const client = config.clients.find(c => c.clientId === 'idpass-alerts')
  assert.equal(client.serviceAccountsEnabled, true)
  assert.equal(client.secret, undefined)
  assert.equal(client.standardFlowEnabled, false)
  const account = config.users.find(u => u.serviceAccountClientId === 'idpass-alerts')
  assert.deepEqual(account.clientRoles['realm-management'].sort(), ['view-events', 'view-users'])
})
