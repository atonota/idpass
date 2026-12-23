import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createServer as createHttp} from 'node:http'
import {createServer as createTcp} from 'node:net'
import test from 'node:test'
import {KeycloakAdmin, MemoryDeviceRegistry, NewDeviceAlerts, SmtpMailer} from '@atonota/idpass/alerts'

const realm = 'idpass-local'
const token = 'service-token'
const laptop = 'Mozilla/5.0 (Macintosh) Firefox/140.0'
const unknown = 'Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0'

// Every case opens its own Keycloak stand-in and its own local inbox.
// The high risk case and the routine refresh case share nothing.
async function trial(events) {
  const inbox = []
  const smtp = createTcp(socket => {
    socket.setEncoding('utf8')
    let data = false, buffer = ''
    socket.write('220 local inbox\r\n')
    socket.on('data', chunk => {
      buffer += chunk
      if (data) {
        const end = buffer.indexOf('\r\n.\r\n')
        if (end < 0) return
        inbox.push(buffer.slice(0, end))
        buffer = buffer.slice(end + 5)
        data = false
        socket.write('250 stored\r\n')
      }
      let index
      while (!data && (index = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, index)
        buffer = buffer.slice(index + 2)
        if (line === 'DATA') { data = true; socket.write('354 go\r\n') }
        else if (line === 'QUIT') socket.end('221 bye\r\n')
        else socket.write('250 ok\r\n')
      }
    })
  })
  const keycloak = createHttp((request, response) => {
    if (request.headers.authorization !== 'Bearer ' + token) return response.writeHead(401).end()
    const url = new URL(request.url, 'http://localhost')
    let body
    if (url.pathname === `/admin/realms/${realm}/events`) {
      // Keycloak returns only the requested types, newest first.
      const types = url.searchParams.getAll('type')
      body = events.filter(event => types.includes(event.type)).reverse()
    } else if (url.pathname === `/admin/realms/${realm}/users/u-1`) {
      body = {id: 'u-1', email: 'ayse@example.test', emailVerified: true}
    } else {
      return response.writeHead(404).end()
    }
    response.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(body))
  })
  await Promise.all([new Promise(ok => smtp.listen(0, '127.0.0.1', ok)), new Promise(ok => keycloak.listen(0, '127.0.0.1', ok))])
  const admin = new KeycloakAdmin({url: `http://127.0.0.1:${keycloak.address().port}/`, realm, token: async () => token})
  const mailer = new SmtpMailer({host: '127.0.0.1', port: smtp.address().port, from: 'no-reply@idpass.local'})
  return {
    alerts: new NewDeviceAlerts({keycloak: admin, mailer, registry: new MemoryDeviceRegistry()}),
    inbox,
    close: () => Promise.all([new Promise(ok => smtp.close(ok)), new Promise(ok => keycloak.close(ok))]),
  }
}

const event = (id, type, userAgent, ipAddress, minute) => ({
  id, type, userId: 'u-1', ipAddress, time: Date.UTC(2026, 11, 23, 9, minute),
  sessionId: 'session-' + id, details: {user_agent: userAgent, code_id: 'code-' + id, refresh_token_id: 'refresh-' + id},
})

const decode = raw => {
  const [head, body] = raw.split('\r\n\r\n')
  const subject = head.match(/^Subject: =\?UTF-8\?B\?([^?]+)\?=$/m)
  return {head, subject: Buffer.from(subject[1], 'base64').toString('utf8'), text: Buffer.from(body.replace(/\r\n/g, ''), 'base64').toString('utf8')}
}

test('ID-121-A yüksek riskli yeni oturum hesap sahibine tek inceleme uyarısı gönderir', async () => {
  const risky = event('e-2', 'LOGIN', unknown, '198.51.100.23', 5)
  const box = await trial([event('e-1', 'LOGIN', laptop, '203.0.113.7', 0), risky, {...risky}])
  try {
    const results = await box.alerts.poll()
    assert.deepEqual(results.map(r => [r.result, r.risk]), [['first-device', 'low'], ['alerted', 'high'], ['duplicate', undefined]])
    assert.deepEqual((await box.alerts.poll()).map(r => r.result), ['duplicate', 'duplicate', 'duplicate'])
    // One risk event, one notice.
    assert.equal(box.inbox.length, 1)
    const mail = decode(box.inbox[0])
    assert.match(mail.head, /^To: <ayse@example\.test>$/m)
    assert.match(mail.text, /Bu girişi inceleyin\./)
    assert.match(mail.text, /Chrome\/142\.0/)
    // Safe view: the address is shortened, and no link, session, code or token reaches the mail.
    assert.match(mail.text, /IP adresi: 198\.51\.100\.x/)
    assert.doesNotMatch(mail.text, /198\.51\.100\.23/)
    assert.doesNotMatch(mail.text, /https?:\/\//)
    for (const secret of [token, 'session-e-2', 'code-e-2', 'refresh-e-2', 'u-1']) assert.ok(!box.inbox[0].includes(secret))
  } finally {
    await box.close()
  }
})

test('ID-121-B düşük riskli rutin yenileme gereksiz uyarı göndermez', async () => {
  const box = await trial([
    event('e-1', 'LOGIN', laptop, '203.0.113.7', 0),
    event('r-1', 'REFRESH_TOKEN', laptop, '203.0.113.7', 5),
    event('r-2', 'REFRESH_TOKEN', laptop, '203.0.113.99', 10),
    event('e-3', 'LOGIN', laptop, '203.0.113.7', 15),
  ])
  try {
    const results = await box.alerts.poll()
    assert.deepEqual(results.map(r => [r.result, r.risk]), [['first-device', 'low'], ['routine', 'low'], ['routine', 'low'], ['known', 'low']])
    assert.equal(box.inbox.length, 0)
    // A refresh does not teach a new device, so a later new sign-in still alerts.
    assert.equal((await box.alerts.handle(event('e-4', 'LOGIN', laptop, '203.0.113.99', 20))).result, 'alerted')
    assert.equal(box.inbox.length, 1)
  } finally {
    await box.close()
  }
})

test('ID-121 Keycloak yenileme olaylarını da saklar', () => {
  const config = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
  assert.ok(config.enabledEventTypes.includes('LOGIN'))
  assert.ok(config.enabledEventTypes.includes('REFRESH_TOKEN'))
})
