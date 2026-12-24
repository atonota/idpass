import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {connect, createServer} from 'node:net'
import test from 'node:test'
import {SmtpMailer} from '@atonota/idpass/alerts'
import {MailQueue, MailRelay, linkDeadline} from '@atonota/idpass/mailqueue'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url)))
const lifespan = realm.actionTokenGeneratedByUserLifespan * 1000
const start = Date.UTC(2026, 11, 23, 9, 0, 0)

// Each case opens its own mail server stand-in, its own relay, its own queue and its own clock.
// The delayed but valid link and the link that expires in the queue share nothing.
async function trial() {
  const inbox = []
  const state = {up: false, now: start}
  const server = createServer(socket => {
    socket.setEncoding('utf8')
    if (!state.up) return socket.end('421 kapalı\r\n')
    let data = false, buffer = ''
    socket.write('220 yerel kutu\r\n')
    socket.on('data', chunk => {
      buffer += chunk
      if (data) {
        const end = buffer.indexOf('\r\n.\r\n')
        if (end < 0) return
        inbox.push(buffer.slice(0, end).replace(/^\.\./gm, '.'))
        buffer = buffer.slice(end + 5)
        data = false
        socket.write('250 saklandı\r\n')
      }
      let index
      while (!data && (index = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, index)
        buffer = buffer.slice(index + 2)
        if (line === 'DATA') { data = true; socket.write('354 devam\r\n') }
        else if (line === 'QUIT') socket.end('221 güle güle\r\n')
        else socket.write('250 tamam\r\n')
      }
    })
  })
  await new Promise(ok => server.listen(0, '127.0.0.1', ok))
  const transport = new SmtpMailer({host: '127.0.0.1', port: server.address().port, from: 'no-reply@idpass.local'})
  const queue = new MailQueue({transport, now: () => state.now})
  const relay = new MailRelay({queue, retryMs: 0})
  const {port} = await relay.listen(0, '127.0.0.1')
  return {
    inbox, state, queue, relay, port,
    async close() {
      await relay.close()
      await new Promise(ok => server.close(ok))
    },
  }
}

// The token Keycloak puts in a reset or sign-in link. Only the expiry matters here.
function actionToken(issuedAt) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const exp = Math.floor((issuedAt + lifespan) / 1000)
  return part({alg: 'HS512', typ: 'JWT'}) + '.' + part({exp, iat: Math.floor(issuedAt / 1000), typ: 'reset-credentials'}) + '.c2lnbmF0dXJl'
}

// Keycloak writes a text part and a quoted-printable HTML part, as Jakarta Mail does.
function keycloakMessage(token) {
  const link = `http://localhost:8080/realms/idpass-local/login-actions/action-token?key=${token}&client_id=idpass-local&tab_id=Ab1`
  const html = `<p>Parolanızı sıfırlayın.</p><a href="${link.replace(/&/g, '&amp;')}">Parolayı sıfırla</a>`
  const qp = html.replace(/=/g, '=3D').replace(/.{70}/g, '$&=\r\n')
  return {
    link,
    data: [
      'From: idpass <no-reply@idpass.local>',
      'To: ayse@example.test',
      'Subject: Parola sıfırlama',
      'MIME-Version: 1.0',
      'Content-Type: multipart/alternative; boundary="sinir"',
      '',
      '--sinir',
      'Content-Type: text/plain; charset=UTF-8',
      'Content-Transfer-Encoding: base64',
      '',
      Buffer.from('Parolanızı sıfırlayın: ' + link).toString('base64'),
      '--sinir',
      'Content-Type: text/html; charset=UTF-8',
      'Content-Transfer-Encoding: quoted-printable',
      '',
      qp,
      '--sinir--',
      '',
    ].join('\r\n'),
  }
}

// Sends the message to the relay the same way Keycloak talks to its mail server.
function keycloakSends(port, data) {
  return new Promise((resolve, reject) => {
    const socket = connect(port, '127.0.0.1')
    socket.setEncoding('utf8')
    const steps = ['EHLO keycloak', 'MAIL FROM:<no-reply@idpass.local>', 'RCPT TO:<ayse@example.test>', 'DATA',
      data.replace(/^\./gm, '..') + '\r\n.', 'QUIT']
    const codes = []
    let buffer = ''
    socket.on('data', chunk => {
      buffer += chunk
      let index
      while ((index = buffer.indexOf('\r\n')) >= 0) {
        codes.push(Number(buffer.slice(0, 3)))
        buffer = buffer.slice(index + 2)
        const next = steps.shift()
        if (next !== undefined) socket.write(next + '\r\n')
      }
    })
    socket.on('error', reject)
    socket.on('close', () => resolve(codes))
  })
}

test('ID-126-A gecikmiş ama geçerli bağlantı kullanıcıya çalışır halde ulaşır', async () => {
  const run = await trial()
  try {
    const {link, data} = keycloakMessage(actionToken(start))
    const codes = await keycloakSends(run.port, data)
    assert.deepEqual(codes, [220, 250, 250, 250, 354, 250, 221])
    // The mail server is down, so the message waits in the queue.
    assert.deepEqual(await run.relay.deliver(), {sent: 0, expired: 0, failed: 1})
    assert.equal(run.queue.size, 1)
    assert.equal(run.inbox.length, 0)

    // Ten minutes later the server is back. The 15 minute link is still valid and goes out.
    run.state.now = start + 10 * 60 * 1000
    run.state.up = true
    assert.deepEqual(await run.relay.deliver(), {sent: 1, expired: 0, failed: 0})
    assert.equal(run.queue.size, 0)
    assert.equal(run.inbox.length, 1)
    const received = run.inbox[0]
    assert.ok(linkDeadline(received) > run.state.now, 'ulaşan bağlantının süresi dolmamış olmalı')
    assert.ok(received.includes(Buffer.from('Parolanızı sıfırlayın: ' + link).toString('base64')), 'aynı bağlantı değişmeden ulaşmalı')
  } finally {
    await run.close()
  }
})

test('ID-126-B kuyrukta süresi biten bağlantı gönderilmez', async () => {
  const run = await trial()
  try {
    const {data} = keycloakMessage(actionToken(start))
    assert.deepEqual(await keycloakSends(run.port, data), [220, 250, 250, 250, 354, 250, 221])
    assert.deepEqual(await run.relay.deliver(), {sent: 0, expired: 0, failed: 1})
    assert.equal(run.queue.size, 1)

    // Sixteen minutes later the server is back, but the 15 minute link already expired.
    run.state.now = start + 16 * 60 * 1000
    run.state.up = true
    assert.deepEqual(await run.relay.deliver(), {sent: 0, expired: 1, failed: 0})
    assert.equal(run.queue.size, 0)
    assert.equal(run.inbox.length, 0)

    // A message that arrives already expired is never queued.
    assert.deepEqual(await keycloakSends(run.port, keycloakMessage(actionToken(start)).data), [220, 250, 250, 250, 354, 250, 221])
    assert.deepEqual(await run.relay.deliver(), {sent: 0, expired: 0, failed: 0})
    assert.equal(run.inbox.length, 0)
  } finally {
    await run.close()
  }
})

test('ID-126 bağlantısız ileti ve okunamayan bağlantı', () => {
  assert.equal(linkDeadline('Subject: Uyarı\r\n\r\nBu iletide bağlantı yoktur.'), null)
  assert.equal(linkDeadline('Subject: x\r\n\r\nhttp://k/realms/r/login-actions/action-token?key=bozuk'), 0)
  const queue = new MailQueue({transport: {relay: async () => {}}, now: () => start})
  assert.deepEqual(queue.add({to: 'ayse@example.test', data: 'Subject: Uyarı\r\n\r\nBağlantı yok.'}), {queued: 1, expired: 0})
  assert.deepEqual(queue.add({to: 'ayse@example.test', data: 'Subject: x\r\n\r\nhttp://k/realms/r/login-actions/action-token?key=bozuk'}), {queued: 0, expired: 1})
})

test('Aktarıcı yalnız aynı makineden posta alır', async () => {
  const queue = new MailQueue({transport: {relay: async () => {}}})
  const relay = new MailRelay({queue})
  try {
    await assert.rejects(async () => relay.listen(0, '192.0.2.1'), /yerel/)
  } finally {
    await relay.close()
  }
})

test('Kuyruk alıcı, ileti ve bayt sınırını aşamaz', async () => {
  const queue = new MailQueue({transport: {relay: async () => {}}, maxMessages: 2, maxBytes: 8})
  const mail = {to: 'a@example.test', data: 'ççç'}
  assert.throws(() => queue.add({...mail, to: [mail.to, mail.to]}), /alıcı/)
  queue.add(mail)
  assert.throws(() => queue.add(mail), {code: 'QUEUE_FULL'})
  queue.add({...mail, data: 'x'})
  assert.throws(() => queue.add({...mail, data: 'x'}), {code: 'QUEUE_FULL'})
  assert.equal(queue.size, 2)
  await queue.flush()
  assert.equal(queue.add(mail).queued, 1)
})

test('Gönderim sürerken gelen ileti aynı turda gider', async () => {
  const sent = []
  let release
  const first = new Promise(resolve => { release = resolve })
  const queue = new MailQueue({transport: {relay: async ({data}) => {
    sent.push(data)
    if (data === 'ilk') await first
  }}})
  const to = 'a@example.test'
  queue.add({to, data: 'ilk'})
  const pending = queue.flush()
  await Promise.resolve()
  assert.deepEqual(sent, ['ilk'])
  queue.add({to, data: 'ikinci'})
  release()
  assert.equal(queue.flush(), pending)
  assert.equal((await pending).sent, 2)
  assert.deepEqual(sent, ['ilk', 'ikinci'])
})

test('Dinleme ayarları bağlantı noktası yerine geçemez', async () => {
  const queue = new MailQueue({transport: {relay: async () => {}}})
  for (const port of [{port: 0, host: '127.0.0.1'}, '1025', -1, 65536, 1.5]) {
    const relay = new MailRelay({queue})
    try {
      await assert.rejects(relay.listen(port), /bağlantı noktası/)
    } finally {
      await relay.close()
    }
  }
})

test('Kuyruk dolunca gönderen geçici hata alır', async () => {
  const queue = new MailQueue({transport: {relay: async () => {}}, maxMessages: 1})
  const relay = new MailRelay({queue})
  const {port} = await relay.listen(0)
  try {
    queue.add({to: 'a@example.test', data: 'Bekleyen ileti'})
    assert.deepEqual(await keycloakSends(port, 'Subject: test\r\n\r\nTest'), [220, 250, 250, 250, 354, 452, 221])
    assert.equal(queue.size, 1)
  } finally {
    await relay.close()
  }
})

test('IP-S08 Posta sunucusu dönünce yalnız yeni bağlantı bir kez ulaşır', async t => {
  const run = await trial()
  t.after(() => run.close())
  const old = keycloakMessage(actionToken(start))
  await keycloakSends(run.port, old.data)
  assert.equal((await run.relay.deliver()).failed, 1)
  run.state.now = start + lifespan / 2
  const current = keycloakMessage(actionToken(run.state.now))
  await keycloakSends(run.port, current.data)
  assert.equal((await run.relay.deliver()).failed, 2)
  assert.equal(run.queue.size, 2)
  run.state.now = start + lifespan + 1000
  run.state.up = true
  assert.deepEqual(await run.relay.deliver(), {sent: 1, expired: 1, failed: 0})
  assert.deepEqual(await run.relay.deliver(), {sent: 0, expired: 0, failed: 0})
  assert.equal(run.inbox.length, 1)
  assert.equal(linkDeadline(run.inbox[0]), linkDeadline(current.data))
  assert.ok(linkDeadline(run.inbox[0]) > run.state.now)
})
