import assert from 'node:assert/strict'
import test from 'node:test'
import {SupportTickets, SupportError, supportTicketHandler, PRIORITY_SUPPORT, MAX_TITLE} from '../cloud/support.mjs'

const ISSUER = 'http://localhost:8080/realms/idpass'
const AUDIENCE = 'idpass-support'
const CLIENT = 'idpass-portal'
const NOW = Date.parse('2026-12-24T10:00:00.000Z')
const AYSE = '11111111-1822-4111-8111-000000000001'
const BORA = '22222222-1822-4222-8222-000000000002'

// Stands in for the server's token check. Only tokens in this map were signed by Keycloak.
function verifier(extra = {}) {
  const tokens = new Map([
    ['ayse-ok', {iss: ISSUER, aud: [AUDIENCE], azp: CLIENT, sub: AYSE, idp_tenant: 'acme'}],
    ['bora-ok', {iss: ISSUER, aud: AUDIENCE, azp: CLIENT, sub: BORA, idp_tenant: 'free-co'}],
    ...Object.entries(extra),
  ])
  const seen = []
  const verifyAccessToken = async token => {
    seen.push(token)
    if (!tokens.has(token)) throw new Error('bad signature')
    return tokens.get(token)
  }
  return {verifyAccessToken, seen}
}

// Stands in for the trusted billing record.
function billing(records) {
  const asked = []
  return {
    asked,
    records,
    find: async ({organization}) => {
      asked.push(organization)
      const value = records[organization]
      if (typeof value === 'function') return value()
      return value ?? null
    },
  }
}

function memoryQueue() {
  const tickets = []
  return {tickets, enqueue: async ticket => { tickets.push(ticket) }}
}

function setup({records, tokens, now = () => NOW, queue = memoryQueue()} = {}) {
  const {verifyAccessToken, seen} = verifier(tokens)
  const subscriptions = billing(records ?? {
    acme: {organization: 'acme', status: 'active', entitlements: [PRIORITY_SUPPORT], expiresAt: '2027-01-01T00:00:00.000Z'},
    'free-co': {organization: 'free-co', status: 'active', entitlements: [], expiresAt: null},
  })
  let n = 0
  const tickets = new SupportTickets({
    verifyAccessToken, subscriptions, queue, issuer: ISSUER, audience: AUDIENCE, clients: [CLIENT],
    now, newId: () => `ticket-${++n}`,
  })
  return {tickets, queue, subscriptions, seen}
}

const ask = {title: 'Giriş yapamıyorum', body: 'Kod gelmiyor.'}

test('ID-182-A: öncelikli destek paketi etkinse yeni talep öncelikli sıraya girer', async () => {
  const {tickets, queue, subscriptions} = setup()
  const result = await tickets.open({token: 'ayse-ok', ...ask})
  assert.deepEqual(result, {id: 'ticket-1', lane: 'priority', organization: 'acme', createdAt: '2026-12-24T10:00:00.000Z'})
  assert.equal(queue.tickets.length, 1)
  assert.equal(queue.tickets[0].lane, 'priority')
  assert.equal(queue.tickets[0].subject, AYSE)
  assert.deepEqual(subscriptions.asked, ['acme'])
  // The ticket never carries the session token.
  assert.ok(!JSON.stringify(queue.tickets[0]).includes('ayse-ok'))
})

test('ID-182-B: ücretsiz planda öncelik başlığı gönderilse de talep normal sırada kalır', async () => {
  const {tickets, queue} = setup()
  const handle = supportTicketHandler(tickets)
  const response = await handle(new Request('https://id.example/support/tickets', {
    method: 'POST',
    headers: {authorization: 'Bearer bora-ok', 'x-priority': 'high', 'content-type': 'application/json'},
    body: JSON.stringify({...ask, priority: 'high', lane: 'priority', plan: 'enterprise'}),
  }))
  assert.equal(response.status, 201)
  assert.equal((await response.json()).lane, 'normal')
  assert.equal(queue.tickets[0].lane, 'normal')
})

test('ID-182-B: abonelik yoksa veya etkin değilse talep normal sırada kalır', async () => {
  const {tickets, queue} = setup({records: {
    acme: {organization: 'acme', status: 'cancelled', entitlements: [PRIORITY_SUPPORT], expiresAt: null},
  }})
  assert.equal((await tickets.open({token: 'ayse-ok', ...ask})).lane, 'normal')
  const other = setup({records: {}})
  assert.equal((await other.tickets.open({token: 'ayse-ok', ...ask})).lane, 'normal')
  assert.equal(queue.tickets[0].lane, 'normal')
})

test('sınır: abonelik bittiği anda öncelik hakkı da biter', async () => {
  const end = '2026-12-24T10:00:00.000Z'
  const records = {acme: {organization: 'acme', status: 'active', entitlements: [PRIORITY_SUPPORT], expiresAt: end}}
  const before = setup({records, now: () => NOW - 1})
  assert.equal((await before.tickets.open({token: 'ayse-ok', ...ask})).lane, 'priority')
  const at = setup({records, now: () => NOW})
  assert.equal((await at.tickets.open({token: 'ayse-ok', ...ask})).lane, 'normal')
})

test('sınır: başlık uzunluğu sınırda kabul edilir, bir fazlası reddedilir', async () => {
  const {tickets, queue} = setup()
  await tickets.open({token: 'ayse-ok', title: 'a'.repeat(MAX_TITLE), body: 'x'})
  await assert.rejects(tickets.open({token: 'ayse-ok', title: 'a'.repeat(MAX_TITLE + 1), body: 'x'}),
    error => error instanceof SupportError && error.status === 400)
  await assert.rejects(tickets.open({token: 'ayse-ok', title: '   ', body: 'x'}),
    error => error instanceof SupportError && error.status === 400)
  assert.equal(queue.tickets.length, 1)
})

test('red: başka kurum adına talep açılamaz ve öncelik ödünç alınamaz', async () => {
  const {tickets, queue, subscriptions} = setup()
  await assert.rejects(tickets.open({token: 'bora-ok', organization: 'acme', ...ask}),
    error => error instanceof SupportError && error.status === 403)
  assert.deepEqual(subscriptions.asked, [])
  assert.equal(queue.tickets.length, 0)
})

test('red: doğrulanmamış oturum, yanlış uygulama ve kurumsuz kullanıcı talep açamaz', async () => {
  const {tickets, queue, seen} = setup({tokens: {
    'other-app': {iss: ISSUER, aud: AUDIENCE, azp: 'unknown-app', sub: AYSE, idp_tenant: 'acme'},
    'other-realm': {iss: 'http://evil/realms/x', aud: AUDIENCE, azp: CLIENT, sub: AYSE, idp_tenant: 'acme'},
    'other-aud': {iss: ISSUER, aud: 'idpass-account', azp: CLIENT, sub: AYSE, idp_tenant: 'acme'},
    'no-org': {iss: ISSUER, aud: AUDIENCE, azp: CLIENT, sub: AYSE},
  }})
  // A token that looks like a JWT but was not signed is refused.
  const forged = 'eyJhbGciOiJub25lIn0.eyJpZHBfdGVuYW50IjoiYWNtZSJ9.'
  const cases = [[forged, 401], ['other-realm', 401], ['other-aud', 401], ['other-app', 403], ['no-org', 403], ['', 401]]
  for (const [token, status] of cases) {
    await assert.rejects(tickets.open({token, ...ask}), error => error instanceof SupportError && error.status === status)
  }
  assert.ok(seen.includes(forged))
  assert.equal(queue.tickets.length, 0)
})

test('hata: abonelik kaydı yanıt vermezse veya bozuksa öncelik verilmez ve talep kaydedilmez', async () => {
  const broken = [
    () => { throw new Error('down') },
    {organization: 'acme'},
    {organization: 'acme', status: 'other', entitlements: [], expiresAt: null},
    {organization: 'acme', status: 'active', entitlements: PRIORITY_SUPPORT, expiresAt: null},
    {organization: 'acme', status: 'active', entitlements: [null, PRIORITY_SUPPORT], expiresAt: null},
    {organization: 'acme', status: 'cancelled', entitlements: {}, expiresAt: null},
    {organization: 'acme', status: 'active', entitlements: [], expiresAt: 'invalid'},
    {organization: 'free-co', status: 'active', entitlements: [PRIORITY_SUPPORT], expiresAt: null},
    {organization: 'acme', status: 'active', entitlements: [PRIORITY_SUPPORT], expiresAt: '2027-02-30T00:00:00.000Z'},
    {organization: 'acme', status: 'active', entitlements: [PRIORITY_SUPPORT], expiresAt: '2027-01-01T00:00:00'},
  ]
  for (const record of broken) {
    const {tickets, queue} = setup({records: {acme: record}})
    await assert.rejects(tickets.open({token: 'ayse-ok', ...ask}), error => error instanceof SupportError && error.status === 503)
    assert.equal(queue.tickets.length, 0)
  }
})

test('hata: kuyruk yazamazsa iç hata dışarı sızmaz', async () => {
  const queue = {enqueue: async () => { throw new Error('db password=secret') }}
  const {tickets} = setup({queue})
  const response = await supportTicketHandler(tickets)(new Request('https://id.example/support/tickets', {
    method: 'POST', headers: {authorization: 'Bearer ayse-ok'}, body: JSON.stringify(ask),
  }))
  assert.equal(response.status, 503)
  assert.ok(!(await response.text()).includes('secret'))
})

test('yarış: aynı anda gelen talepler kendi kurumunun hakkını alır', async () => {
  let releaseAcme
  const acmeGate = new Promise(resolve => { releaseAcme = resolve })
  const {tickets, queue} = setup({records: {
    // The paying organization's answer arrives last.
    acme: async () => {
      await acmeGate
      return {organization: 'acme', status: 'active', entitlements: [PRIORITY_SUPPORT], expiresAt: null}
    },
    'free-co': {organization: 'free-co', status: 'active', entitlements: [], expiresAt: null},
  }})
  const first = tickets.open({token: 'ayse-ok', ...ask})
  const second = tickets.open({token: 'bora-ok', ...ask})
  const third = tickets.open({token: 'bora-ok', ...ask})
  await new Promise(resolve => setImmediate(resolve))
  releaseAcme()
  const results = await Promise.all([first, second, third])
  assert.deepEqual(results.map(r => [r.organization, r.lane]), [['acme', 'priority'], ['free-co', 'normal'], ['free-co', 'normal']])
  assert.equal(new Set(results.map(r => r.id)).size, 3)
  assert.deepEqual(queue.tickets.map(t => [t.organization, t.lane]).sort(),
    [['acme', 'priority'], ['free-co', 'normal'], ['free-co', 'normal']])
})

test('yarış: abonelik iptal edildikten sonraki talep normal sıraya girer', async () => {
  const records = {acme: {organization: 'acme', status: 'active', entitlements: [PRIORITY_SUPPORT], expiresAt: null}}
  const {tickets} = setup({records})
  assert.equal((await tickets.open({token: 'ayse-ok', ...ask})).lane, 'priority')
  records.acme = {...records.acme, status: 'cancelled'}
  assert.equal((await tickets.open({token: 'ayse-ok', ...ask})).lane, 'normal')
})

test('üretimde kimlik numarası Node kripto kütüphanesinden gelir', async () => {
  const {verifyAccessToken} = verifier()
  const queue = memoryQueue()
  const tickets = new SupportTickets({
    verifyAccessToken, subscriptions: billing({}), queue, issuer: ISSUER, audience: AUDIENCE, clients: [CLIENT],
  })
  const result = await tickets.open({token: 'ayse-ok', ...ask})
  assert.match(result.id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
})

test('işleyici: yanlış yol, yöntem ve eksik giriş reddedilir', async () => {
  const {tickets, queue} = setup()
  const handle = supportTicketHandler(tickets)
  assert.equal((await handle(new Request('https://id.example/support/other', {method: 'POST'}))).status, 404)
  assert.equal((await handle(new Request('https://id.example/support/tickets'))).status, 405)
  assert.equal((await handle(new Request('https://id.example/support/tickets', {method: 'POST', body: JSON.stringify(ask)}))).status, 401)
  assert.equal((await handle(new Request('https://id.example/support/tickets', {
    method: 'POST', headers: {authorization: 'Bearer ayse-ok'}, body: '{bozuk',
  }))).status, 400)
  assert.equal(queue.tickets.length, 0)
})

const ticketUrl = 'https://id.example/support/tickets'
function streamed(chunks, headers) {
  const events = []
  const body = new ReadableStream({
    pull(controller) {
      events.push('read')
      if (chunks.length) controller.enqueue(chunks.shift())
      else controller.close()
    },
    cancel() { events.push('cancel') },
  }, {highWaterMark: 0})
  return {request: new Request(ticketUrl, {method: 'POST', body, duplex: 'half', headers}), events}
}

test('Kimlik doğrulanmadan istek gövdesi okunmaz', async () => {
  const {tickets, subscriptions, queue, seen} = setup()
  const handle = supportTicketHandler(tickets)
  for (const headers of [{}, {authorization: 'Bearer'}, {authorization: 'Basic other'},
    {authorization: 'Bearer a,b'}, {authorization: 'Bearer unknown-token'}]) {
    const {request, events} = streamed([new Uint8Array([0xff])], headers)
    const response = await handle(request)
    assert.equal(response.status, 401)
    assert.deepEqual(events, ['cancel'])
    assert.equal(response.headers.get('location'), null)
  }
  assert.deepEqual(seen, ['unknown-token'])
  assert.deepEqual(subscriptions.asked, [])
  assert.deepEqual(queue.tickets, [])
})

test('Boyut sınırını aşan akış başlığa güvenmeden durdurulur', async () => {
  const {tickets, subscriptions, queue} = setup()
  const handle = supportTicketHandler(tickets)
  for (const length of [undefined, '5', '65537']) {
    const headers = {authorization: 'Bearer ayse-ok'}
    if (length) headers['content-length'] = length
    const {request, events} = streamed([
      new Uint8Array(32 * 1024).fill(32), new Uint8Array(32 * 1024 + 1).fill(32),
      new TextEncoder().encode(JSON.stringify(ask)),
    ], headers)
    assert.equal((await handle(request)).status, 413)
    assert.deepEqual(events, length === '65537' ? ['cancel'] : ['read', 'read', 'cancel'])
  }
  assert.deepEqual(subscriptions.asked, [])
  assert.deepEqual(queue.tickets, [])
})

test('Sınırdaki geçerli istek bölünmüş Türkçe karakterle bir kez kaydedilir', async () => {
  const {tickets, queue, seen} = setup()
  const bytes = new TextEncoder().encode(JSON.stringify(ask))
  const first = bytes.findIndex(byte => byte >= 128) + 1
  const {request} = streamed([
    bytes.slice(0, first), bytes.slice(first), new Uint8Array(65536 - bytes.length).fill(32),
  ], {authorization: 'Bearer ayse-ok'})
  const response = await supportTicketHandler(tickets)(request)
  assert.equal(response.status, 201)
  assert.deepEqual(seen, ['ayse-ok'])
  assert.equal(queue.tickets.length, 1)
  assert.equal(queue.tickets[0].title, ask.title)
})

test('Eksik abonelik veya hatalı hak listesi HTTP 503 döndürür', async () => {
  for (const acme of [
    {organization: 'acme'},
    {organization: 'acme', status: 'active', entitlements: 'priority-support', expiresAt: null},
  ]) {
    const {tickets, queue} = setup({records: {acme}})
    const response = await supportTicketHandler(tickets)(new Request(ticketUrl, {
      method: 'POST', headers: {authorization: 'Bearer ayse-ok'}, body: JSON.stringify(ask),
    }))
    assert.equal(response.status, 503)
    assert.deepEqual(queue.tickets, [])
  }
})

test('Geçersiz UTF-8 verisi başlığa veya açıklamaya dönüşmez', async () => {
  const {tickets, queue} = setup()
  const encode = value => new TextEncoder().encode(value)
  const {request} = streamed([
    encode('{"title":"test","body":"'), new Uint8Array([0xff]), encode('"}'),
  ], {authorization: 'Bearer ayse-ok'})
  assert.equal((await supportTicketHandler(tickets)(request)).status, 400)
  assert.deepEqual(queue.tickets, [])
})
