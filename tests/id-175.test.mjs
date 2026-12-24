// ID-175: Yoğun müşterinin trafiğini ayırın.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {TenantTraffic, isolatedHandler, TENANT_HEADER} from '../cloud/isolation.mjs'

const ISSUER = 'https://id.example.test/realms/idpass'
const AUDIENCE = 'idpass-api'

// Sunucunun güvenilir belirteç denetimi testte temsil edilir.
// Yalnız bu tabloda olan belirteç doğrulanır. Diğer her şey reddedilir.
const CLAIMS = {
  'ada-token': {iss: ISSUER, aud: AUDIENCE, sub: 'ada-user', azp: 'ada-app', idp_tenant: 'ada'},
  'bora-token': {iss: ISSUER, aud: [AUDIENCE, 'other'], sub: 'bora-user', azp: 'bora-app', idp_tenant: 'bora'},
  'foreign-issuer': {iss: 'https://evil.example.test/realms/x', aud: AUDIENCE, sub: 'x', azp: 'x', idp_tenant: 'ada'},
  'no-tenant': {iss: ISSUER, aud: AUDIENCE, sub: 'nobody', azp: 'app'},
  'two-tenants': {iss: ISSUER, aud: AUDIENCE, sub: 'two', azp: 'app', idp_tenant: ['ada', 'bora']},
  'wrong-audience': {iss: ISSUER, aud: 'another-api', sub: 'ada-user', azp: 'ada-app', idp_tenant: 'ada'},
}

function setup({max = 3, windowSeconds = 60, delay = 0} = {}) {
  let clock = 0
  const verified = []
  const verifyAccessToken = async token => {
    if (delay) await new Promise(resolve => setTimeout(resolve, delay * Math.random()))
    verified.push(token)
    const claims = CLAIMS[token]
    if (!claims) throw new Error('imza geçersiz')
    return structuredClone(claims)
  }
  const traffic = new TenantTraffic(
    {verifyAccessToken, issuer: ISSUER, audience: AUDIENCE, max, windowSeconds},
    {now: () => clock},
  )
  const calls = []
  const handler = isolatedHandler(traffic, async (request, context) => {
    calls.push(context)
    return new Response('ok', {status: 200})
  })
  const send = (token, headers = {}) => handler(new Request('https://id.example.test/login', {
    headers: token === undefined ? headers : {authorization: `Bearer ${token}`, ...headers},
  }))
  return {send, calls, verified, traffic, tick: ms => { clock += ms }}
}

test('ID-175-A: Ada sınırda iken Bora girişi etkilenmez', async () => {
  const {send, calls} = setup({max: 3})
  for (let i = 0; i < 3; i++) assert.equal((await send('ada-token')).status, 200)

  const blocked = await send('ada-token')
  assert.equal(blocked.status, 429)
  assert.equal(blocked.headers.get('retry-after'), '60')
  assert.deepEqual(await blocked.json(), {error: 'Çok fazla istek', retryAfter: 60})

  for (let i = 0; i < 3; i++) {
    const answer = await send('bora-token')
    assert.equal(answer.status, 200)
  }
  assert.equal(calls.length, 6)
  assert.deepEqual(calls.slice(3).map(context => context.tenant), ['bora', 'bora', 'bora'])
  assert.equal(calls[3].client, 'bora-app')
  assert.equal(calls[3].subject, 'bora-user')
})

test('ID-175-B: Ada başka kurum başlığı gönderse de Ada sınırı korunur', async () => {
  const {send, calls} = setup({max: 3})
  for (let i = 0; i < 3; i++) assert.equal((await send('ada-token')).status, 200)

  const answer = await send('ada-token', {[TENANT_HEADER]: 'bora'})
  assert.equal(answer.status, 429)
  assert.equal(answer.headers.get('retry-after'), '60')
  assert.equal(calls.length, 3)

  // Bora'nın hakkı Ada'nın denemesiyle azalmadı.
  for (let i = 0; i < 3; i++) assert.equal((await send('bora-token')).status, 200)
  assert.equal((await send('bora-token')).status, 429)
})

test('Sınır altındaki Ada başka kurumun başlığıyla istek gönderirse reddedilir', async () => {
  const {send, calls} = setup({max: 2})
  const refused = await send('ada-token', {[TENANT_HEADER]: 'bora'})
  assert.equal(refused.status, 403)
  assert.equal(calls.length, 0)

  // Reddedilen deneme Ada'nın hakkından düşer, Bora'nın hakkından düşmez.
  assert.equal((await send('ada-token')).status, 200)
  assert.equal((await send('ada-token')).status, 429)
  assert.equal((await send('bora-token')).status, 200)
  assert.equal((await send('bora-token')).status, 200)

  // Kendi kurumunu yazan başlık sorun değildir.
  const own = setup({max: 2})
  assert.equal((await own.send('ada-token', {[TENANT_HEADER]: 'ada'})).status, 200)
})

test('Aynı anda gelen istekler sınırı aşamaz', async () => {
  const {send, calls} = setup({max: 5, delay: 5})
  const answers = await Promise.all([
    ...Array.from({length: 12}, () => send('ada-token')),
    ...Array.from({length: 4}, () => send('bora-token')),
  ])
  const ada = answers.slice(0, 12).map(answer => answer.status)
  const bora = answers.slice(12).map(answer => answer.status)
  assert.equal(ada.filter(status => status === 200).length, 5)
  assert.equal(ada.filter(status => status === 429).length, 7)
  assert.deepEqual(bora, [200, 200, 200, 200])
  assert.equal(calls.length, 9)
})

test('Sınır değerleri: tam sınır geçer, bekleme süresi azalır, pencere dolunca hak döner', async () => {
  const {send, tick} = setup({max: 2, windowSeconds: 10})
  assert.equal((await send('ada-token')).status, 200)
  tick(1_500)
  assert.equal((await send('ada-token')).status, 200)

  tick(1_000)
  const first = await send('ada-token')
  assert.equal(first.status, 429)
  // İlk istek 0 anında geldi. Şimdi 2500. Kalan süre 7,5 saniye, yukarı yuvarlanır.
  assert.equal(first.headers.get('retry-after'), '8')

  tick(7_499)
  assert.equal((await send('ada-token')).headers.get('retry-after'), '1')

  // İlk istek pencereden çıktı. Bir hak döndü.
  tick(1)
  assert.equal((await send('ada-token')).status, 200)
  assert.equal((await send('ada-token')).status, 429)
})

test('Doğrulanmamış veya eksik kimlik reddedilir ve sayaca yazılmaz', async () => {
  const {send, calls} = setup({max: 1})
  // İmzası denetlenmemiş bir JWT görünümü kabul edilmez.
  const forged = [
    Buffer.from('{"alg":"none"}').toString('base64url'),
    Buffer.from(JSON.stringify({iss: ISSUER, aud: AUDIENCE, sub: 'x', idp_tenant: 'bora'})).toString('base64url'),
    '',
  ].join('.')

  assert.equal((await send(undefined)).status, 401)
  assert.equal((await send(undefined, {[TENANT_HEADER]: 'bora'})).status, 401)
  assert.equal((await send(forged, {[TENANT_HEADER]: 'bora'})).status, 401)
  assert.equal((await send('foreign-issuer')).status, 401)
  assert.equal((await send('wrong-audience')).status, 401)
  assert.equal((await send('no-tenant')).status, 403)
  assert.equal((await send('two-tenants')).status, 403)
  assert.equal(calls.length, 0)

  // Reddedilen istekler Ada ve Bora için hak tüketmedi.
  assert.equal((await send('ada-token')).status, 200)
  assert.equal((await send('bora-token')).status, 200)
})

test('Arkadaki hizmet hata verirse ayrıntı sızmaz', async () => {
  let clock = 0
  const traffic = new TenantTraffic({
    verifyAccessToken: async token => CLAIMS[token] ?? Promise.reject(new Error('x')),
    issuer: ISSUER, audience: AUDIENCE, max: 1, windowSeconds: 60,
  }, {now: () => clock})
  const handler = isolatedHandler(traffic, async () => { throw new Error('db parola=gizli') })
  const answer = await handler(new Request('https://id.example.test/login', {headers: {authorization: 'Bearer ada-token'}}))
  assert.equal(answer.status, 502)
  const text = await answer.text()
  assert.doesNotMatch(text, /gizli|db/)
  assert.equal(answer.headers.get('cache-control'), 'no-store')
})

test('Doğrulayıcı hata verirse istek reddedilir', async () => {
  const traffic = new TenantTraffic({
    verifyAccessToken: async () => { throw new Error('anahtar sunucusu kapalı') },
    issuer: ISSUER, audience: AUDIENCE,
  })
  let called = false
  const handler = isolatedHandler(traffic, async () => { called = true; return new Response('ok') })
  const answer = await handler(new Request('https://id.example.test/login', {headers: {authorization: 'Bearer ada-token'}}))
  assert.equal(answer.status, 401)
  assert.equal(called, false)
})

test('Eksik veya geçersiz ayar kabul edilmez', () => {
  const verifyAccessToken = async () => ({})
  assert.throws(() => new TenantTraffic({issuer: ISSUER, audience: AUDIENCE}), TypeError)
  assert.throws(() => new TenantTraffic({verifyAccessToken, audience: AUDIENCE}), TypeError)
  assert.throws(() => new TenantTraffic({verifyAccessToken, issuer: ISSUER}), TypeError)
  assert.throws(() => new TenantTraffic({verifyAccessToken, issuer: ISSUER, audience: AUDIENCE, max: 0}), TypeError)
  assert.throws(() => new TenantTraffic({verifyAccessToken, issuer: ISSUER, audience: AUDIENCE, windowSeconds: -1}), TypeError)
  const traffic = new TenantTraffic({verifyAccessToken, issuer: ISSUER, audience: AUDIENCE})
  assert.throws(() => isolatedHandler(traffic), TypeError)
  assert.throws(() => isolatedHandler({}, async () => new Response('ok')), TypeError)
})

test('ID-175 yetki başlığı büyük ve küçük harfle aynı sınırı kullanır', async () => {
  const {send} = setup({max: 1})
  assert.equal((await send(undefined, {authorization: 'bEaReR  ada-token'})).status, 200)
  assert.equal((await send('ada-token')).status, 429)
  assert.equal((await send(undefined, {authorization: 'Bearer ada-token other'})).status, 401)
})

test('IP-S04 Yoğun istekler diğer kurumun hakkını tüketmez', async () => {
  const max = 16
  const {send, calls} = setup({max})
  const load = Array.from({length: 128}, () => send('ada-token'))
  const regular = Array.from({length: max}, () => send('bora-token'))
  const [ada, bora] = await Promise.all([Promise.all(load), Promise.all(regular)])
  assert.equal(ada.filter(response => response.status === 429).length, 112)
  assert.equal(ada.filter(response => response.status === 200).length, max)
  assert.ok(bora.every(response => response.status === 200))
  for (const tenant of ['ada', 'bora']) {
    const records = calls.filter(entry => entry.tenant === tenant)
    assert.equal(records.length, max)
    assert.ok(records.every(entry => entry.subject === tenant + '-user' && entry.client === tenant + '-app'))
  }
})
