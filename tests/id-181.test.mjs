import {createServer} from 'node:http'
import assert from 'node:assert/strict'
import test from 'node:test'
import {DedicatedServers} from '../cloud/dedicated.mjs'

const issuer = 'http://localhost:8080/realms/idpass'
const AUDIENCE = 'idpass-cloud'
const ADA = 'ada'
const BORA = 'bora'
const ADA_SERVER = 'https://ada.idpass.example'
const BORA_SERVER = 'https://bora.idpass.example'
const ADA_USER = '11111111-8888-4111-8111-000000000001'
const BORA_USER = '22222222-8888-4222-8222-000000000002'

// Stands in for the server's token check. A token is known only when Keycloak signed it.
// idp_tenant comes from a fixed Keycloak mapper, never from the request.
function trial({servers = {[ADA]: ADA_SERVER, [BORA]: BORA_SERVER}, delays = {}} = {}) {
  const tokens = new Map()
  const verified = []
  const claims = (sub, tenant, more = {}) => ({iss: issuer, aud: [AUDIENCE, 'account'], sub, idp_tenant: tenant, ...more})
  tokens.set('ada', claims(ADA_USER, ADA))
  tokens.set('bora', claims(BORA_USER, BORA))
  const router = new DedicatedServers({
    verifyAccessToken: async token => {
      verified.push(token)
      if (delays[token]) await new Promise(resolve => setTimeout(resolve, delays[token]))
      if (!tokens.has(token)) throw new Error('bad signature private-detail')
      return tokens.get(token)
    },
    issuer,
    audience: AUDIENCE,
    servers,
  })
  return {router, tokens, claims, verified}
}

test('ID-181 A: Ada için kayıtlı özel sunucu seçilir', async () => {
  const {router} = trial()
  assert.deepEqual(await router.route({token: 'ada'}), {customer: ADA, subject: ADA_USER, server: ADA_SERVER})
  // İstek kendi adresini adlandırırsa da aynı sunucu seçilir.
  assert.deepEqual(await router.route({token: 'ada', server: ADA_SERVER + '/'}), {customer: ADA, subject: ADA_USER, server: ADA_SERVER})
  assert.ok(Object.isFrozen(await router.route({token: 'ada'})))
})

test('ID-181 B: Bora adına Ada adresi reddedilir', async () => {
  const {router} = trial()
  await assert.rejects(router.route({token: 'bora', server: ADA_SERVER}), {message: 'Başka müşterinin sunucusuna yönlendirme yapılamaz'})
  // Büyük harf, sondaki eğik çizgi ve yol eklemek sonucu değiştirmez.
  for (const server of ['https://ADA.idpass.example/', 'https://ada.idpass.example/realms', 'https://ada.idpass.example:443']) {
    await assert.rejects(router.route({token: 'bora', server}), /Başka müşterinin sunucusuna|Geçersiz sunucu adresi/)
  }
  // İstekteki müşteri numarası doğrulanmış kimliğin yerine geçmez.
  await assert.rejects(router.route({token: 'bora', customer: ADA}), {message: 'Başka müşteri için işlem yapılamaz'})
  assert.equal((await router.route({token: 'bora'})).server, BORA_SERVER)
})

test('ID-181: kaydı olmayan müşteri genel sunucuya gönderilmez', async () => {
  const {router, tokens, claims} = trial({servers: {[ADA]: ADA_SERVER}})
  await assert.rejects(router.route({token: 'bora'}), {message: 'Özel sunucu kaydı yok'})
  tokens.set('cem', claims('33333333-8888-4333-8333-000000000003', 'cem'))
  await assert.rejects(router.route({token: 'cem', server: ADA_SERVER}), {message: 'Özel sunucu kaydı yok'})
})

test('ID-181: doğrulanmamış veya başka uygulamanın oturumu reddedilir', async () => {
  const {router, tokens, claims} = trial()
  tokens.set('other-realm', claims(ADA_USER, ADA, {iss: 'http://localhost:8080/realms/other'}))
  tokens.set('other-app', claims(ADA_USER, ADA, {aud: 'another-app'}))
  tokens.set('no-tenant', claims(ADA_USER, undefined))
  tokens.set('bad-tenant', claims(ADA_USER, '../ada'))
  tokens.set('list-tenant', claims(ADA_USER, [ADA]))
  tokens.set('no-subject', claims(undefined, ADA))
  for (const token of ['other-realm', 'other-app', 'no-tenant', 'bad-tenant', 'list-tenant', 'no-subject', 'forged']) {
    // Doğrulayıcının iç hata metni dışarı sızmaz.
    await assert.rejects(router.route({token, server: ADA_SERVER}), {message: 'Oturum doğrulanamadı'})
  }
  await assert.rejects(router.route({server: ADA_SERVER}), {message: 'Geçersiz oturum'})
  await assert.rejects(router.route({token: ''}), {message: 'Geçersiz oturum'})
  await assert.rejects(router.route(null), {message: 'Geçersiz oturum'})
})

test('ID-181: müşteri numarası ve adres sınır değerleri', async () => {
  const longest = 'a'.repeat(64)
  const {router, tokens, claims} = trial({servers: {[longest]: 'https://long.idpass.example'}})
  tokens.set('longest', claims(ADA_USER, longest))
  assert.equal((await router.route({token: 'longest'})).server, 'https://long.idpass.example')

  assert.throws(() => trial({servers: {['a'.repeat(65)]: ADA_SERVER}}), /Geçersiz müşteri kaydı/)
  assert.throws(() => trial({servers: {'': ADA_SERVER}}), /Geçersiz müşteri kaydı/)
  for (const url of ['http://ada.idpass.example', 'https://u:p@ada.idpass.example', 'https://ada.idpass.example/?x=1', 'ftp://ada.idpass.example', 'ada', 42]) {
    assert.throws(() => trial({servers: {[ADA]: url}}), /Geçersiz sunucu adresi/)
  }
  // Bir sunucu iki müşteriye kayıtlı olamaz. Yoksa veri yanlış sunucuya gidebilir.
  assert.throws(() => trial({servers: {[ADA]: ADA_SERVER, [BORA]: ADA_SERVER + '/'}}), /Sunucu birden çok müşteriye kayıtlı/)
  assert.throws(() => trial({servers: []}), /Geçersiz müşteri kaydı/)
  assert.throws(() => new DedicatedServers({issuer, audience: AUDIENCE, servers: {}}), /Geçersiz oturum doğrulayıcı/)
  assert.throws(() => new DedicatedServers({verifyAccessToken: async () => ({}), audience: AUDIENCE, servers: {}}), /Geçersiz kimlik sağlayıcı/)

  // Yerel deneme sunucusu yalnız localhost için http kullanabilir.
  const local = trial({servers: {[ADA]: 'http://localhost:8443'}})
  assert.equal((await local.router.route({token: 'ada'})).server, 'http://localhost:8443')

  // İstekteki geçersiz adres reddedilir.
  const {router: plain} = trial()
  await assert.rejects(plain.route({token: 'ada', server: 'not a url'}), {message: 'Geçersiz sunucu adresi'})
  await assert.rejects(plain.route({token: 'ada', server: 'https://x:y@ada.idpass.example'}), {message: 'Geçersiz sunucu adresi'})
})

test('ID-181: aynı anda gelen istekler birbirinin sunucusunu almaz', async () => {
  // Ada önce gelir ama geç doğrulanır. Bora arada biter.
  const {router} = trial({delays: {ada: 20, bora: 1}})
  const results = await Promise.all([
    router.route({token: 'ada'}),
    router.route({token: 'bora'}),
    router.route({token: 'ada', server: ADA_SERVER}),
    router.route({token: 'bora', server: ADA_SERVER}).catch(error => error.message),
  ])
  assert.deepEqual(results.slice(0, 3).map(result => [result.customer, result.server]), [
    [ADA, ADA_SERVER],
    [BORA, BORA_SERVER],
    [ADA, ADA_SERVER],
  ])
  assert.equal(results[3], 'Başka müşterinin sunucusuna yönlendirme yapılamaz')
})

test('ID-181: kayıt kurulduktan sonra dışarıdan değiştirilemez', async () => {
  const servers = {[ADA]: ADA_SERVER}
  const {router} = trial({servers})
  servers[ADA] = BORA_SERVER
  servers[BORA] = ADA_SERVER
  assert.equal((await router.route({token: 'ada'})).server, ADA_SERVER)
  await assert.rejects(router.route({token: 'bora'}), {message: 'Özel sunucu kaydı yok'})
  // Nesne zincirinden gelen adlar müşteri sayılmaz.
  const {router: proto, tokens, claims} = trial()
  tokens.set('proto', claims(ADA_USER, 'constructor'))
  await assert.rejects(proto.route({token: 'proto'}), {message: 'Özel sunucu kaydı yok'})
})

test('ID-181 boş sorgu ya da aynı sunucuya ikinci yol ayrı müşteri oluşturmaz', () => {
  for (const extra of ['?', '#', '.', '/ayri-yol']) {
    assert.throws(() => trial({servers: {[ADA]: ADA_SERVER, [BORA]: ADA_SERVER + extra}}), TypeError)
  }
})

test('IP-E09 Özel sunucu kapanınca istek ortak sunucuya gitmez', async t => {
  const calls = []
  async function listen(name) {
    const server = createServer((request, response) => {
      calls.push([name, request.url])
      response.end(name)
    })
    await new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', resolve)
    })
    t.after(() => { if (server.listening) server.close() })
    return {server, url: 'http://127.0.0.1:' + server.address().port}
  }
  const dedicated = await listen('ozel')
  const shared = await listen('ortak')
  const {router} = trial({servers: {[ADA]: dedicated.url, [BORA]: shared.url}})
  async function visit(token) {
    const {server, customer} = await router.route({token})
    const response = await fetch(server + '/' + customer, {redirect: 'error'})
    return response.text()
  }
  assert.equal(await visit('ada'), 'ozel')
  assert.equal(await visit('bora'), 'ortak')
  await new Promise(resolve => dedicated.server.close(resolve))
  await assert.rejects(visit('ada'), TypeError)
  await assert.rejects(router.route({token: 'ada', server: shared.url}), /Başka müşterinin/)
  assert.equal(await visit('bora'), 'ortak')
  assert.deepEqual(calls, [['ozel', '/ada'], ['ortak', '/bora'], ['ortak', '/bora']])
})
