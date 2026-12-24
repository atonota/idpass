// ID-P327 IP-S04: Yoğun müşteriyi ayrı tut.
// A kurumu yoğun yük gönderir. B kurumu aynı anda ölçülür.
// İstekler süreç içinde ürünün isolatedHandler yoluna gider. Ağa istek çıkmaz.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {TenantTraffic, isolatedHandler} from '../cloud/isolation.mjs'
import {probeTenants, PROBE_LIMIT} from '../cloud/tenant-probe.mjs'

const ISSUER = 'https://id.example.test/realms/idpass'
const AUDIENCE = 'idpass-api'

// Yalıtılmış deneme kimlikleri. Gerçek hesap yoktur.
const CLAIMS = {
  'ada-token': {iss: ISSUER, aud: AUDIENCE, sub: 'ada-user', azp: 'ada-app', idp_tenant: 'ada'},
  'bora-token': {iss: ISSUER, aud: AUDIENCE, sub: 'bora-user', azp: 'bora-app', idp_tenant: 'bora'},
}
const TENANTS = {a: {tenant: 'ada', token: 'ada-token'}, b: {tenant: 'bora', token: 'bora-token'}}

function product({max = 16, claims = CLAIMS} = {}) {
  const traffic = new TenantTraffic({
    verifyAccessToken: async token => {
      await new Promise(resolve => setTimeout(resolve, Math.random() * 2))
      if (!claims[token]) throw new Error('imza geçersiz')
      return structuredClone(claims[token])
    },
    issuer: ISSUER, audience: AUDIENCE, max, windowSeconds: 60,
  })
  // Kurum başına kayıt deposu. Her kayıt isteği yapan kurumun adını taşır.
  const records = {ada: [], bora: []}
  const handler = isolatedHandler(traffic, async (request, context) => {
    records[context.tenant].push({tenant: context.tenant, subject: context.subject})
    return Response.json({tenant: context.tenant})
  })
  return {handler, records}
}

test('ID-P327-A A yükü artarken B ölçülür, veri karışmaz ve eşik yoksa karar verilmez', async () => {
  const {handler, records} = product({max: 16})
  const report = await probeTenants({handler, tenants: TENANTS, aRequests: 200, bRequests: 16})

  assert.equal(report.a.sent, 200)
  assert.equal(report.a.statuses[200], 16)
  assert.equal(report.a.statuses[429], 184)
  assert.equal(report.b.sent, 16)
  assert.deepEqual(report.b.statuses, {200: 16})
  assert.equal(report.b.errors, 0)
  assert.equal(report.mixed, 0)
  for (const key of ['min', 'p50', 'p95', 'max']) {
    assert.ok(Number.isFinite(report.b.latencyMs[key]) && report.b.latencyMs[key] >= 0, key)
  }
  assert.ok(report.b.latencyMs.min <= report.b.latencyMs.p95)
  assert.ok(report.b.latencyMs.p95 <= report.b.latencyMs.max)

  // Onaylı hizmet düzeyi verilmedi. Ölçüm gösterilir ama geçer denmez.
  assert.equal(report.threshold, null)
  assert.equal(report.verdict, null)
  assert.match(report.note, /eşiği yok/)

  assert.ok(records.bora.every(record => record.tenant === 'bora' && record.subject === 'bora-user'))
  assert.ok(records.ada.every(record => record.tenant === 'ada'))
  assert.equal(records.bora.length, 16)
})

test('ID-P327-B Kurum karışırsa ve B hata alırsa ölçüm bunu gösterir', async () => {
  // Bozuk deneme: B belirteci A kurumunu döndürür. B kaydı A verisi taşır.
  const broken = {...CLAIMS, 'bora-token': {...CLAIMS['bora-token'], idp_tenant: 'ada'}}
  const {handler} = product({max: 4, claims: broken})
  const report = await probeTenants({
    handler, tenants: TENANTS, aRequests: 20, bRequests: 4,
    threshold: {p95Ms: 10_000, maxErrors: 0},
  })
  assert.equal(report.mixed > 0, true)
  assert.ok(report.b.errors > 0)
  assert.equal(report.verdict, 'fail')

  // Onaylı eşik verildiğinde ve koşullar tutunca karar "pass" olur.
  const clean = product({max: 8})
  const ok = await probeTenants({
    handler: clean.handler, tenants: TENANTS, aRequests: 40, bRequests: 8,
    threshold: {p95Ms: 10_000, maxErrors: 0},
  })
  assert.equal(ok.mixed, 0)
  assert.equal(ok.verdict, 'pass')
})

test('ID-P327 ölçüm sınırlıdır ve yalnız yerel adres kullanır', async () => {
  const {handler} = product()
  await assert.rejects(probeTenants({handler, tenants: TENANTS, aRequests: PROBE_LIMIT, bRequests: 1}), RangeError)
  await assert.rejects(probeTenants({handler, tenants: TENANTS, aRequests: 0, bRequests: 1}), RangeError)
  await assert.rejects(probeTenants({handler, tenants: TENANTS, aRequests: 1, bRequests: 1, url: 'https://idpass.example.com/login'}), RangeError)
  await assert.rejects(probeTenants({handler, tenants: {a: TENANTS.a, b: TENANTS.a}, aRequests: 1, bRequests: 1}), TypeError)
  await assert.rejects(probeTenants({tenants: TENANTS, aRequests: 1, bRequests: 1}), TypeError)
  await assert.rejects(probeTenants({handler, tenants: TENANTS, aRequests: 1, bRequests: 1, threshold: {p95Ms: -1}}), TypeError)
})

test('ID-P327 A kurumu yük oluşturamazsa B hızlı olsa da ölçüm geçmez', async () => {
  for (const status of [429, 500]) {
    const report = await probeTenants({
      handler: async request => request.headers.get('authorization') === 'Bearer ' + TENANTS.a.token
        ? new Response(null, {status})
        : Response.json({tenant: TENANTS.b.tenant}),
      tenants: TENANTS, aRequests: 4, bRequests: 2, threshold: {p95Ms: 10_000},
    })
    assert.equal(report.b.errors, 0)
    assert.equal(report.verdict, 'fail')
    assert.equal(report.a.errors, status === 429 ? 0 : 4)
  }
})
