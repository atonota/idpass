import assert from 'node:assert/strict'
import test from 'node:test'
import {BillingContinuity, keycloakIntrospection} from '../cloud/continuity.mjs'

const ISSUER = 'https://id.example.test/realms/acme'
const NOW = Date.parse('2026-12-24T10:00:00Z')

// Stands in for Keycloak's token introspection endpoint.
// live holds the tokens whose sessions Keycloak still knows. Every other token is inactive.
function keycloak({live = new Map([['ayse-token', 'ayse']]), status = 200, issuer = ISSUER, claims = {}} = {}) {
  const calls = []
  const fetch = async (url, init) => {
    calls.push({url, init})
    const token = new URLSearchParams(init.body).get('token')
    const subject = live.get(token)
    const body = subject
      ? {active: true, sub: subject, iss: issuer, exp: NOW / 1000 + 300, aud: ['idpass-cloud'], azp: 'idpass-cloud', typ: 'Bearer', ...claims}
      : {active: false}
    return {ok: status >= 200 && status < 300, status, json: async () => body}
  }
  return {calls, live, session: keycloakIntrospection({
    issuer: ISSUER, clientId: 'idpass-cloud', clientSecret: 'test-only-value', fetch, now: () => NOW,
  })}
}

// Stands in for the billing service and the admin notice channel.
function trial({invoice = {overdue: true, invoice: 'INV-7'}, billingFails = false, ...options} = {}) {
  const provider = keycloak(options)
  const notices = []
  const continuity = new BillingContinuity({
    session: provider.session,
    authorize: async ({subject, organization, action, addon}) =>
      subject === 'ayse' && organization === 'acme' && (action === 'access' || (action === 'startAddon' && addon === 'sms')),
    billing: async organization => {
      if (billingFails) throw new Error('billing down')
      return organization === 'acme' ? invoice : {overdue: false}
    },
    notifyAdmins: async (organization, notice) => { notices.push({organization, ...notice}) },
  })
  return {continuity, notices, provider}
}

test('ID-169 A: gecikmiş fatura ve geçerli oturum. Kullanıcı çalışır, yönetici uyarı görür', async () => {
  const {continuity, notices, provider} = trial()

  const result = await continuity.access({token: 'ayse-token', organization: 'acme'})

  assert.deepEqual(result, {status: 'allowed', subject: 'ayse', billing: 'overdue'})
  assert.deepEqual(notices, [{organization: 'acme', kind: 'invoice-overdue', invoice: 'INV-7'}])
  // The session was checked at Keycloak, not by reading the token.
  assert.equal(provider.calls[0].url, ISSUER + '/protocol/openid-connect/token/introspect')
  assert.equal(provider.calls[0].init.method, 'POST')

  // The same invoice warns the admins once.
  await continuity.access({token: 'ayse-token', organization: 'acme'})
  assert.equal(notices.length, 1)
})

test('ID-169 B: gecikmiş fatura ve iptal edilmiş oturum. Kullanıcı yeniden giriş yapmadan erişemez', async () => {
  const {continuity, provider} = trial()
  provider.live.delete('ayse-token')

  assert.deepEqual(await continuity.access({token: 'ayse-token', organization: 'acme'}),
    {status: 'signin-required', reason: 'session'})
})

test('ID-169: ödeme hatası giriş hatası sayılmaz', async () => {
  const {continuity, notices} = trial({billingFails: true})

  assert.deepEqual(await continuity.access({token: 'ayse-token', organization: 'acme'}),
    {status: 'allowed', subject: 'ayse', billing: 'unknown'})
  assert.deepEqual(notices, [])
})

test('ID-169: gecikmiş faturada yalnız yeni ücretli eklenti durur', async () => {
  const overdue = trial()
  assert.deepEqual(await overdue.continuity.startAddon({token: 'ayse-token', organization: 'acme', addon: 'sms'}),
    {status: 'blocked', reason: 'invoice-overdue'})

  const paid = trial({invoice: {overdue: false}})
  assert.deepEqual(await paid.continuity.startAddon({token: 'ayse-token', organization: 'acme', addon: 'sms'}),
    {status: 'allowed', subject: 'ayse', addon: 'sms'})

  // Billing that cannot answer does not open a new paid add-on.
  const unknown = trial({billingFails: true})
  assert.deepEqual(await unknown.continuity.startAddon({token: 'ayse-token', organization: 'acme', addon: 'sms'}),
    {status: 'blocked', reason: 'billing-unknown'})

  const revoked = trial({invoice: {overdue: false}})
  revoked.provider.live.clear()
  assert.deepEqual(await revoked.continuity.startAddon({token: 'ayse-token', organization: 'acme', addon: 'sms'}),
    {status: 'signin-required', reason: 'session'})
})

test('ID-169: başka sağlayıcının yanıtı ve kesinti oturumu açmaz', async () => {
  const foreign = trial({issuer: 'https://evil.example.test/realms/acme'})
  assert.deepEqual(await foreign.continuity.access({token: 'ayse-token', organization: 'acme'}),
    {status: 'signin-required', reason: 'session'})

  const down = trial({status: 503})
  assert.deepEqual(await down.continuity.access({token: 'ayse-token', organization: 'acme'}),
    {status: 'retry', reason: 'session-unavailable'})

  const rejected = trial({status: 401})
  assert.deepEqual(await rejected.continuity.access({token: 'ayse-token', organization: 'acme'}),
    {status: 'signin-required', reason: 'session'})

  const {continuity} = trial()
  assert.deepEqual(await continuity.access({token: '', organization: 'acme'}),
    {status: 'signin-required', reason: 'session'})
  await assert.rejects(continuity.access({token: 'ayse-token', organization: '../acme'}), /Geçersiz kurum/)
})

test('ID-169 oturum yalnız bu uygulamanın erişim belirteciyle sürer', async () => {
  for (const claims of [{aud: 'other'}, {aud: ['other']}, {aud: null}, {azp: 'other'},
    {typ: 'Refresh'}, {typ: 'ID'}, {typ: undefined}, {client_id: 'other'}, {token_type: 'Refresh'}]) {
    assert.deepEqual(await keycloak({claims}).session('ayse-token'), {active: false})
  }
  assert.equal((await keycloak({claims: {aud: 'idpass-cloud'}}).session('ayse-token')).active, true)
})

test('ID-169 kurum ve eklenti yetkisi yoksa fatura bilgisi okunmaz', async () => {
  for (const authorize of [undefined, async () => 'evet', async () => { throw new Error('unavailable') }]) {
    let read = false
    const service = new BillingContinuity({session: keycloak().session, authorize,
      billing: async () => { read = true }, notifyAdmins: async () => { read = true }})
    const input = {token: 'ayse-token', organization: 'other', addon: 'sms'}
    assert.equal((await service.access(input)).status, 'forbidden')
    assert.equal((await service.startAddon(input)).status, 'forbidden')
    assert.equal(read, false)
  }
  const {continuity} = trial({invoice: {overdue: false}})
  assert.equal((await continuity.access({token: 'ayse-token', organization: 'other'})).status, 'forbidden')
  const input = {token: 'ayse-token', organization: 'acme', addon: 'extra'}
  assert.equal((await continuity.startAddon(input)).status, 'forbidden')
})
