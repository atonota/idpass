import test from 'node:test'
import assert from 'node:assert/strict'
import {AccountExport, KeycloakAccountExportSource} from '../account/export.mjs'

const ISSUER = 'https://id.example/realms/idpass'
const AUDIENCE = 'idpass-account'
const NOW = 1_800_000_000_000

// The trusted token check is represented here. Real servers verify the Keycloak signature.
function verifier(tokens) {
  return async token => {
    if (!Object.hasOwn(tokens, token)) throw new Error('bad token')
    return {iss: ISSUER, aud: AUDIENCE, azp: AUDIENCE, ...tokens[token]}
  }
}

const profile = {
  id: 'user-1', username: 'ayse', email: 'ayse@example.com', emailVerified: true, firstName: 'Ayşe', lastName: 'Kaya',
  // Fields that must never leave: credentials and internal attributes.
  credentials: [{type: 'password', secretData: 'hash'}], attributes: {totpSecret: ['K3Y']}, userProfileMetadata: {},
}

const applications = [
  {clientId: 'notes', clientName: 'Notlar', consent: {grantedScopes: [{name: 'email', displayText: 'E-posta'}]}},
  {clientId: 'calendar', clientName: 'Takvim', consent: {grantedScopes: [{name: 'profile'}]}},
  {clientId: 'shop', clientName: 'Mağaza', consent: null},
]

function source(byToken) {
  const calls = []
  return {
    calls, issuer: ISSUER,
    async profile(request) { calls.push(['profile', request.subject]); return byToken[request.token].profile },
    async applications(request) { calls.push(['applications', request.subject]); return byToken[request.token].applications },
  }
}

const fresh = {sub: 'user-1', auth_time: NOW / 1000 - 60}
const stale = {sub: 'user-1', auth_time: NOW / 1000 - 3600}

test('ID-160-A yeni doğrulanmış hesap ve iki izinle dosyada kendi profili ve iki izin bulunur', async () => {
  const data = source({'tok-1': {profile, applications}})
  const exporter = new AccountExport({verifyAccessToken: verifier({'tok-1': fresh}), source: data, audience: AUDIENCE, now: () => NOW})
  const file = await exporter.export({token: 'tok-1'})
  assert.equal(file.mediaType, 'application/json')
  assert.match(file.filename, /^idpass-hesap-\d{4}-\d{2}-\d{2}\.json$/)
  const body = JSON.parse(file.body)
  assert.deepEqual(body.profile, {
    id: 'user-1', username: 'ayse', email: 'ayse@example.com', emailVerified: true, firstName: 'Ayşe', lastName: 'Kaya',
  })
  assert.deepEqual(body.consents, [
    {clientId: 'calendar', name: 'Takvim', scopes: ['profile']},
    {clientId: 'notes', name: 'Notlar', scopes: ['E-posta']},
  ])
  for (const secret of ['secretData', 'hash', 'K3Y', 'totpSecret', 'tok-1', 'shop']) assert.equal(file.body.includes(secret), false)
  assert.deepEqual(data.calls, [['profile', 'user-1'], ['applications', 'user-1']])
})

test('ID-160-B süresi geçmiş doğrulamada dosya üretilmez ve yeniden giriş istenir', async () => {
  const data = source({'tok-1': {profile, applications}})
  const exporter = new AccountExport({
    verifyAccessToken: verifier({'tok-1': stale, 'tok-2': {sub: 'user-1'}}), source: data, audience: AUDIENCE, now: () => NOW,
  })
  await assert.rejects(exporter.export({token: 'tok-1'}), error => error.code === 'REAUTH_REQUIRED' && /Yeniden giriş gerekli/.test(error.message))
  // A token without auth_time cannot prove a fresh sign-in.
  await assert.rejects(exporter.export({token: 'tok-2'}), error => error.code === 'REAUTH_REQUIRED')
  assert.equal(data.calls.length, 0)
})

test('ID-160 başka hesap ve uyuşmayan profil reddedilir', async () => {
  const other = {...profile, id: 'user-2'}
  const exporter = new AccountExport({
    verifyAccessToken: verifier({'tok-1': fresh}), source: source({'tok-1': {profile: other, applications}}), audience: AUDIENCE, now: () => NOW,
  })
  await assert.rejects(exporter.export({token: 'tok-1', subject: 'user-2'}), /Başka hesap için işlem yapılamaz/)
  await assert.rejects(exporter.export({token: 'forged'}), /Oturum doğrulanamadı/)
  await assert.rejects(exporter.export({token: 'tok-1'}), /Geçersiz hesap verisi/)

  const brokenScopes = new AccountExport({
    verifyAccessToken: verifier({'tok-1': fresh}),
    source: source({'tok-1': {profile, applications: [{clientId: 'x', consent: {grantedScopes: 'all'}}]}}), audience: AUDIENCE, now: () => NOW,
  })
  await assert.rejects(brokenScopes.export({token: 'tok-1'}), /Geçersiz hesap verisi/)
})

test('ID-160 Keycloak bağdaştırıcısı sahibin kendi anahtarıyla sorar', async () => {
  const urls = []
  const account = new KeycloakAccountExportSource({
    baseUrl: 'https://id.example', realm: 'idpass',
    fetch: async (url, init) => { urls.push([url, init.headers.Authorization]); return {ok: true, status: 200, json: async () => ({})} },
  })
  assert.equal(account.issuer, ISSUER)
  await account.profile({token: 'tok-1'})
  await account.applications({token: 'tok-1'})
  assert.deepEqual(urls, [
    ['https://id.example/realms/idpass/account', 'Bearer tok-1'],
    ['https://id.example/realms/idpass/account/applications', 'Bearer tok-1'],
  ])
  await assert.rejects(account.profile({}), /Giriş gerekli/)
})

test('ID-160: changing the input during verification cannot switch exported data', async () => {
  const input = {token: 'original'}
  const exporter = new AccountExport({verifyAccessToken: verifier({original: fresh}), audience: AUDIENCE,
    source: source({original: {profile, applications}}), now: () => NOW})
  const result = exporter.export(input)
  input.token = 'changed'
  assert.equal(JSON.parse((await result).body).profile.id, 'user-1')
})

test('ID-160: reject an invalid clock before reading personal data', async () => {
  const data = source({'t': {profile, applications}})
  const exporter = new AccountExport({verifyAccessToken: verifier({t: stale}), source: data, audience: AUDIENCE, now: () => NaN})
  await assert.rejects(exporter.export({token: 't'}))
  assert.equal(data.calls.length, 0)
})
