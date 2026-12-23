import test from 'node:test'
import assert from 'node:assert/strict'
import {ConnectedApplications, KeycloakAccountApplications} from '../account/grants.mjs'

const ISSUER = 'https://id.example/realms/idpass'
const AUDIENCE = 'idpass-account'

// The trusted token check is represented here. Real servers verify the Keycloak signature.
function verifier(tokens) {
  return async token => {
    if (!Object.hasOwn(tokens, token)) throw new Error('bad token')
    return {iss: ISSUER, aud: AUDIENCE, azp: AUDIENCE, sub: tokens[token]}
  }
}

// Keycloak answers for the token owner only, like the Account REST API.
function provider(byToken) {
  const calls = []
  return {
    calls,
    issuer: ISSUER,
    async applications(request) { calls.push(request); return Object.hasOwn(byToken, request.token) ? byToken[request.token] : [] },
  }
}

const userOneApps = [
  {clientId: 'notes', clientName: 'Notlar', consent: {grantedScopes: [{name: 'email', displayText: 'E-posta'}, {name: 'profile'}]}},
  {clientId: 'calendar', clientName: 'Takvim', consent: {grantedScopes: [{name: 'email', displayText: 'E-posta'}]}},
  // The user revoked this consent. Keycloak removed it.
  {clientId: 'shop', clientName: 'Mağaza', consent: null},
]

test('ID-158-A iki izin ve bir iptal edilmiş bağlantıda yalnız iki etkin uygulama listelenir', async () => {
  const keycloak = provider({'tok-1': userOneApps})
  const grants = new ConnectedApplications({verifyAccessToken: verifier({'tok-1': 'user-1'}), provider: keycloak, audience: AUDIENCE})
  const result = await grants.list({token: 'tok-1'})
  assert.equal(keycloak.calls.length, 1)
  assert.equal(keycloak.calls[0].subject, 'user-1')
  assert.equal(result.subject, 'user-1')
  assert.deepEqual(result.applications, [
    {clientId: 'notes', name: 'Notlar', scopes: ['E-posta', 'profile']},
    {clientId: 'calendar', name: 'Takvim', scopes: ['E-posta']},
  ].sort((a, b) => (a.name < b.name ? -1 : 1)))
  assert.equal(JSON.stringify(result).includes('shop'), false)
  assert.equal(JSON.stringify(result).includes('tok-1'), false)
})

test('ID-158-B başka hesap numarasıyla listelemede başkasının izinleri açıklanmaz', async () => {
  const keycloak = provider({
    'tok-1': userOneApps,
    'tok-2': [{clientId: 'bank', clientName: 'Banka', consent: {grantedScopes: [{name: 'phone'}]}}],
  })
  const grants = new ConnectedApplications({
    verifyAccessToken: verifier({'tok-1': 'user-1', 'tok-2': 'user-2'}), provider: keycloak, audience: AUDIENCE,
  })
  await assert.rejects(grants.list({token: 'tok-1', subject: 'user-2'}), /Başka hesap için işlem yapılamaz/)
  await assert.rejects(grants.list({token: 'forged', subject: 'user-2'}), /Oturum doğrulanamadı/)
  await assert.rejects(grants.list({subject: 'user-2'}), /Geçersiz oturum/)
  assert.equal(keycloak.calls.length, 0)

  // The owner of tok-1 sees only own applications, never "Banka".
  const own = await grants.list({token: 'tok-1', subject: 'user-1'})
  assert.equal(own.applications.some(app => app.clientId === 'bank'), false)
})

test('ID-158 bozuk izin verisi güvenli biçimde reddedilir', async () => {
  for (const broken of [null, [{clientId: ''}], [{clientId: 'x', consent: {grantedScopes: 'email'}}]]) {
    const grants = new ConnectedApplications({verifyAccessToken: verifier({t: 'user-1'}), provider: provider({t: broken}), audience: AUDIENCE})
    await assert.rejects(grants.list({token: 't'}), /Geçersiz izin verisi/)
  }
})

test('ID-158 Keycloak hesap bağdaştırıcısı sahibin kendi anahtarıyla sorar', async () => {
  const requests = []
  const account = new KeycloakAccountApplications({
    baseUrl: 'https://id.example', realm: 'idpass',
    fetch: async (url, init) => { requests.push({url, init}); return {ok: true, status: 200, json: async () => []} },
  })
  assert.equal(account.issuer, ISSUER)
  assert.deepEqual(await account.applications({token: 'tok-1'}), [])
  assert.equal(requests[0].url, 'https://id.example/realms/idpass/account/applications')
  assert.equal(requests[0].init.headers.Authorization, 'Bearer tok-1')
  await assert.rejects(account.applications({}), /Giriş gerekli/)
  assert.throws(() => new KeycloakAccountApplications({baseUrl: 'http://id.example', realm: 'idpass'}), /Geçersiz kimlik sağlayıcı adresi/)
})
