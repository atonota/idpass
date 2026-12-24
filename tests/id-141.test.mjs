import test from 'node:test'
import assert from 'node:assert/strict'
import {AccountSessionSummary, KeycloakAdminSessions} from '../account/session-summary.mjs'

const ISSUER = 'https://id.example/realms/idpass'
const AUDIENCE = 'idpass-account'

// The trusted token check is represented here. Real servers verify the Keycloak signature.
function verifier(tokens) {
  return async token => {
    if (!Object.hasOwn(tokens, token)) throw new Error('bad token')
    return {iss: ISSUER, aud: [AUDIENCE], azp: AUDIENCE, sub: tokens[token]}
  }
}

function provider(sessions) {
  const calls = []
  return {
    calls,
    issuer: ISSUER,
    async sessions(request) { calls.push(request); return sessions },
  }
}

test('ID-141-A aynı hesap, iki cihaz ve tek uygulama tek grupta iki cihaz olarak görünür', async () => {
  const keycloak = provider([
    {id: 'sess-1', userId: 'user-1', lastAccess: Date.parse('2026-12-20T09:00:00Z'),
      device: {id: 'dev-laptop', label: 'Firefox, Linux', mobile: false}, clients: [{clientId: 'notes', name: 'Notlar'}]},
    {id: 'sess-2', userId: 'user-1', lastAccess: Date.parse('2026-12-21T10:30:00Z'),
      device: {id: 'dev-phone', label: 'Safari, iOS', mobile: true}, clients: [{clientId: 'notes', name: 'Notlar'}]},
  ])
  const summary = new AccountSessionSummary({verifyAccessToken: verifier({'tok-1': 'user-1'}), provider: keycloak, audience: AUDIENCE})
  const result = await summary.list({token: 'tok-1'})

  assert.equal(keycloak.calls.length, 1)
  assert.equal(keycloak.calls[0].subject, 'user-1')
  assert.equal(result.subject, 'user-1')
  assert.equal(result.applications.length, 1)
  const [notes] = result.applications
  assert.equal(notes.clientId, 'notes')
  assert.equal(notes.name, 'Notlar')
  assert.equal(notes.lastActivity, '2026-12-21T10:30:00.000Z')
  assert.deepEqual(notes.devices, [
    {label: 'Safari, iOS', mobile: true, lastActivity: '2026-12-21T10:30:00.000Z'},
    {label: 'Firefox, Linux', mobile: false, lastActivity: '2026-12-20T09:00:00.000Z'},
  ])
  // No raw session id, device id or token is returned.
  const text = JSON.stringify(result)
  for (const secret of ['sess-1', 'sess-2', 'dev-laptop', 'dev-phone', 'tok-1']) assert.equal(text.includes(secret), false)
})

test('ID-141-B başka hesaba ait üçüncü cihaz listede yer almaz', async () => {
  const keycloak = provider([
    {userId: 'user-1', lastAccess: 1_000, device: {id: 'a', label: 'Chrome, macOS'}, clients: [{clientId: 'notes'}]},
    {userId: 'user-1', lastAccess: 2_000, device: {id: 'b', label: 'Safari, iOS'}, clients: [{clientId: 'notes'}]},
    // Same device name, another account.
    {userId: 'user-2', lastAccess: 3_000, device: {id: 'c', label: 'Safari, iOS', mobile: true}, clients: [{clientId: 'notes'}]},
  ])
  const summary = new AccountSessionSummary({
    verifyAccessToken: verifier({'tok-1': 'user-1', 'tok-2': 'user-2'}), provider: keycloak, audience: AUDIENCE,
  })
  const result = await summary.list({token: 'tok-1'})
  assert.equal(result.applications.length, 1)
  assert.equal(result.applications[0].devices.length, 2)
  assert.equal(result.applications[0].lastActivity, new Date(2_000).toISOString())
  assert.equal(result.applications[0].devices.some(device => device.mobile), false)

  // A caller cannot name another account. The provider is not asked.
  await assert.rejects(summary.list({token: 'tok-1', subject: 'user-2'}), /Başka hesap için işlem yapılamaz/)
  await assert.rejects(summary.list({token: 'forged', subject: 'user-2'}), /Oturum doğrulanamadı/)
  assert.equal(keycloak.calls.length, 1)
})

test('ID-141 bozuk sağlayıcı yanıtı güvenli biçimde reddedilir', async () => {
  for (const broken of [null, [{userId: 'user-1', lastAccess: -1, clients: []}], [{userId: 'user-1', lastAccess: 1, clients: [{}]}]]) {
    const summary = new AccountSessionSummary({verifyAccessToken: verifier({t: 'user-1'}), provider: provider(broken), audience: AUDIENCE})
    await assert.rejects(summary.list({token: 't'}), /Geçersiz oturum verisi/)
  }
  const wrongIssuer = new AccountSessionSummary({
    verifyAccessToken: async () => ({iss: 'https://evil.example/realms/idpass', aud: AUDIENCE, sub: 'user-1'}),
    provider: provider([]), audience: AUDIENCE,
  })
  await assert.rejects(wrongIssuer.list({token: 't'}), /Oturum doğrulanamadı/)
})

test('ID-141 Keycloak yönetim bağdaştırıcısı yalnız hesap sahibinin oturumlarını ister', async () => {
  const requests = []
  const admin = new KeycloakAdminSessions({
    baseUrl: 'https://id.example', realm: 'idpass', accessToken: async () => 'svc',
    fetch: async (url, init) => {
      requests.push({url, init})
      return {ok: true, status: 200, json: async () => [
        {id: 'sess-9', userId: 'user-1', lastAccess: 5_000, clients: {'uuid-1': 'notes'}},
      ]}
    },
  })
  assert.equal(admin.issuer, ISSUER)
  const sessions = await admin.sessions({subject: 'user-1'})
  assert.equal(requests[0].url, 'https://id.example/admin/realms/idpass/users/user-1/sessions')
  assert.equal(requests[0].init.headers.Authorization, 'Bearer svc')
  assert.deepEqual(sessions, [{userId: 'user-1', lastAccess: 5_000, clients: [{clientId: 'notes'}]}])
  await assert.rejects(admin.sessions({subject: '../user-2'}), /Geçersiz kullanıcı numarası/)
})

test('ID-141: a pairwise application subject cannot select a Keycloak admin path', async () => {
  const keycloak = provider([])
  const summary = new AccountSessionSummary({
    verifyAccessToken: async () => ({iss: ISSUER, aud: AUDIENCE, azp: 'other-app', sub: 'pairwise'}),
    provider: keycloak, audience: AUDIENCE,
  })
  await assert.rejects(summary.list({token: 'other'}), /doğrulanamadı/)
  assert.deepEqual(keycloak.calls, [])
})
