import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass, AccountDeletion} from '../headless.mjs'

const base = 'http://localhost:8080', realm = 'idpass-local', clientId = 'idpass-local'
const iss = base + '/realms/' + realm
const account = iss + '/account'
const iso = seconds => new Date(Date.now() + seconds * 1000).toISOString()

// Each example gets its own in-memory Keycloak. Nothing is shared between tests.
function sandbox({cancelBefore = iso(3600)} = {}) {
  const user = {id: 'user-89', username: 'ayse', email: 'ayse@example.test', firstName: 'Ayşe', lastName: 'Kaya',
    attributes: {idpassDeletionRequestedAt: [iso(-60)], idpassDeletionVerifiedAt: [iso(-90)],
      ...(cancelBefore ? {idpassDeletionCancelBefore: [cancelBefore]} : {})}}
  const server = {user, writes: [], logins: 0, registers: 0, sessions: new Set()}
  const issue = () => {
    const token = 'token-' + Math.random().toString(36).slice(2)
    server.sessions.add(token)
    provider.token = token
    provider.authenticated = true
    provider.tokenParsed = {iss, sub: user.id, azp: clientId, exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
  }
  const provider = {authServerUrl: base, realm, clientId,
    init: async () => { if (server.user) issue(); return true },
    login: async () => { server.logins++ },
    register: async () => { server.registers++ },
    updateToken: async () => {
      if (!server.user) throw new Error('user not found')
      server.sessions.delete(provider.token)
      issue()
    },
    clearToken() { provider.authenticated = false; provider.token = undefined; provider.tokenParsed = undefined },
  }
  // Keycloak Account REST API. The deadline is read-only for the account owner.
  const fetch = async (url, {method, headers, body}) => {
    assert.equal(url, account)
    const token = headers.Authorization?.replace(/^Bearer /, '')
    if (!server.user || !server.sessions.has(token)) return {ok: false, status: 401}
    if (method === 'GET') return {ok: true, status: 200, json: async () => structuredClone(server.user)}
    const next = JSON.parse(body)
    server.writes.push(next)
    const was = server.user.attributes.idpassDeletionCancelBefore, now = next.attributes?.idpassDeletionCancelBefore
    if (JSON.stringify(was) !== JSON.stringify(now)) return {ok: false, status: 400}
    server.user = {...server.user, attributes: next.attributes}
    return {ok: true, status: 204}
  }
  // Stands in for Keycloak's deletion job once the deadline has passed.
  server.finish = () => { server.user = null }
  const auth = new Idpass(provider, {returnTo: 'http://localhost:5173/'})
  return {server, provider, auth, deletion: new AccountDeletion(auth, provider, {fetch})}
}

test('ID-89-A süresi dolmamış başvuru iptal edilir ve iptal kullanıcıya doğrulanır', async () => {
  const {server, auth, deletion} = sandbox()
  await auth.start()
  const before = await deletion.status()
  assert.equal(before.status, 'pending')
  assert.equal(before.cancelBefore, server.user.attributes.idpassDeletionCancelBefore[0])

  const [result, again] = await Promise.all([deletion.cancel(), deletion.cancel()])
  assert.equal(result, again)
  assert.equal(result.status, 'cancelled')
  assert.equal(result.requestedAt, before.requestedAt)
  assert.equal(server.writes.length, 1)
  assert.equal(server.user.attributes.idpassDeletionRequestedAt, undefined)
  assert.equal(server.user.attributes.idpassDeletionVerifiedAt, undefined)
  assert.equal(await deletion.status(), null)
  assert.equal(auth.state.authenticated, true)
  assert.equal(server.user.email, 'ayse@example.test')
})

test('ID-89-B sonuçlanmış silmede hesap kendiliğinden yeniden açılmaz', async () => {
  const {server, auth, deletion} = sandbox({cancelBefore: iso(-1)})
  await auth.start()
  // The deadline has passed but the job has not run yet. Cancellation is refused without a write.
  await assert.rejects(deletion.cancel(), {message: 'İptal süresi doldu'})
  assert.deepEqual(server.writes, [])
  assert.ok(server.user.attributes.idpassDeletionRequestedAt)

  server.finish()
  await assert.rejects(deletion.cancel())
  assert.equal(server.user, null)
  assert.deepEqual(server.writes, [])
  assert.equal(server.logins, 0)
  assert.equal(server.registers, 0)
  assert.equal(auth.state.authenticated, false)
  assert.equal(auth.identity, null)
})

test('Son iptal anı sağlayıcıdan okunur, eksikse iptal yapılmaz', async () => {
  const {server, auth, deletion} = sandbox({cancelBefore: null})
  await auth.start()
  assert.equal((await deletion.status()).cancelBefore, null)
  await assert.rejects(deletion.cancel(), {message: 'İptal süresi okunamadı'})
  assert.deepEqual(server.writes, [])

  server.user.attributes.idpassDeletionCancelBefore = [iso(600)]
  assert.equal((await deletion.cancel()).status, 'cancelled')
})

test('Yalnız bekleyen talep iptal edilir', async () => {
  const {server, auth, deletion} = sandbox()
  await auth.start()
  delete server.user.attributes.idpassDeletionRequestedAt
  delete server.user.attributes.idpassDeletionVerifiedAt
  await assert.rejects(deletion.cancel(), {message: 'Bekleyen silme talebi yok'})
  assert.deepEqual(server.writes, [])
})

test('Girişsiz kullanıcı iptal edemez ve sağlayıcıya istek gitmez', async () => {
  const {server, provider, deletion} = sandbox()
  provider.init = async () => false
  await assert.rejects(deletion.cancel(), {message: 'Giriş gerekli'})
  assert.deepEqual(server.writes, [])
})

test('Son iptal anını yalnız yönetici değiştirebilir', () => {
  const realmFile = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url)))
  const [profile] = realmFile.components['org.keycloak.userprofile.UserProfileProvider']
  const {attributes} = JSON.parse(profile.config['kc.user.profile.config'][0])
  const byName = Object.fromEntries(attributes.map(a => [a.name, a]))
  assert.deepEqual(byName.idpassDeletionCancelBefore.permissions, {view: ['admin', 'user'], edit: ['admin']})
  assert.deepEqual(byName.idpassDeletionRequestedAt.permissions.edit, ['admin', 'user'])
  assert.deepEqual(byName.idpassDeletionVerifiedAt.permissions.edit, ['admin', 'user'])
})
