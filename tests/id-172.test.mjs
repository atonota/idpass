import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {ControlOutageLogin, HttpControlPanel, KeycloakIntrospection, MemorySettingsStore} from '../cloud/control-outage.mjs'

const keycloakUrl = 'http://localhost:8080'
const panelUrl = 'http://localhost:9090'
const realm = 'idpass-local'
const audience = 'idpass-gateway'
const issuer = `${keycloakUrl}/realms/${realm}`
const start = Date.UTC(2026, 11, 24, 9, 0)

// Stands in for the Keycloak 26 token introspection endpoint.
// Each test makes its own instance, so tokens never leak between tests.
class LocalKeycloak {
  calls = 0
  down = false
  clientAuth = 'Basic ' + Buffer.from('idpass-gateway:' + randomUUID()).toString('base64')
  #tokens = new Map()

  constructor(clock) { this.clock = clock }

  signIn({sub, azp, organization, active = true, lifetime = 300, ...claims}) {
    const token = 'at-' + randomUUID()
    this.#tokens.set(token, {sub, azp, organization, active, aud: audience, ...claims, exp: Math.floor(this.clock.now / 1000) + lifetime})
    return token
  }

  fetch = async (input, init = {}) => {
    this.calls++
    if (this.gate) await this.gate
    if (this.down) throw new TypeError('fetch failed')
    const url = new URL(input)
    if (url.pathname !== `/realms/${realm}/protocol/openid-connect/token/introspect` || init.method !== 'POST') {
      return new Response(null, {status: 404})
    }
    if (init.headers?.authorization !== this.clientAuth) return new Response(null, {status: 401})
    const claims = this.#tokens.get(new URLSearchParams(init.body).get('token'))
    if (!claims || !claims.active || claims.exp * 1000 <= this.clock.now) return Response.json({active: false})
    return Response.json({active: true, iss: issuer, typ: 'Bearer', client_id: claims.azp, ...claims})
  }
}

// Stands in for the management panel API. up = false imitates the outage.
class LocalPanel {
  calls = 0
  up = true
  gate = null
  apps = new Map()

  set(organization, clientId, value) { this.apps.set(organization + '/' + clientId, {organization, clientId, ...value}) }

  fetch = async (input, init = {}) => {
    this.calls++
    if (this.gate) await this.gate
    if (!this.up) throw new TypeError('fetch failed')
    if (this.refused) return new Response(null, {status: this.refused})
    if (init.headers?.authorization !== 'Bearer panel-test') return new Response(null, {status: 401})
    const match = new URL(input).pathname.match(/^\/api\/organizations\/([^/]+)\/applications\/([^/]+)$/)
    const app = match && this.apps.get(decodeURIComponent(match[1]) + '/' + decodeURIComponent(match[2]))
    return app ? Response.json(app) : new Response(null, {status: 404})
  }
}

function setup({maxAge = 10 * 60_000} = {}) {
  const clock = {now: start}
  const keycloak = new LocalKeycloak(clock)
  const panel = new LocalPanel()
  const store = new MemorySettingsStore()
  panel.set('org-a', 'billing', {enabled: true, version: 1})
  const instance = service => new ControlOutageLogin({
    audience,
    panel: new HttpControlPanel({url: panelUrl, token: async () => 'panel-test', fetch: service.fetch}),
    keycloak: new KeycloakIntrospection({url: keycloakUrl, realm, clientAuth: async () => keycloak.clientAuth, fetch: keycloak.fetch}),
    store,
    now: () => clock.now,
    maxAge,
  })
  const token = (extra = {}) => keycloak.signIn({sub: 'user-1', azp: 'billing', organization: ['org-a'], ...extra})
  return {clock, keycloak, panel, store, login: instance(panel), instance, token}
}

test('ID-172-A: panel kapalı ve geçerli ayar varken kayıtlı uygulamada giriş çalışır', async () => {
  const {clock, keycloak, panel, login, token} = setup()
  const first = await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  assert.deepEqual(first, {ok: true, subject: 'user-1', organization: 'org-a', clientId: 'billing', source: 'panel'})

  panel.up = false
  clock.now += 9 * 60_000
  const before = keycloak.calls
  const second = await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  assert.deepEqual(second, {ok: true, subject: 'user-1', organization: 'org-a', clientId: 'billing', source: 'cache'})
  assert.equal(keycloak.calls, before + 1, 'Oturum kesinti sırasında da Keycloak ile doğrulanır')
})

test('ID-172-A red: panel kapalıyken Keycloak oturumu reddederse giriş durur', async () => {
  const {panel, login, token} = setup()
  await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  panel.up = false
  const inactive = await login.login({organization: 'org-a', clientId: 'billing', accessToken: token({active: false})})
  assert.deepEqual(inactive, {ok: false, reason: 'session-invalid'})
  const unknown = await login.login({organization: 'org-a', clientId: 'billing', accessToken: 'at-' + randomUUID()})
  assert.deepEqual(unknown, {ok: false, reason: 'session-invalid'})
  // A JWT that Keycloak never issued is not decoded or trusted locally.
  const forged = 'eyJhbGciOiJub25lIn0.' + Buffer.from(JSON.stringify({sub: 'user-1', azp: 'billing'})).toString('base64url') + '.'
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: forged}), {ok: false, reason: 'session-invalid'})
})

test('ID-172-B: önbellek süresi bitmiş uygulamada yeni giriş güvenli biçimde durur', async () => {
  const {clock, keycloak, panel, login, token} = setup({maxAge: 60_000})
  await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  panel.up = false

  clock.now = start + 60_000 - 1
  const last = await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  assert.equal(last.ok, true, 'Süre bitmeden bir milisaniye önce ayar geçerlidir')

  clock.now = start + 60_000
  const before = keycloak.calls
  const expired = await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  assert.deepEqual(expired, {ok: false, reason: 'control-unavailable'})
  assert.equal(keycloak.calls, before, 'Süresi geçmiş ayarla Keycloak isteği bile yapılmaz')
})

test('ID-172-B: panelin verdiği kısa önbellek süresi üst sınırın önüne geçer', async () => {
  const {clock, panel, login, token} = setup({maxAge: 10 * 60_000})
  panel.set('org-a', 'billing', {enabled: true, version: 1, cacheSeconds: 30})
  await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  panel.up = false
  clock.now = start + 30_000
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}), {ok: false, reason: 'control-unavailable'})
})

test('Hiç doğrulanmış ayar yoksa panel kesintisinde giriş durur', async () => {
  const {panel, login, token} = setup()
  panel.up = false
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}), {ok: false, reason: 'control-unavailable'})
})

test('Kaldırılmış izin eski ayarla ya da eski yanıtla yeniden canlanmaz', async () => {
  const {panel, store, login, token} = setup()
  await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  const stale = {...panel.apps.get('org-a/billing')}

  panel.apps.delete('org-a/billing')
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}), {ok: false, reason: 'application-removed'})

  panel.up = false
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}), {ok: false, reason: 'application-removed'})

  // A lagging panel copy still answers with the old version 1.
  panel.up = true
  panel.set('org-a', 'billing', stale)
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}), {ok: false, reason: 'application-removed'})

  // A real new grant has a higher version and opens the application again.
  panel.set('org-a', 'billing', {enabled: true, version: 2})
  assert.equal((await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})).ok, true)
  assert.equal(JSON.stringify(await store.get('org-a\nbilling')).includes('at-'), false, 'Önbellek oturum değeri tutmaz')
})

test('Panel uygulamayı kapalı bildirirse önbellek de kapanır', async () => {
  const {panel, login, token} = setup()
  await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  panel.set('org-a', 'billing', {enabled: false, version: 2})
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}), {ok: false, reason: 'application-removed'})
  panel.up = false
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}), {ok: false, reason: 'application-removed'})
})

test('Eş zamanlı girişler panele tek istek gönderir', async () => {
  const {panel, login, token} = setup()
  let open
  panel.gate = new Promise(resolve => { open = resolve })
  const work = Array.from({length: 5}, () => login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}))
  await new Promise(resolve => setImmediate(resolve))
  open()
  const results = await Promise.all(work)
  assert.equal(panel.calls, 1)
  assert.ok(results.every(result => result.ok && result.source === 'panel'))
})

test('Kaldırma yanıtı beklenirken başlayan eş zamanlı girişlerin hepsi durur', async () => {
  const {panel, login, token} = setup()
  await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  panel.apps.delete('org-a/billing')
  let open
  panel.gate = new Promise(resolve => { open = resolve })
  const work = Array.from({length: 4}, () => login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}))
  await new Promise(resolve => setImmediate(resolve))
  open()
  for (const result of await Promise.all(work)) assert.deepEqual(result, {ok: false, reason: 'application-removed'})
})

test('Başka kurumun veya başka uygulamanın oturumu reddedilir', async () => {
  const {panel, login, token} = setup()
  panel.set('org-b', 'billing', {enabled: true, version: 1})
  await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()})
  panel.up = false

  const otherOrg = token({organization: ['org-b']})
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: otherOrg}), {ok: false, reason: 'organization-mismatch'})
  // Keycloak can also send the organization claim as an object keyed by alias.
  const otherOrgObject = token({organization: {'org-b': {id: 'b'}}})
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: otherOrgObject}), {ok: false, reason: 'organization-mismatch'})
  const otherApp = token({azp: 'payroll'})
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: otherApp}), {ok: false, reason: 'application-mismatch'})
  // org-b never got a verified setting here, so its cache cannot borrow org-a's.
  assert.deepEqual(await login.login({organization: 'org-b', clientId: 'billing', accessToken: otherOrg}), {ok: false, reason: 'control-unavailable'})
})

test('Keycloak yanıt vermezse giriş güvenli biçimde durur', async () => {
  const {keycloak, login, token} = setup()
  const accessToken = token()
  keycloak.down = true
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken}), {ok: false, reason: 'keycloak-unavailable'})
})

test('Panelin bozuk ya da yanlış kuruma ait yanıtı önbelleğe yazılmaz', async () => {
  const {panel, store, login, token} = setup()
  panel.set('org-a', 'billing', {organization: 'org-b', enabled: true, version: 1})
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: token()}), {ok: false, reason: 'control-unavailable'})
  assert.equal(await store.get('org-a\nbilling'), undefined)
})

test('Geçersiz istek dış hizmete gitmeden reddedilir', async () => {
  const {keycloak, panel, login} = setup()
  assert.deepEqual(await login.login({organization: '../org-a', clientId: 'billing', accessToken: 'x'}), {ok: false, reason: 'invalid-request'})
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: 'a b'}), {ok: false, reason: 'session-invalid'})
  assert.deepEqual(await login.login({organization: 'org-a', clientId: 'billing', accessToken: 'x'.repeat(16385)}), {ok: false, reason: 'session-invalid'})
  assert.equal(panel.calls + keycloak.calls, 0)
})

test('Geciken ilk sürüm başka sunucunun kaydettiği kaldırma kararını değiştiremez', async () => {
  const {panel, login, instance, store, token, keycloak} = setup()
  const request = {organization: 'org-a', clientId: 'billing', accessToken: token()}
  const backup = new LocalPanel()
  backup.set('org-a', 'billing', {enabled: true, version: 1})
  let resume
  backup.gate = new Promise(resolve => { resume = resolve })
  const late = instance(backup).login(request)
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(backup.calls, 1)
  panel.set('org-a', 'billing', {enabled: false, version: 2})
  const denied = {ok: false, reason: 'application-removed'}
  assert.deepEqual(await login.login(request), denied)
  resume()
  assert.deepEqual(await late, denied)
  const entry = await store.get('org-a\nbilling')
  assert.equal(entry.removed, true)
  assert.equal(entry.version, 2)
  panel.up = false
  assert.deepEqual(await login.login(request), denied)
  assert.equal(keycloak.calls, 0)
  panel.up = true
  panel.set('org-a', 'billing', {enabled: true, version: 3})
  assert.equal((await login.login(request)).ok, true)
})

test('Yalnız beklenen hizmet ve uygulama için verilen erişim belgesi kabul edilir', async () => {
  const {login, token} = setup()
  const check = claims => login.login({organization: 'org-a', clientId: 'billing', accessToken: token(claims)})
  for (const typ of [undefined, 'ID', 'Refresh']) {
    assert.deepEqual(await check({typ}), {ok: false, reason: 'session-invalid'})
  }
  for (const claims of [{aud: undefined}, {aud: 'other'}, {aud: ['other']}, {aud: [audience, null]},
    {azp: undefined}, {client_id: 'other'}, {azp: 'other', client_id: 'billing'}]) {
    assert.deepEqual(await check(claims), {ok: false, reason: 'application-mismatch'})
  }
  assert.equal((await check({aud: [audience, 'other']})).ok, true)
  assert.equal((await check({azp: undefined, client_id: 'billing'})).ok, true)
})

for (const status of [401, 403]) {
  test(`Panel ${status} döndürürse kayıtlı izin kullanılamaz`, async () => {
    const {login, panel, token, keycloak} = setup()
    const request = {organization: 'org-a', clientId: 'billing', accessToken: token()}
    assert.equal((await login.login(request)).ok, true)
    panel.refused = status
    assert.deepEqual(await login.login(request), {ok: false, reason: 'control-refused'})
    panel.up = false
    assert.equal((await login.login(request)).ok, false)
    assert.equal(keycloak.calls, 1)
    panel.up = true
    panel.refused = null
    assert.equal((await login.login(request)).ok, true)
  })
}

test('Keycloak yanıtı beklenirken başka bir sunucu izni kaldırabilir', async () => {
  const {panel, login, instance, token, keycloak} = setup()
  const request = {organization: 'org-a', clientId: 'billing', accessToken: token()}
  let resume
  keycloak.gate = new Promise(resolve => { resume = resolve })
  const pending = login.login(request)
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(keycloak.calls, 1)
  panel.set('org-a', 'billing', {enabled: false, version: 2})
  const denied = {ok: false, reason: 'application-removed'}
  assert.deepEqual(await instance(panel).login(request), denied)
  resume()
  assert.deepEqual(await pending, denied)
})

test('Depo aynı panel sürümünde değişen kaydı eski işlemle ezmez', async () => {
  const store = new MemorySettingsStore()
  const active = {version: 1, removed: false, expiresAt: start + 1000}
  assert.equal(await store.compareAndSet('key', null, active), true)
  const old = await store.get('key')
  assert.equal(await store.compareAndSet('key', old.revision, {version: 1, removed: true}), true)
  assert.equal(await store.compareAndSet('key', old.revision, active), false)
  assert.equal((await store.get('key')).removed, true)
})
