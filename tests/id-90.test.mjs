import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {ApprovedAccountDeletion, KeycloakDeletionAccounts} from '@atonota/idpass/deletion'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const authServerUrl = 'http://localhost:8080'
const issuer = `${authServerUrl}/realms/${realm.realm}`
const ADMIN_TOKEN = 'id90-admin-token'
const NOW = Date.parse('2026-12-23T10:00:00.000Z')
const EXPIRED = '11111111-9090-4111-8111-000000000001'
const HELD = '22222222-9090-4222-8222-000000000002'

// Every trial gets its own in-memory Keycloak 26 stand-in. No trial shares users with another one.
// It answers the Admin REST user endpoints and a sign-in check that stands for the password form.
class TrialKeycloak {
  #users = new Map()
  requests = []
  beforeRead = []
  profileAttributes = JSON.parse(realm.components['org.keycloak.userprofile.UserProfileProvider'][0].config['kc.user.profile.config'][0]).attributes

  add(id, {username, password, attributes}) {
    this.#users.set(id, {id, username, enabled: true, password, attributes: structuredClone(attributes)})
  }

  has(id) { return this.#users.has(id) }

  setAttribute(id, name, values) { this.#users.get(id).attributes[name] = values }

  // Keycloak checks the password. The application never sees or stores it.
  signIn(username, password) {
    for (const user of this.#users.values()) {
      if (user.username === username && user.password === password && user.enabled) return {sub: user.id}
    }
    return null
  }

  fetch = async (url, init = {}) => {
    const method = init.method ?? 'GET'
    this.requests.push({method, url})
    assert.equal(init.redirect, 'error')
    assert.equal(init.credentials, 'omit')
    if (init.headers?.authorization !== `Bearer ${ADMIN_TOKEN}`) return new Response(null, {status: 401})
    const prefix = `${authServerUrl}/admin/realms/${realm.realm}/users/`
    if (!url.startsWith(prefix)) return new Response(null, {status: 404})
    const [path, query = ''] = url.slice(prefix.length).split('?')
    const id = decodeURIComponent(path)
    if (method === 'GET') {
      const hook = this.beforeRead.shift()
      if (hook) hook()
      const user = this.#users.get(id)
      if (!user) return Response.json({error: 'User not found'}, {status: 404})
      const {password, ...view} = user
      // Keycloak 26 keeps only attributes its user profile defines.
      const names = new Set(this.profileAttributes.map(a => a.name))
      view.attributes = Object.fromEntries(Object.entries(view.attributes).filter(([name]) => names.has(name)))
      if (query === 'userProfileMetadata=true') {
        view.userProfileMetadata = {attributes: this.profileAttributes.map(({name}) => ({name}))}
      }
      return Response.json(structuredClone(view))
    }
    if (method === 'DELETE') {
      if (!this.#users.delete(id)) return Response.json({error: 'User not found'}, {status: 404})
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 405})
  }
}

function approvedRequest({cancelBefore, hold} = {}) {
  return {
    idpassDeletionRequestedAt: ['2026-11-01T09:00:00.000Z'],
    idpassDeletionVerifiedAt: ['2026-11-01T09:05:00.000Z'],
    idpassDeletionCancelBefore: [cancelBefore ?? '2026-12-01T09:05:00.000Z'],
    ...(hold === undefined ? {} : {idpassDeletionHold: [hold]}),
  }
}

// Opens a separate trial space: one stand-in, one job, two isolated sample accounts.
function trialSpace() {
  const keycloak = new TrialKeycloak()
  keycloak.add(EXPIRED, {username: 'id90-sure-dolan', password: 'trial-only-a', attributes: approvedRequest()})
  keycloak.add(HELD, {username: 'id90-koruma', password: 'trial-only-b', attributes: approvedRequest({hold: 'Mahkeme kararı'})})
  const accounts = new KeycloakDeletionAccounts({url: authServerUrl, realm: realm.realm, token: async () => ADMIN_TOKEN, fetch: keycloak.fetch})
  const job = new ApprovedAccountDeletion({accounts, now: () => NOW})
  return {keycloak, job}
}

test('id-90.test.mjs#bir: ID-90-A süresi gelmiş örnek hesap silinir ve kimlik erişilemez olur', async () => {
  const {keycloak, job} = trialSpace()
  assert.deepEqual(keycloak.signIn('id90-sure-dolan', 'trial-only-a'), {sub: EXPIRED})

  const result = await job.run({issuer, subject: EXPIRED})

  assert.deepEqual(result, {status: 'deleted', issuer, subject: EXPIRED})
  assert.ok(Object.isFrozen(result))
  assert.equal(keycloak.has(EXPIRED), false)
  assert.equal(keycloak.signIn('id90-sure-dolan', 'trial-only-a'), null)
  await assert.rejects(job.run({issuer, subject: EXPIRED}), /Kullanıcı bulunamadı/)
  // Only the eligible trial identity is removed. The other sample account stays as it was.
  assert.equal(keycloak.has(HELD), true)
  assert.deepEqual(keycloak.signIn('id90-koruma', 'trial-only-b'), {sub: HELD})
  assert.deepEqual(keycloak.requests.filter(r => r.method === 'DELETE').map(r => r.url),
    [`${authServerUrl}/admin/realms/${realm.realm}/users/${EXPIRED}`])
})

test('id-90.test.mjs#iki: ID-90-B koruma kararı olan hesap silinmez', async () => {
  const {keycloak, job} = trialSpace()

  const result = await job.run({issuer, subject: HELD})

  assert.deepEqual(result, {status: 'kept', reason: 'hold', issuer, subject: HELD})
  assert.equal(keycloak.has(HELD), true)
  assert.deepEqual(keycloak.signIn('id90-koruma', 'trial-only-b'), {sub: HELD})
  assert.equal(keycloak.requests.some(r => r.method === 'DELETE'), false)
  // The expired sample in the same space is untouched by the held account's run.
  assert.equal(keycloak.has(EXPIRED), true)
})

test('ID-90: koruma kararı silmeden hemen önce gelirse hesap silinmez', async () => {
  const {keycloak, job} = trialSpace()
  keycloak.beforeRead.push(() => {}, () => keycloak.setAttribute(EXPIRED, 'idpassDeletionHold', ['Denetim']))

  const result = await job.run({issuer, subject: EXPIRED})

  assert.equal(result.status, 'kept')
  assert.equal(result.reason, 'hold')
  assert.equal(keycloak.has(EXPIRED), true)
  assert.equal(keycloak.requests.some(r => r.method === 'DELETE'), false)
})

test('ID-90: süresi dolmamış, onaylanmamış veya okunamayan talep silinmez', async () => {
  const cases = [
    [approvedRequest({cancelBefore: '2026-12-24T00:00:00.000Z'}), 'not-due'],
    [approvedRequest({cancelBefore: new Date(NOW).toISOString()}), 'deleted'],
    [{idpassDeletionRequestedAt: ['2026-11-01T09:00:00.000Z'], idpassDeletionCancelBefore: ['2026-12-01T00:00:00.000Z']}, 'not-approved'],
    [{}, 'not-requested'],
    [approvedRequest({cancelBefore: 'yarın'}), 'not-due'],
    [{...approvedRequest(), idpassDeletionVerifiedAt: ['2026-10-01T00:00:00.000Z']}, 'not-approved'],
    [approvedRequest({hold: ''}), 'hold'],
    [{...approvedRequest(), idpassDeletionHold: ['false', 'Dava']}, 'hold'],
    [approvedRequest({cancelBefore: '2026-12-01 09:05'}), 'not-due'],
    // A deadline left over from an earlier request does not open a new one.
    [approvedRequest({cancelBefore: '2026-10-01T00:00:00.000Z'}), 'not-due'],
  ]
  for (const [attributes, expected] of cases) {
    const keycloak = new TrialKeycloak()
    keycloak.add(EXPIRED, {username: 'id90', password: 'trial-only', attributes})
    const accounts = new KeycloakDeletionAccounts({url: authServerUrl, realm: realm.realm, token: async () => ADMIN_TOKEN, fetch: keycloak.fetch})
    const result = await new ApprovedAccountDeletion({accounts, now: () => NOW}).run({issuer, subject: EXPIRED})
    if (expected === 'deleted') {
      assert.equal(result.status, 'deleted')
      assert.equal(keycloak.has(EXPIRED), false)
    } else {
      assert.equal(result.status, 'kept', JSON.stringify(attributes))
      assert.equal(result.reason, expected, JSON.stringify(attributes))
      assert.equal(keycloak.has(EXPIRED), true)
    }
  }
})

test('ID-90: koruma alanı Keycloak profilinde yoksa iş durur ve hesap silinmez', async () => {
  const {keycloak, job} = trialSpace()
  keycloak.profileAttributes = keycloak.profileAttributes.filter(a => a.name !== 'idpassDeletionHold')
  await assert.rejects(job.run({issuer, subject: HELD}), /Silme alanları tanımlı değil/)
  assert.equal(keycloak.has(HELD), true)
  assert.equal(keycloak.requests.some(r => r.method === 'DELETE'), false)
})

test('ID-90: başka sağlayıcının kimliği ve yetkisiz istek reddedilir', async () => {
  const {keycloak, job} = trialSpace()
  await assert.rejects(job.run({issuer: 'https://other.example/realms/idpass', subject: EXPIRED}), /Sağlayıcı adresi eşleşmedi/)
  await assert.rejects(job.run({issuer, subject: '../users'}), /Geçersiz kullanıcı numarası/)
  const denied = new KeycloakDeletionAccounts({url: authServerUrl, realm: realm.realm, token: async () => 'wrong', fetch: keycloak.fetch})
  await assert.rejects(new ApprovedAccountDeletion({accounts: denied, now: () => NOW}).run({issuer, subject: EXPIRED}), /izin vermedi/)
  assert.equal(keycloak.has(EXPIRED), true)
  assert.throws(() => new KeycloakDeletionAccounts({url: 'http://idp.example', realm: realm.realm, token: async () => ADMIN_TOKEN}), /Geçersiz/)
})

test('ID-90: hesap kaydında parola tutulmaz ve koruma alanını yalnız yönetici değiştirir', () => {
  const profile = JSON.parse(realm.components['org.keycloak.userprofile.UserProfileProvider'][0].config['kc.user.profile.config'][0])
  const byName = Object.fromEntries(profile.attributes.map(a => [a.name, a]))
  for (const name of ['idpassDeletionRequestedAt', 'idpassDeletionVerifiedAt', 'idpassDeletionCancelBefore', 'idpassDeletionHold']) {
    assert.ok(byName[name], name)
  }
  // The person never sees or changes the deletion fields on their own forms.
  for (const name of Object.keys(byName).filter(n => n.startsWith('idpassDeletion'))) {
    assert.deepEqual(byName[name].permissions, {view: ['admin'], edit: ['admin']}, name)
  }
  const source = readFileSync(new URL('../deletion.mjs', import.meta.url), 'utf8')
  assert.doesNotMatch(source, /password|console\./i)
})
