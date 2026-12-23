import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const realmFile = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const profile = JSON.parse(realmFile.components['org.keycloak.userprofile.UserProfileProvider'][0].config['kc.user.profile.config'][0])
const declared = new Set(profile.attributes.filter(a => a.permissions.edit.includes('user')).map(a => a.name))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'
const now = () => Math.floor(Date.now() / 1000)

// Stands in for one Keycloak realm. Each example builds its own, so the two never share state.
// Like Keycloak's Account REST API, it only serves the token owner and keeps only declared attributes.
class LocalKeycloak {
  #users = new Map()
  #tokens = new Map()
  #seq = 0
  requests = []
  logins = []

  constructor(name) {
    this.realm = name
    this.clientId = realmFile.clients[0].clientId
    this.issuer = `${origin}/realms/${name}`
  }

  createUser(email, password) {
    const id = `00000000-0000-4000-8000-${String(++this.#seq).padStart(12, '0')}`
    this.#users.set(id, {id, username: email, email, emailVerified: true, firstName: 'Ad', lastName: 'Soyad', attributes: {}, password})
    return id
  }

  account(id) {
    const {password, ...rest} = this.#users.get(id)
    return structuredClone(rest)
  }

  signIn(email, password) {
    const user = [...this.#users.values()].find(u => u.email === email)
    if (!user || user.password !== password) return null
    const token = 'token-' + (++this.#seq)
    this.#tokens.set(token, user.id)
    return {token, user}
  }

  fetch = async (url, init) => {
    this.requests.push({url, method: init.method, body: init.body})
    const json = (status, body) => ({status, ok: status < 300, json: async () => body})
    if (new URL(url).pathname !== `/realms/${encodeURIComponent(this.realm)}/account`) return json(404)
    const user = this.#users.get(this.#tokens.get(init.headers.Authorization?.replace(/^Bearer /, '')))
    if (!user) return json(401)
    if (init.method === 'GET') return json(200, this.account(user.id))
    if (init.method === 'POST') {
      const body = JSON.parse(init.body)
      assert.equal('password' in body, false)
      if (body.id !== undefined && body.id !== user.id) return json(400)
      user.attributes = Object.fromEntries(Object.entries(body.attributes ?? {}).filter(([k]) => declared.has(k)))
      return json(204)
    }
    return json(405)
  }

  // A keycloak-js stand-in. The browser types the password into Keycloak, never into idpass.
  adapter(email, password, {signedInAgo = 0} = {}) {
    const kc = this
    let age = signedInAgo
    return {
      authServerUrl: origin, realm: kc.realm, clientId: kc.clientId, authenticated: false,
      async init() { return false },
      async login(options) {
        kc.logins.push(options)
        const session = kc.signIn(email, password)
        if (!session) return
        this.authenticated = true
        this.token = session.token
        this.tokenParsed = {iss: kc.issuer, sub: session.user.id, azp: kc.clientId,
          exp: now() + 300, auth_time: now() - age, email_verified: true}
        age = 0
      },
      async updateToken() {},
      clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined },
      async logout() {},
    }
  }
}

async function signIn(kc, email, password, options) {
  const app = new Idpass(kc.adapter(email, password, options), {returnTo, fetch: kc.fetch})
  await app.login()
  assert.equal(app.state.status, 'authenticated')
  return app
}

test('ID-88-A doğrulanmış silme isteği hesapta bir bekleyen talep gösterir', async () => {
  const kc = new LocalKeycloak('id-88-a')
  const owner = kc.createUser('sahip@example.test', 'sahip-parola')
  // Signed in 10 minutes ago. The request must ask Keycloak for the password again.
  const app = await signIn(kc, 'sahip@example.test', 'sahip-parola', {signedInAgo: 600})
  assert.equal(await app.deletionRequest(), null)

  const request = await app.requestDeletion(owner)
  assert.equal(kc.logins.length, 2)
  assert.equal(kc.logins[1].prompt, 'login')
  assert.equal(kc.logins[1].maxAge, 0)
  assert.equal(request.status, 'pending')
  assert.equal(request.subject, owner)
  assert.ok(Date.now() - Date.parse(request.verifiedAt) < 60_000)

  // A second call keeps the first request. The account shows exactly one pending request.
  const again = await app.requestDeletion(owner)
  assert.deepEqual(again, request)
  assert.deepEqual(await app.deletionRequest(), request)
  assert.deepEqual(kc.account(owner).attributes, {
    idpassDeletionRequestedAt: [request.requestedAt], idpassDeletionVerifiedAt: [request.verifiedAt]})
  assert.equal(kc.requests.filter(r => r.method === 'POST').length, 1)
  assert.ok(kc.requests.every(r => !String(r.body ?? '').includes('sahip-parola')))
  assert.equal(Object.isFrozen(request), true)
  assert.equal('requestedAt' in app.state, false)
})

test('ID-88-B başkasının hesap numarasıyla talep açılamaz', async () => {
  const kc = new LocalKeycloak('id-88-b')
  kc.createUser('sahip@example.test', 'sahip-parola')
  const other = kc.createUser('diger@example.test', 'diger-parola')
  const app = await signIn(kc, 'sahip@example.test', 'sahip-parola')
  const sent = kc.requests.length

  await assert.rejects(app.requestDeletion(other), {message: 'Başka hesap için talep açılamaz'})
  assert.equal(kc.requests.length, sent)
  assert.deepEqual(kc.account(other).attributes, {})
  assert.equal(await app.deletionRequest(), null)
  assert.equal(app.state.status, 'authenticated')

  const otherApp = await signIn(kc, 'diger@example.test', 'diger-parola')
  assert.equal(await otherApp.deletionRequest(), null)
})

test('Yeniden doğrulama olmazsa silme talebi açılmaz', async () => {
  const kc = new LocalKeycloak('id-88-c')
  const owner = kc.createUser('sahip@example.test', 'sahip-parola')
  const app = await signIn(kc, 'sahip@example.test', 'sahip-parola', {signedInAgo: 600})
  // Keycloak keeps the old sign-in time, for example when the person leaves the password page.
  const adapter = kc.adapter('sahip@example.test', 'sahip-parola', {signedInAgo: 600})
  const stale = new Idpass(adapter, {returnTo, fetch: kc.fetch})
  await stale.login()
  adapter.login = async () => {}
  await assert.rejects(stale.requestDeletion(owner), {message: 'Yeniden doğrulama gerekli'})
  assert.equal(kc.requests.filter(r => r.method === 'POST').length, 0)
  assert.equal(await app.deletionRequest(), null)
})

test('Girişsiz kullanıcı silme talebi açamaz', async () => {
  const kc = new LocalKeycloak('id-88-d')
  const owner = kc.createUser('sahip@example.test', 'sahip-parola')
  const app = new Idpass(kc.adapter('sahip@example.test', 'sahip-parola'), {returnTo, fetch: kc.fetch})
  await app.start()
  await assert.rejects(app.requestDeletion(owner), {message: 'Giriş gerekli'})
  await assert.rejects(app.deletionRequest(), {message: 'Giriş gerekli'})
  assert.equal(kc.requests.length, 0)
})
