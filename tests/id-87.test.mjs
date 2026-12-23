import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const realmFile = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'

// Stands in for one Keycloak realm. Each example builds its own, so the two never share state.
// Like Keycloak, a disabled user cannot start a new sign-in, and only manage-users may change a user.
class LocalKeycloak {
  #users = new Map()
  #tokens = new Map()
  #seq = 0
  requests = []

  constructor(name) {
    this.realm = name
    this.clientId = realmFile.clients[0].clientId
    this.issuer = `${origin}/realms/${name}`
  }

  createUser(email, password, roles = []) {
    const id = `00000000-0000-4000-8000-${String(++this.#seq).padStart(12, '0')}`
    this.#users.set(id, {id, username: email, email, emailVerified: true, enabled: true, firstName: 'Ad', lastName: 'Soyad', password, roles})
    return id
  }

  // Returns the public record only. Keycloak never sends the password back.
  user(id) {
    const {password, roles, ...rest} = this.#users.get(id)
    return structuredClone(rest)
  }

  signIn(email, password) {
    const user = [...this.#users.values()].find(u => u.email === email)
    if (!user || user.password !== password || !user.enabled) return null
    const token = 'token-' + (++this.#seq)
    this.#tokens.set(token, user.id)
    return {token, user}
  }

  refresh(token) {
    const user = this.#users.get(this.#tokens.get(token))
    if (!user?.enabled) throw new Error('invalid_grant')
  }

  fetch = async (url, init) => {
    this.requests.push({url, method: init.method})
    const json = (status, body) => ({status, ok: status < 300, json: async () => body})
    const path = new URL(url).pathname
    const match = path.match(/^\/admin\/realms\/([^/]+)\/users\/([^/]+)$/)
    if (!match || decodeURIComponent(match[1]) !== this.realm) return json(404)
    const caller = this.#users.get(this.#tokens.get(init.headers.Authorization?.replace(/^Bearer /, '')))
    if (!caller?.enabled) return json(401)
    if (!caller.roles.includes('manage-users')) return json(403)
    const target = this.#users.get(decodeURIComponent(match[2]))
    if (!target) return json(404)
    if (init.method === 'GET') return json(200, this.user(target.id))
    if (init.method === 'PUT') {
      const body = JSON.parse(init.body)
      assert.equal('password' in body, false)
      Object.assign(target, body)
      return json(204)
    }
    return json(405)
  }

  // A keycloak-js stand-in bound to this realm. The browser types the password into Keycloak.
  adapter(email, password) {
    const kc = this
    return {
      authServerUrl: origin, realm: kc.realm, clientId: kc.clientId, authenticated: false,
      async init() { return false },
      async login() {
        const session = kc.signIn(email, password)
        if (!session) return
        this.authenticated = true
        this.token = session.token
        this.tokenParsed = {iss: kc.issuer, sub: session.user.id, azp: kc.clientId,
          exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
      },
      async updateToken() { kc.refresh(this.token) },
      clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined },
      async logout() {},
    }
  }
}

async function setup(name) {
  const kc = new LocalKeycloak(name)
  const member = kc.createUser('uye@example.test', 'uye-parola')
  kc.createUser('yonetici@example.test', 'yonetici-parola', ['manage-users'])
  const admin = new Idpass(kc.adapter('yonetici@example.test', 'yonetici-parola'), {returnTo, fetch: kc.fetch})
  await admin.login()
  assert.equal(admin.state.status, 'authenticated')
  const memberLogin = async () => {
    const app = new Idpass(kc.adapter('uye@example.test', 'uye-parola'), {returnTo, fetch: kc.fetch})
    await app.login()
    return app.state.status
  }
  return {kc, member, admin, memberLogin}
}

test('ID-87-A onaylı dondurma yeni girişleri durdurur', async () => {
  const {kc, member, admin, memberLogin} = await setup('id-87-a')
  assert.equal(await memberLogin(), 'authenticated')
  const before = kc.user(member)

  let asked = 0
  const result = await admin.freezeAccount(member, {confirm: async () => { asked++; return true }})

  assert.equal(asked, 1)
  assert.deepEqual(result, {subject: member, status: 'frozen'})
  assert.deepEqual(kc.user(member), {...before, enabled: false})
  assert.equal(await memberLogin(), 'guest')
  assert.equal(admin.state.status, 'authenticated')
  assert.deepEqual(kc.requests.map(r => r.method), ['GET', 'PUT', 'GET'])
})

test('ID-87-B iptal edilen işlem hesap durumunu değiştirmez', async () => {
  const {kc, member, admin, memberLogin} = await setup('id-87-b')
  const before = kc.user(member)

  const result = await admin.freezeAccount(member, {confirm: async () => false})

  assert.deepEqual(result, {subject: member, status: 'cancelled'})
  assert.deepEqual(kc.requests, [])
  assert.deepEqual(kc.user(member), before)
  assert.equal(await memberLogin(), 'authenticated')
})

test('ID-87 sağlayıcı onay vermezse hesap değişmez', async () => {
  const kc = new LocalKeycloak('id-87-yetkisiz')
  const member = kc.createUser('uye@example.test', 'uye-parola')
  kc.createUser('diger@example.test', 'diger-parola')
  const other = new Idpass(kc.adapter('diger@example.test', 'diger-parola'), {returnTo, fetch: kc.fetch})
  await other.login()
  const before = kc.user(member)

  await assert.rejects(other.freezeAccount(member, {confirm: async () => true}), /izin vermedi/)

  assert.deepEqual(kc.user(member), before)
  assert.equal(kc.requests.some(r => r.method === 'PUT'), false)
})

test('ID-87 giriş yapılmadan veya kendi hesabı için dondurma reddedilir', async () => {
  const {kc, admin} = await setup('id-87-sinir')
  const guest = new Idpass(kc.adapter('yok@example.test', 'x'), {returnTo, fetch: kc.fetch})
  await assert.rejects(guest.freezeAccount('00000000-0000-4000-8000-000000000001', {confirm: async () => true}), /Giriş gerekli/)
  await assert.rejects(admin.freezeAccount(admin.identity.subject, {confirm: async () => true}), /Kendi hesabınızı/)
  await assert.rejects(admin.freezeAccount('../x', {confirm: async () => true}), TypeError)
  await assert.rejects(admin.freezeAccount('00000000-0000-4000-8000-000000000001'), TypeError)
  assert.deepEqual(kc.requests, [])
})

test('Onay sırasında kapanan oturumla hesap dondurulamaz', async () => {
  const {kc, member, admin} = await setup('id-87-c')
  await assert.rejects(admin.freezeAccount(member, {confirm: async () => {
    admin.close()
    return true
  }}))
  assert.equal(kc.requests.length, 0)
})
