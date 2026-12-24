import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass, ProtectedPage} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'

// Stands in for Keycloak 26 with the update-email feature and two local mailboxes.
// The rules come from keycloak.json. Real mail never leaves the test.
class LocalKeycloak {
  users = new Map()
  boxes = new Map()
  now = 0
  logins = []
  #links = new Map()
  #seq = 0

  constructor(...addresses) {
    for (const address of addresses) this.boxes.set(address, [])
  }

  verifiedUser(email) {
    const user = {id: 'kc-' + (++this.#seq), email, emailVerified: true}
    this.users.set(user.id, user)
    return user
  }

  #deliver(to, link) {
    assert.ok(this.boxes.has(to), 'only local mailboxes receive mail')
    this.boxes.get(to).push({to, from: realm.smtpServer.from, link})
  }

  // UPDATE_EMAIL required action with verifyEmail on: the address waits until its link is opened.
  submitNewEmail(userId, address) {
    assert.equal(realm.verifyEmail, true)
    for (const other of this.users.values()) {
      if (other.email === address) return 'emailExists'
    }
    const link = 'http://localhost:8080/realms/' + realm.realm + '/login-actions/action-token?key=t' + (++this.#seq)
    this.#links.set(link, {user: userId, email: address, expires: this.now + realm.actionTokenGeneratedByUserLifespan})
    this.#deliver(address, link)
    return 'pending'
  }

  open(link) {
    const token = this.#links.get(link)
    if (!token || this.now > token.expires) return 'expired'
    this.#links.delete(link)
    const user = this.users.get(token.user)
    user.email = token.email
    user.emailVerified = true
    return 'updated'
  }

  // keycloak-js adapter. `typed` is what the person types on Keycloak's own pages.
  adapter(user, typed = {}) {
    const server = this
    return {
      authenticated: false,
      init: async () => false,
      clearToken() { this.authenticated = false; this.tokenParsed = undefined },
      async login(options) {
        server.logins.push(options)
        if (options.action === 'UPDATE_EMAIL') {
          // Keycloak asks for the password again because of prompt=login.
          if (options.prompt !== 'login' || typed.password !== 'correct') throw new Error('reauth failed')
          server.submitNewEmail(user.id, typed.newEmail)
        }
        const current = server.users.get(user.id)
        this.authenticated = true
        Object.assign(this, claims(current.id, current.emailVerified))
        this.tokenParsed.email = current.email
      },
      register: async () => {},
      logout: async () => {},
      updateToken: async () => true,
    }
  }
}

const OLD = 'ayse@eski.test', NEW = 'ayse@yeni.test', THIRD = 'ayse@ucuncu.test'

async function signedIn(keycloak, user, typed) {
  const app = new Idpass(keycloak.adapter(user, typed), {returnTo})
  await app.login()
  assert.equal(app.state.authenticated, true)
  return app
}

test('Görüntü e-posta değişikliği özelliğini açar ve bağlantı süresi sınırlıdır', () => {
  assert.match(read('Dockerfile'), /^CMD .*"--features=update-email,recovery-codes"/m)
  assert.equal(realm.verifyEmail, true)
  assert.equal(realm.duplicateEmailsAllowed, false)
  assert.ok(realm.actionTokenGeneratedByUserLifespan > 0)
})

test('ID-28-A yeni kutudaki geçerli bağlantı yeni adresi geçerli yapar, hesap numarası değişmez', async () => {
  const keycloak = new LocalKeycloak(OLD, NEW)
  const ayse = keycloak.verifiedUser(OLD)
  const app = await signedIn(keycloak, ayse, {password: 'correct', newEmail: NEW})
  const subject = app.identity.subject
  assert.equal(app.email, OLD)

  const state = await app.changeEmail()
  assert.deepEqual(state, {status: 'authenticated', authenticated: true})
  const request = keycloak.logins.at(-1)
  assert.deepEqual(request, {redirectUri: returnTo, action: 'UPDATE_EMAIL', prompt: 'login'})
  assert.equal(JSON.stringify(request).includes(NEW), false, 'the app never sends the address')

  // Pending: the old address stays until the link is opened.
  assert.equal(keycloak.users.get(ayse.id).email, OLD)
  assert.equal(app.email, OLD)
  assert.equal(keycloak.boxes.get(OLD).length, 0)
  assert.equal(keycloak.boxes.get(NEW).length, 1)

  keycloak.now += 60
  assert.equal(keycloak.open(keycloak.boxes.get(NEW)[0].link), 'updated')
  assert.equal(keycloak.users.get(ayse.id).email, NEW)

  const after = await signedIn(keycloak, ayse)
  assert.equal(after.email, NEW)
  assert.equal(after.identity.subject, subject)
  assert.equal(after.identity.subject, ayse.id)
})

test('ID-28-B süresi dolmuş bağlantı ikinci adresi onaylamaz, son doğrulanmış adres kalır', async () => {
  const keycloak = new LocalKeycloak(OLD, NEW, THIRD)
  const ayse = keycloak.verifiedUser(OLD)
  const first = await signedIn(keycloak, ayse, {password: 'correct', newEmail: NEW})
  await first.changeEmail()
  assert.equal(keycloak.open(keycloak.boxes.get(NEW)[0].link), 'updated')

  const second = await signedIn(keycloak, ayse, {password: 'correct', newEmail: THIRD})
  await second.changeEmail()
  assert.equal(keycloak.boxes.get(THIRD).length, 1)
  keycloak.now += realm.actionTokenGeneratedByUserLifespan + 1
  assert.equal(keycloak.open(keycloak.boxes.get(THIRD)[0].link), 'expired')

  assert.equal(keycloak.users.get(ayse.id).email, NEW)
  assert.equal(keycloak.users.get(ayse.id).emailVerified, true)
  const after = await signedIn(keycloak, ayse)
  assert.equal(after.email, NEW)
  assert.equal(after.identity.subject, ayse.id)
})

test('E-posta değişikliği giriş ister ve yeniden doğrulama olmadan adres beklemeye girmez', async () => {
  const keycloak = new LocalKeycloak(OLD, NEW)
  const ayse = keycloak.verifiedUser(OLD)
  const guest = new Idpass(keycloak.adapter(ayse), {returnTo})
  await assert.rejects(guest.changeEmail(), /Giriş gerekli/)
  assert.equal(keycloak.logins.length, 0)

  const app = await signedIn(keycloak, ayse, {password: 'wrong', newEmail: NEW})
  const page = new ProtectedPage(app, async () => 'gizli')
  await page.open()
  await assert.rejects(app.changeEmail(), /E-posta değiştirilemedi/)
  assert.equal(keycloak.boxes.get(NEW).length, 0)
  assert.equal(keycloak.users.get(ayse.id).email, OLD)
  assert.equal(app.state.authenticated, true)
  assert.equal(app.email, OLD)
  assert.equal(page.content, null)
})

test('Değişiklik sonunda başka hesap dönerse oturum kapanır', async () => {
  const keycloak = new LocalKeycloak(OLD)
  const ayse = keycloak.verifiedUser(OLD)
  const other = keycloak.verifiedUser('baska@yerel.test')
  const adapter = keycloak.adapter(ayse)
  const app = new Idpass(adapter, {returnTo})
  await app.login()
  adapter.login = async function () { Object.assign(this, claims(other.id, true)) }
  await assert.rejects(app.changeEmail(), /E-posta değiştirilemedi/)
  assert.equal(app.state.authenticated, false)
  assert.equal(app.identity, null)
  assert.equal(app.email, null)
})

test('IP-B45 adres değişikliği açık kalır ve yeni adres doğrulama ister', () => {
  const action = realm.requiredActions.find(item => item.alias === 'UPDATE_EMAIL')
  assert.equal(action?.providerId, 'UPDATE_EMAIL')
  assert.equal(action.enabled, true)
  assert.equal(action.defaultAction, false)
  assert.equal(realm.verifyEmail, true)
  assert.equal(realm.editUsernameAllowed, false)
  assert.ok(realm.enabledEventTypes.includes('UPDATE_EMAIL'))
})
