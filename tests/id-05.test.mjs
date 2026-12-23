import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url)))
const returnTo = 'http://localhost:5173/'

// Stands in for Keycloak and the local mailbox. Rules come from keycloak.json.
class LocalKeycloak {
  users = new Map()
  mailbox = []
  now = 0
  #links = new Map()

  register(email) {
    assert.equal(realm.registrationAllowed, true)
    assert.equal(realm.verifyEmail, true)
    const user = {id: 'u' + (this.users.size + 1), email, emailVerified: false}
    this.users.set(user.id, user)
    const link = 'http://localhost:8080/verify/' + user.id + '/' + this.mailbox.length
    this.#links.set(link, {user: user.id, expires: this.now + realm.actionTokenGeneratedByUserLifespan})
    this.mailbox.push({to: user.email, from: realm.smtpServer.from, link})
    return user
  }

  open(link) {
    const token = this.#links.get(link)
    if (!token || this.now > token.expires) return 'expired'
    this.#links.delete(link)
    this.users.get(token.user).emailVerified = true
    return 'verified'
  }

  // keycloak-js adapter. Without verifyEmail the token would still say email_verified false.
  adapter(user) {
    const server = this
    return {
      authenticated: false,
      init: async () => false,
      async login() {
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

function setup() {
  const keycloak = new LocalKeycloak()
  const ayse = keycloak.register('ayse@example.test')
  const mehmet = keycloak.register('mehmet@example.test')
  const mailFor = user => keycloak.mailbox.filter(mail => mail.to === user.email)
  return {keycloak, ayse, mehmet, mailFor}
}

test('Yerel ayar e-posta doğrulamasını zorunlu tutar ve bağlantıyı yerel kutuya gönderir', () => {
  assert.equal(realm.verifyEmail, true)
  assert.equal(realm.registrationEmailAsUsername, true)
  assert.equal(realm.editUsernameAllowed, false)
  assert.equal(realm.duplicateEmailsAllowed, false)
  assert.equal(realm.smtpServer.host, 'host.docker.internal')
  assert.equal(realm.smtpServer.port, '1025')
  assert.ok(realm.actionTokenGeneratedByUserLifespan > 0)
})

test('Kayıt isteği adres taşımaz, bağlantı yalnız kayıt adresine gider', async () => {
  const calls = []
  const app = new Idpass({init: async () => false, register: async request => calls.push(request)}, {returnTo})
  await app.register()
  assert.deepEqual(calls, [{redirectUri: returnTo}])
  const {keycloak, ayse, mehmet, mailFor} = setup()
  assert.equal(keycloak.mailbox.length, 2)
  assert.equal(mailFor(ayse).length, 1)
  assert.equal(mailFor(mehmet).length, 1)
  assert.notEqual(mailFor(ayse)[0].link, mailFor(mehmet)[0].link)
})

test('ID-05-A geçerli bağlantı yalnız ilgili hesabı doğrular ve giriş açılır', async () => {
  const {keycloak, ayse, mehmet, mailFor} = setup()
  const before = new Idpass(keycloak.adapter(ayse), {returnTo})
  await before.login()
  assert.deepEqual(before.state, {status: 'unverified', authenticated: false})
  assert.equal(before.identity, null)
  await assert.rejects(before.authorize(), /Giriş gerekli/)

  keycloak.now += 60
  assert.equal(keycloak.open(mailFor(ayse)[0].link), 'verified')
  assert.equal(keycloak.users.get(ayse.id).emailVerified, true)
  assert.equal(keycloak.users.get(mehmet.id).emailVerified, false)

  const verified = new Idpass(keycloak.adapter(ayse), {returnTo})
  await verified.login()
  assert.deepEqual(verified.state, {status: 'authenticated', authenticated: true})

  const other = new Idpass(keycloak.adapter(mehmet), {returnTo})
  await other.login()
  assert.deepEqual(other.state, {status: 'unverified', authenticated: false})
})

test('ID-05-B süresi dolmuş bağlantı hesabı doğrulamaz ve erişim kapalı kalır', async () => {
  const {keycloak, mehmet, mailFor} = setup()
  keycloak.now += realm.actionTokenGeneratedByUserLifespan + 1
  assert.equal(keycloak.open(mailFor(mehmet)[0].link), 'expired')
  assert.equal(keycloak.users.get(mehmet.id).emailVerified, false)

  const app = new Idpass(keycloak.adapter(mehmet), {returnTo})
  await app.login()
  assert.deepEqual(app.state, {status: 'unverified', authenticated: false})
  await app.refresh()
  assert.equal(app.state.authenticated, false)
})

test('Doğrulanmamış oturum yeniden açılışta da uygulamaya girmez', async () => {
  const adapter = {authenticated: true, ...claims('u1', false), init: async () => true}
  const app = new Idpass(adapter, {returnTo})
  assert.deepEqual(await app.start(), {status: 'unverified', authenticated: false})
  delete adapter.tokenParsed.email_verified
  const missing = new Idpass(adapter, {returnTo})
  assert.equal((await missing.start()).authenticated, false)
})
