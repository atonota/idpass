import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const verifyEmail = realm.requiredActions?.find(action => action.alias === 'VERIFY_EMAIL')
const cooldown = Number(verifyEmail?.config?.emailResendCooldownSeconds)

function parseProperties(path) {
  return Object.fromEntries(read(path).split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]))
}

// Stands in for Keycloak 26.8 VerifyEmail and the local mailbox. The cooldown comes from keycloak.json,
// as in EmailCooldownManager: one entry per user, a resend inside it only shows the remaining seconds.
class LocalKeycloak {
  users = new Map()
  mailbox = []
  page = null
  #links = new Map()
  #cooldowns = new Map()
  #seq = 0

  get now() { return Math.floor(Date.now() / 1000) }

  register(email) {
    const user = {id: 'u' + (this.users.size + 1), email, emailVerified: false}
    this.users.set(user.id, user)
    this.#send(user)
    return user
  }

  #send(user) {
    for (const [link, token] of this.#links) if (token.user === user.id) this.#links.delete(link)
    const link = 'http://localhost:8080/verify/' + user.id + '/' + (++this.#seq)
    this.#links.set(link, {user: user.id, expires: this.now + realm.actionTokenGeneratedByUserLifespan})
    this.#cooldowns.set(user.id, this.now + cooldown)
    this.mailbox.push({to: user.email, from: realm.smtpServer.from, link})
  }

  // VerifyEmail.processAction: the resend button on the verify-email page.
  resend(user) {
    const until = this.#cooldowns.get(user.id)
    if (until !== undefined && until > this.now) {
      this.page = {error: 'emailVerifySendCooldown', seconds: until - this.now}
      return
    }
    this.page = {info: 'emailVerifyInstruction1'}
    this.#send(user)
  }

  open(link) {
    const token = this.#links.get(link)
    if (!token || this.now > token.expires) return 'expired'
    this.#links.delete(link)
    this.users.get(token.user).emailVerified = true
    return 'verified'
  }

  adapter(user) {
    const server = this
    return {
      authenticated: false,
      calls: [],
      init: async () => false,
      async login(options = {}) {
        this.calls.push(options)
        const current = server.users.get(user.id)
        if (options.action === 'VERIFY_EMAIL') {
          // Address comes only from the account. The client never sends one.
          assert.equal(Object.hasOwn(options, 'email'), false)
          if (!current.emailVerified) server.resend(current)
          return
        }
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

async function lostFirstMail(t) {
  t.mock.timers.enable({apis: ['Date'], now: 1_000_000})
  const keycloak = new LocalKeycloak()
  const ayse = keycloak.register('ayse@example.test')
  keycloak.mailbox.length = 0
  const adapter = keycloak.adapter(ayse)
  const app = new Idpass(adapter, {returnTo})
  await app.login()
  assert.deepEqual(app.state, {status: 'unverified', authenticated: false})
  return {keycloak, ayse, adapter, app}
}

test('Keycloak yeniden gönderme için bekleme süresi uygular ve kalan süreyi Türkçe gösterir', () => {
  assert.equal(verifyEmail?.enabled, true)
  // A listed requiredActions array replaces Keycloak's defaults on import. Keep every default action.
  const enabled = new Set(realm.requiredActions.filter(action => action.enabled).map(action => action.alias))
  for (const alias of ['VERIFY_EMAIL', 'UPDATE_PASSWORD', 'UPDATE_PROFILE', 'CONFIGURE_TOTP', 'VERIFY_PROFILE',
    'CONFIGURE_RECOVERY_AUTHN_CODES', 'webauthn-register', 'update_user_locale']) {
    assert.ok(enabled.has(alias), alias + ' açık olmalı')
  }
  assert.ok(Number.isInteger(cooldown) && cooldown >= 30, 'bekleme süresi en az 30 saniye olmalı')
  assert.ok(cooldown < realm.actionTokenGeneratedByUserLifespan)
  const tr = parseProperties('theme/login/messages/messages_tr.properties')
  const en = parseProperties('theme/login/messages/messages_en.properties')
  assert.match(tr.emailVerifySendCooldown, /\{0\} saniye/)
  assert.match(en.emailVerifySendCooldown, /\{0\} seconds/)
  const page = read('theme/login/login-verify-email.ftl')
  assert.match(page, /id="at-resend" href="\$\{url\.loginAction\}"/)
})

test('Yeniden gönderme seçeneği yalnız doğrulanmamış hesaba sunulur', async t => {
  const {app} = await lostFirstMail(t)
  assert.equal(app.verificationWait(), 0)

  const guest = new Idpass({init: async () => false, login: async () => {}}, {returnTo})
  await guest.start()
  assert.equal(guest.verificationWait(), undefined)
  await assert.rejects(guest.resendVerification(), /Doğrulama beklenmiyor/)

  const verified = new Idpass({authenticated: true, ...claims('u9', true), init: async () => true}, {returnTo})
  await verified.start()
  assert.equal(verified.verificationWait(), undefined)
  await assert.rejects(verified.resendVerification(), /Doğrulama beklenmiyor/)
  assert.throws(() => new Idpass({}, {returnTo, verificationCooldown: 0}), /Geçersiz bekleme süresi/)
})

test('ID-27-A bekleme süresinden sonra yeni bağlantı kayıtlı adrese gelir ve hesabı doğrular', async t => {
  const {keycloak, ayse, adapter, app} = await lostFirstMail(t)
  t.mock.timers.tick(cooldown * 1000)

  const state = await app.resendVerification()
  assert.deepEqual(state, {status: 'unverified', authenticated: false})
  assert.deepEqual(adapter.calls.at(-1), {redirectUri: returnTo, action: 'VERIFY_EMAIL'})
  assert.equal(keycloak.mailbox.length, 1)
  assert.equal(keycloak.mailbox[0].to, 'ayse@example.test')
  assert.equal(keycloak.users.get(ayse.id).email, 'ayse@example.test')

  assert.equal(keycloak.open(keycloak.mailbox[0].link), 'verified')
  const next = new Idpass(keycloak.adapter(ayse), {returnTo})
  await next.login()
  assert.deepEqual(next.state, {status: 'authenticated', authenticated: true})
  assert.equal(next.verificationWait(), undefined)
})

test('ID-27-B bekleme süresi içinde ikinci ileti oluşmaz ve kalan süre gösterilir', async t => {
  const {keycloak, ayse, adapter, app} = await lostFirstMail(t)
  t.mock.timers.tick(cooldown * 1000)
  await app.resendVerification()
  assert.equal(keycloak.mailbox.length, 1)
  const callsAfterFirst = adapter.calls.length

  t.mock.timers.tick(10_000)
  assert.equal(app.verificationWait(), cooldown - 10)
  const error = await app.resendVerification().then(() => null, e => e)
  assert.match(error?.message, /Yeniden göndermek için bekleyin/)
  assert.equal(error.retryAfter, cooldown - 10)
  assert.equal(adapter.calls.length, callsAfterFirst, 'istemci Keycloak isteği göndermez')
  assert.equal(keycloak.mailbox.length, 1)
  assert.deepEqual(app.state, {status: 'unverified', authenticated: false})

  // Another tab or a reloaded page skips the client timer. Keycloak still refuses and shows the time left.
  const otherTab = new Idpass(keycloak.adapter(ayse), {returnTo})
  await otherTab.login()
  await otherTab.resendVerification()
  assert.equal(keycloak.mailbox.length, 1)
  assert.deepEqual(keycloak.page, {error: 'emailVerifySendCooldown', seconds: cooldown - 10})
  const tr = parseProperties('theme/login/messages/messages_tr.properties')
  assert.match(tr.emailVerifySendCooldown.replace('{0}', keycloak.page.seconds), new RegExp(String(cooldown - 10) + ' saniye'))

  t.mock.timers.tick((cooldown - 10) * 1000)
  assert.equal(app.verificationWait(), 0)
  await app.resendVerification()
  assert.equal(keycloak.mailbox.length, 2)
})

test('Keycloak isteği başarısız olursa bekleme başlamaz', async t => {
  t.mock.timers.enable({apis: ['Date'], now: 1_000_000})
  let fail = true
  const adapter = {
    authenticated: true, ...claims('u1', false), init: async () => true,
    login: async () => { if (fail) throw new Error('ağ') },
  }
  const app = new Idpass(adapter, {returnTo, verificationCooldown: 45})
  await app.start()
  await assert.rejects(app.resendVerification(), /Kimlik işlemi tamamlanamadı/)
  assert.equal(app.verificationWait(), undefined)
  const again = new Idpass(adapter, {returnTo, verificationCooldown: 45})
  await again.start()
  fail = false
  await again.resendVerification()
  assert.equal(again.verificationWait(), 45)
})
