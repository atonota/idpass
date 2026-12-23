import assert from 'node:assert/strict'
import {generateKeyPairSync, createPublicKey, randomBytes, sign, verify} from 'node:crypto'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const client = realm.clients[0]
const returnTo = client.redirectUris[0]
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const rpId = realm.webAuthnPolicyPasswordlessRpId || new URL(returnTo).hostname
const messages = Object.fromEntries(read('theme/login/messages/messages_tr.properties')
  .split('\n').filter(line => line.includes('=') && !line.startsWith('#'))
  .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]))

// Virtual WebAuthn authenticator bound to the test account only. Private keys never leave it.
class VirtualAuthenticator {
  #keys = new Map()
  cancelNext = false
  prompts = 0

  #userVerification() {
    this.prompts++
    if (this.cancelNext) {
      this.cancelNext = false
      throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError')
    }
    return true
  }

  create({challenge, rp, user, userVerification, residentKey}) {
    assert.equal(rp.id, rpId)
    assert.equal(userVerification, 'required')
    assert.equal(residentKey, 'required')
    const uv = this.#userVerification()
    const {privateKey, publicKey} = generateKeyPairSync('ec', {namedCurve: 'P-256'})
    const id = randomBytes(16).toString('base64url')
    this.#keys.set(id, {privateKey, rpId: rp.id, userHandle: user.id})
    const publicPem = publicKey.export({type: 'spki', format: 'pem'})
    return {id, publicKey: publicPem, uv, signature: sign('sha256', Buffer.from(challenge), privateKey)}
  }

  // Discoverable credential: no account name is typed, the device picks its own key for this site.
  get({challenge, rpId: requestedRp, userVerification}) {
    assert.equal(userVerification, 'required')
    const entry = [...this.#keys].find(([, key]) => key.rpId === requestedRp)
    if (!entry) throw new DOMException('No credential', 'NotAllowedError')
    const uv = this.#userVerification()
    const [id, key] = entry
    return {id, userHandle: key.userHandle, uv, signature: sign('sha256', Buffer.from(rpId + ':' + challenge), key.privateKey)}
  }
}

// Stands in for Keycloak 26.8 with keycloak.json: login form with passkeys and the AIA for passkey registration.
class LocalKeycloak {
  users = new Map()
  credentials = []
  sessions = new Map()
  #seq = 0

  get policy() {
    return {
      passkeys: realm.webAuthnPolicyPasswordlessPasskeysEnabled === true,
      userVerification: realm.webAuthnPolicyPasswordlessUserVerificationRequirement,
      residentKey: realm.webAuthnPolicyPasswordlessResidentKey,
    }
  }

  createUser(email, password) {
    const user = {subject: 'user-' + (++this.#seq), email, password}
    this.users.set(user.subject, user)
    return user
  }

  #session(subject) {
    const id = 'sid-' + (++this.#seq)
    this.sessions.set(id, subject)
    return id
  }

  sessionsFor(subject) { return [...this.sessions.values()].filter(owner => owner === subject).length }

  #methods(subject) {
    const methods = ['password']
    if (this.policy.passkeys) methods.unshift('passkey')
    return subject === undefined ? methods : methods.filter(m => m === 'password' ||
      this.credentials.some(c => c.subject === subject))
  }

  // login.ftl with passkeys.conditionalUIData. The device step starts only when the policy enables passkeys.
  openLogin(options) {
    assert.equal(options.redirectUri, returnTo)
    const challenge = randomBytes(32).toString('base64url')
    const page = {
      template: 'login.ftl',
      enableWebAuthnConditionalUI: this.policy.passkeys,
      methods: this.#methods(),
      error: null,
      result: null,
      startPasskey: authenticator => {
        if (!page.enableWebAuthnConditionalUI) throw new Error('passkey is not offered on the login page')
        let assertion
        try {
          assertion = authenticator.get({challenge, rpId, userVerification: this.policy.userVerification})
        } catch (error) {
          assert.equal(error.name, 'NotAllowedError')
          page.error = messages['webauthn-error-api-not-allowed']
          page.methods = this.#methods()
          return page
        }
        const stored = this.credentials.find(c => c.id === assertion.id)
        assert.ok(stored, 'unknown credential')
        assert.equal(assertion.userHandle, stored.subject)
        assert.equal(assertion.uv, true)
        assert.ok(verify('sha256', Buffer.from(rpId + ':' + challenge), createPublicKey(stored.publicKey), assertion.signature))
        page.result = {subject: stored.subject, sid: this.#session(stored.subject)}
        return page
      },
      password: (email, password) => {
        const user = [...this.users.values()].find(u => u.email === email && u.password === password)
        assert.ok(user, 'invalid credentials')
        page.result = {subject: user.subject, sid: this.#session(user.subject)}
        return page
      },
    }
    return page
  }

  // webauthn-register.ftl through kc_action=webauthn-register-passwordless on an existing session.
  registerPasskey(subject, authenticator) {
    const challenge = randomBytes(32).toString('base64url')
    const user = this.users.get(subject)
    const created = authenticator.create({
      challenge,
      rp: {id: rpId, name: realm.webAuthnPolicyPasswordlessRpEntityName},
      user: {id: subject, name: user.email},
      userVerification: this.policy.userVerification,
      residentKey: this.policy.residentKey === 'Yes' ? 'required' : 'discouraged',
    })
    assert.ok(verify('sha256', Buffer.from(challenge), createPublicKey(created.publicKey), created.signature))
    this.credentials.push(Object.freeze({id: created.id, subject, type: 'webauthn-passwordless', publicKey: created.publicKey}))
  }

  // keycloak-js 26 surface. A full page redirect is modelled as a call that returns after the browser comes back.
  adapter(browser) {
    const kc = this
    let sid
    const adapter = {
      authServerUrl: origin, realm: realm.realm, clientId: client.clientId, authenticated: false,
      async init(config) {
        assert.equal(config.pkceMethod, 'S256')
        return false
      },
      async login(options = {}) {
        if (options.action !== undefined) {
          assert.equal(options.action, 'webauthn-register-passwordless')
          assert.ok(sid && kc.sessions.has(sid), 'AIA needs a live session')
          let status = 'success'
          try { kc.registerPasskey(kc.sessions.get(sid), browser.authenticator) } catch (error) {
            if (error.name !== 'NotAllowedError') throw error
            status = 'cancelled'
          }
          adapter.onActionUpdate?.(status, options.action)
          return
        }
        const page = browser.onLogin(kc.openLogin(options))
        browser.pages.push(page)
        if (!page.result) return
        sid = page.result.sid
        adapter.authenticated = true
        adapter.tokenParsed = {iss: issuer, sub: page.result.subject, azp: client.clientId,
          exp: Math.floor(Date.now() / 1000) + 300, email_verified: true, sid}
      },
      async logout() {
        kc.sessions.delete(sid)
        sid = undefined
        adapter.authenticated = false
        adapter.tokenParsed = undefined
      },
      clearToken() { adapter.authenticated = false; adapter.tokenParsed = undefined },
    }
    return adapter
  }
}

async function accountWithPasskey() {
  const kc = new LocalKeycloak()
  const user = kc.createUser('deneme@example.com', 'test-only-secret')
  kc.createUser('baska@example.com', 'other-secret')
  const browser = {authenticator: new VirtualAuthenticator(), pages: [], onLogin: page => page.password(user.email, user.password)}
  const app = new Idpass(kc.adapter(browser), {returnTo})
  await app.login()
  assert.equal(await app.addPasskey(), 'success')
  assert.equal(app.state.authenticated, true, 'registration keeps the current session')
  await app.logout()
  assert.equal(kc.sessions.size, 0)
  const stored = kc.credentials.filter(c => c.subject === user.subject)
  assert.equal(stored.length, 1)
  assert.deepEqual(Object.keys(stored[0]).sort(), ['id', 'publicKey', 'subject', 'type'])
  assert.doesNotMatch(stored[0].publicKey, /PRIVATE/)
  return {kc, user, browser, app}
}

test('ID-34-A Kayıtlı cihazda kullanıcı doğrulaması onaylanınca doğru hesap için tek oturum açılır', async () => {
  const {kc, user, browser, app} = await accountWithPasskey()
  browser.onLogin = page => page.startPasskey(browser.authenticator)
  const states = []
  app.subscribe(state => states.push(state.status))

  await app.login()

  const page = browser.pages.at(-1)
  assert.equal(page.enableWebAuthnConditionalUI, true)
  assert.equal(page.error, null)
  assert.equal(browser.authenticator.prompts, 2)
  assert.equal(app.state.authenticated, true)
  assert.deepEqual(app.identity, {issuer, subject: user.subject})
  assert.equal(kc.sessionsFor(user.subject), 1)
  assert.equal(kc.sessions.size, 1)
  assert.equal(states.filter(s => s === 'authenticated').length, 1)
})

test('ID-34-B Cihaz doğrulaması iptal edilince oturum açılmaz ve başka kayıtlı yöntem seçilebilir', async () => {
  const {kc, user, browser, app} = await accountWithPasskey()
  browser.authenticator.cancelNext = true
  browser.onLogin = page => page.startPasskey(browser.authenticator)

  await app.login()

  const cancelled = browser.pages.at(-1)
  assert.equal(cancelled.result, null)
  assert.equal(cancelled.error, messages['webauthn-error-api-not-allowed'])
  assert.ok(cancelled.methods.includes('password'))
  assert.equal(app.state.authenticated, false)
  assert.equal(app.state.status, 'guest')
  assert.equal(app.identity, null)
  assert.equal(kc.sessions.size, 0)

  browser.onLogin = page => page.password(user.email, user.password)
  await app.login()
  assert.equal(app.state.authenticated, true)
  assert.equal(app.identity.subject, user.subject)
  assert.equal(kc.sessions.size, 1)
})

test('Geçiş anahtarı yalnız açık oturumda Keycloak üzerinden eklenir', async () => {
  const kc = new LocalKeycloak()
  const calls = []
  const adapter = {...kc.adapter({}), login: async options => calls.push(options)}
  const app = new Idpass(adapter, {returnTo})
  await assert.rejects(app.addPasskey(), {message: 'Giriş gerekli'})
  assert.deepEqual(calls, [])
})

test('Geçiş anahtarı eklemesi iptal edilirse oturum açık kalır', async () => {
  const kc = new LocalKeycloak()
  const user = kc.createUser('deneme@example.com', 'test-only-secret')
  const browser = {authenticator: new VirtualAuthenticator(), pages: [], onLogin: page => page.password(user.email, user.password)}
  const app = new Idpass(kc.adapter(browser), {returnTo})
  await app.login()
  const ticket = app.ticket()
  browser.authenticator.cancelNext = true
  assert.equal(await app.addPasskey(), 'cancelled')
  assert.equal(app.state.authenticated, true)
  assert.equal(app.isCurrent(ticket), true)
  assert.equal(kc.credentials.length, 0)
})
