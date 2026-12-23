import assert from 'node:assert/strict'
import {generateKeyPairSync, randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'
import {claims} from './provider.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = realm.clients[0].redirectUris[0]
const ACTION = 'webauthn-register-passwordless'

// Virtual WebAuthn authenticator. The private key never leaves it.
class VirtualAuthenticator {
  cancelNext = false
  create({rp, userVerification, residentKey}) {
    assert.equal(rp.id, new URL(returnTo).hostname)
    assert.equal(userVerification, 'required')
    assert.equal(residentKey, 'required')
    if (this.cancelNext) throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError')
    const {publicKey} = generateKeyPairSync('ec', {namedCurve: 'P-256'})
    return {id: randomBytes(16).toString('base64url'), publicKey: publicKey.export({type: 'spki', format: 'pem'})}
  }
}

// Stands in for Keycloak: the AIA that registers a passkey and the account credentials API.
class LocalKeycloak {
  credentials = []
  requests = []
  constructor(subject, authenticator) {
    this.subject = subject
    this.authenticator = authenticator
    this.token = 'access-' + randomBytes(8).toString('hex')
  }

  // webauthn-register-passwordless.ftl: the device step uses the realm's passwordless policy.
  registerPasskey(label) {
    try {
      const created = this.authenticator.create({
        rp: {id: new URL(returnTo).hostname, name: realm.webAuthnPolicyPasswordlessRpEntityName},
        userVerification: realm.webAuthnPolicyPasswordlessUserVerificationRequirement,
        residentKey: realm.webAuthnPolicyPasswordlessResidentKey === 'Yes' ? 'required' : 'preferred',
      })
      this.credentials.push({id: created.id, type: 'webauthn-passwordless', userLabel: label,
        createdDate: Date.now() + this.credentials.length, credentialData: created.publicKey})
      return 'success'
    } catch (error) {
      if (error.name === 'NotAllowedError') return 'cancelled'
      return 'error'
    }
  }

  fetch = async (url, init = {}) => {
    this.requests.push({url, init})
    const parsed = new URL(url)
    const base = `http://localhost:8080/realms/${realm.realm}/account/credentials`
    if (parsed.origin + parsed.pathname !== base) return new Response('', {status: 404})
    if (init.headers?.Authorization !== 'Bearer ' + this.token) return new Response('', {status: 401})
    const type = parsed.searchParams.get('type')
    const mine = this.credentials.filter(c => c.type === type)
    const body = [{type, category: 'passwordless', displayName: 'Passkey',
      userCredentialMetadatas: mine.map(credential => ({credential: {
        id: credential.id, type: credential.type, userLabel: credential.userLabel, createdDate: credential.createdDate}}))}]
    return new Response(JSON.stringify(body), {status: 200, headers: {'content-type': 'application/json'}})
  }

  // keycloak-js adapter for a signed-in user. login({action}) runs the AIA and reports kc_action_status.
  adapter(label) {
    const keycloak = this
    const adapter = {
      ...claims(this.subject), authenticated: false, token: undefined, logins: [],
      async init() {
        adapter.authenticated = true
        adapter.token = keycloak.token
        return true
      },
      async login(options) {
        adapter.logins.push(options)
        if (options.action === ACTION) adapter.onActionUpdate?.(keycloak.registerPasskey(label), ACTION)
      },
      clearToken() { adapter.authenticated = false; adapter.token = undefined },
    }
    return adapter
  }
}

test('ID-85-A sanal doğrulayıcı: anahtar hesapta listelenir ve cihaz etiketi gösterilir', async () => {
  const authenticator = new VirtualAuthenticator()
  const keycloak = new LocalKeycloak('user-a', authenticator)
  const adapter = keycloak.adapter('İş telefonu')
  const app = new Idpass(adapter, {returnTo, fetch: keycloak.fetch})
  await app.start()
  assert.equal(app.state.status, 'authenticated')

  const result = await app.registerPasskey()

  assert.deepEqual(adapter.logins.at(-1), {redirectUri: returnTo, action: ACTION})
  assert.deepEqual(result, {status: 'registered', label: 'İş telefonu'})
  assert.deepEqual(app.passkey, result)
  assert.equal(app.state.status, 'authenticated')
  assert.equal(keycloak.credentials.length, 1)
  assert.deepEqual((await app.listPasskeys()).map(key => key.label), ['İş telefonu'])
  // The app asks Keycloak for the list. It never receives key material or a password.
  assert.ok(keycloak.requests.every(r => r.url.includes('/account/credentials?type=webauthn-passwordless')))
  assert.ok(!JSON.stringify(result).includes('BEGIN PUBLIC KEY'))
})

test('ID-85-A sayfa dönüşü: kayıt sonucu Keycloak yönlendirmesinden sonra okunur', async () => {
  const keycloak = new LocalKeycloak('user-r', new VirtualAuthenticator())
  keycloak.registerPasskey('Dizüstü')
  const adapter = keycloak.adapter()
  // keycloak-js reports kc_action_status during init after the redirect back.
  const init = adapter.init
  adapter.init = async () => { await init(); adapter.onActionUpdate?.('success', ACTION); return true }
  const app = new Idpass(adapter, {returnTo, fetch: keycloak.fetch})
  await app.start()
  assert.deepEqual(app.passkey, {status: 'registered', label: 'Dizüstü'})
})

test('ID-85-B kullanıcının iptali: boş anahtar kaydedilmez', async () => {
  const authenticator = new VirtualAuthenticator()
  authenticator.cancelNext = true
  const keycloak = new LocalKeycloak('user-b', authenticator)
  const adapter = keycloak.adapter('İptal edilen cihaz')
  const app = new Idpass(adapter, {returnTo, fetch: keycloak.fetch})
  await app.start()

  const result = await app.registerPasskey()

  assert.deepEqual(result, {status: 'cancelled'})
  assert.deepEqual(app.passkey, {status: 'cancelled'})
  assert.equal(keycloak.credentials.length, 0)
  assert.deepEqual(await app.listPasskeys(), [])
  assert.equal(app.state.status, 'authenticated')
})

test('ID-85-B başarı bildirilse de liste boşsa etiket uydurulmaz', async () => {
  const keycloak = new LocalKeycloak('user-c', new VirtualAuthenticator())
  const adapter = keycloak.adapter()
  adapter.login = async () => adapter.onActionUpdate?.('success', ACTION)
  const app = new Idpass(adapter, {returnTo, fetch: keycloak.fetch})
  await app.start()
  assert.deepEqual(await app.registerPasskey(), {status: 'error'})
})

test('ID-85 giriş yapmayan kullanıcı geçiş anahtarı kaydedemez', async () => {
  const adapter = {init: async () => false, login: async () => assert.fail('yönlendirme olmamalı')}
  const app = new Idpass(adapter, {returnTo, fetch: async () => assert.fail('istek olmamalı')})
  await app.start()
  await assert.rejects(app.registerPasskey(), /Giriş gerekli/)
})

test('ID-85 realm geçiş anahtarı politikası cihaz doğrulaması ister', () => {
  assert.equal(realm.webAuthnPolicyPasswordlessUserVerificationRequirement, 'required')
  assert.equal(realm.webAuthnPolicyPasswordlessResidentKey, 'Yes')
  assert.equal(realm.webAuthnPolicyPasswordlessPasskeysEnabled, true)
})
