import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {twitterProvider, twitterRecords, loginWithTwitter} from '../providers/twitter.mjs'

// ID-P265 (IP-B53): sign in with a registered X app that shares no email.
// When the address is needed, the person goes to a separate verification.
// The address of another account is never linked automatically.
const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080'
const issuer = authServerUrl + '/realms/' + realm.realm
const record = realm.identityProviders.find(item => item.alias === 'twitter')
const flow = realm.authenticationFlows.find(item => item.alias === record.firstBrokerLoginFlowAlias)
const configs = new Map(realm.authenticatorConfig.map(item => [item.alias, item.config]))

// Stands in for the first broker login of Keycloak 26.8 in its own trial space. Each test opens a new one.
// It follows the steps of the X flow in keycloak.json. The rules come from a run on a real Keycloak 26.8.2
// with an OIDC stand-in for X that sends no email. X itself was not reached.
// With registrationEmailAsUsername and no email, idp-create-user-if-unique logs
// "Email is null. Reset flow and enforce showing reviewProfile page". Without idp-review-profile the sign-in fails.
// A taken address ends the sign-in with "User with email ... already exists" (federated_identity_account_exists).
// A free address makes an unverified account. Keycloak then opens login-verify-email.ftl and mails that address.
class TrialKeycloak {
  users = []
  links = new Map()
  requests = []
  pending = null

  constructor() {
    this.users.push({id: 'kc-var', email: 'var@id-p265.example.test', emailVerified: true, requiredActions: []})
    this.steps = flow.authenticationExecutions.filter(step => step.requirement !== 'DISABLED')
  }

  // X answers with its permanent user number and no email.
  #arrive(answer) {
    const key = 'twitter:' + answer.id
    if (this.links.has(key)) return {user: this.users.find(user => user.id === this.links.get(key))}
    const review = this.steps.find(step => step.authenticator === 'idp-review-profile')
    if (!this.steps.some(step => step.authenticator === 'idp-create-user-if-unique')) return {error: 'no_account_step'}
    if (!answer.email && !(review && configs.get(review.authenticatorConfig)?.['update.profile.on.first.login'] !== 'off')) {
      return {error: 'invalid_user_credentials'}
    }
    if (!answer.email) return {review: true}
    return this.#create(answer.id, answer.email)
  }

  // idp-review-profile with the user profile of keycloak.json, then idp-create-user-if-unique.
  #create(id, email) {
    email = email.trim().toLowerCase()
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return {review: true, error: 'invalidEmailMessage'}
    if (!realm.duplicateEmailsAllowed && this.users.some(user => user.email === email)) {
      if (this.steps.some(step => step.authenticator === 'idp-auto-link')) throw new Error('otomatik bağlama yasak')
      return {error: 'federated_identity_account_exists'}
    }
    const verified = record.trustEmail === true
    const user = {id: 'kc-' + (this.users.length + 1), email, emailVerified: verified,
      requiredActions: realm.verifyEmail && !verified ? ['VERIFY_EMAIL'] : []}
    this.users.push(user)
    this.links.set('twitter:' + id, user.id)
    return {user}
  }

  // The person types an address on the review form. An invalid address keeps the form open.
  submitEmail(email) {
    const {id, finish} = this.pending
    const result = this.#create(id, email)
    if (result.review) return result.error
    this.pending = null
    finish(result)
    return result.error ?? null
  }

  adapter(answer) {
    const server = this
    const client = {
      authServerUrl, realm: realm.realm, clientId: 'idpass-local', authenticated: false,
      init: async () => false,
      login: async options => {
        server.requests.push(options)
        if (options.action === 'VERIFY_EMAIL') return
        if (options.idpHint !== 'twitter') return
        let result = server.#arrive(answer)
        if (result.review) result = await new Promise(finish => { server.pending = {id: answer.id, finish} })
        if (result.error) { server.error = result.error; return }
        const user = result.user
        const exp = Math.floor(Date.now() / 1000) + 300
        const claims = {iss: issuer, sub: user.id, exp, email: user.email, email_verified: user.emailVerified, identity_provider: 'twitter'}
        client.authenticated = true
        client.token = 'test-erisim'
        client.tokenParsed = {...claims, azp: 'idpass-local'}
        client.idTokenParsed = {...claims, aud: 'idpass-local'}
      },
      updateToken: async () => false,
      clearToken() { client.authenticated = false; client.token = client.tokenParsed = client.idTokenParsed = undefined },
    }
    return client
  }
}

function admin() {
  return new KeycloakAdmin({
    url: authServerUrl, realm: realm.realm, token: async () => 'test-yonetici',
    fetch: async () => Response.json(twitterProvider({clientId: 'deneme-twitter'})),
  })
}

const tick = () => new Promise(resolve => setImmediate(resolve))
const noEmail = {id: '1465000000000000265', screen_name: 'deneme_p265'}

test('id-p265.test.mjs#ayar: X kaydı eksik adresi sorar ve hesapları adresle bağlamaz', () => {
  assert.equal(record.trustEmail, false)
  assert.equal(twitterProvider().firstBrokerLoginFlowAlias, record.firstBrokerLoginFlowAlias)
  const steps = flow.authenticationExecutions.map(step => [step.authenticator, step.requirement])
  assert.deepEqual(steps, [['idp-review-profile', 'REQUIRED'], ['idp-create-user-if-unique', 'REQUIRED']])
  assert.equal(configs.get(flow.authenticationExecutions[0].authenticatorConfig)['update.profile.on.first.login'], 'missing')
  assert.equal(realm.verifyEmail, true)
  assert.equal(realm.duplicateEmailsAllowed, false)
})

test('id-p265.test.mjs#bir: IP-B53 e-posta paylaşmayan X girişi adresi sorar ve ayrı doğrulamaya gider', async () => {
  const keycloak = new TrialKeycloak()
  const auth = new Idpass(keycloak.adapter(noEmail), {returnTo, identityProviders: () => twitterRecords(admin())})
  assert.deepEqual(await auth.identityProviders(), [{label: 'X (Twitter)', action: 'idp:twitter'}])

  const login = loginWithTwitter(auth)
  await tick()
  assert.equal(keycloak.error, undefined, 'Keycloak girişi hata ekranında bitmez')
  assert.ok(keycloak.pending, 'Keycloak adres formunu açar')
  assert.equal(keycloak.submitEmail('yeni@id-p265.example.test'), null)
  const state = await login

  // The address is not proven yet. The app gets no session and no address.
  assert.equal(state.status, 'unverified')
  assert.equal(state.authenticated, false)
  assert.equal(auth.sharedData(), null)
  const user = keycloak.users.find(item => item.email === 'yeni@id-p265.example.test')
  assert.equal(user.emailVerified, false)
  assert.deepEqual(user.requiredActions, ['VERIFY_EMAIL'])

  // The separate verification is Keycloak's verify-email action.
  await auth.resendVerification()
  assert.equal(keycloak.requests.at(-1).action, 'VERIFY_EMAIL')
  assert.deepEqual(keycloak.requests[0], {redirectUri: returnTo, idpHint: 'twitter'})
  auth.close()
})

test('id-p265.test.mjs#iki: IP-B53 başka hesabın adresi yazılırsa X kimliği o hesaba bağlanmaz', async () => {
  const keycloak = new TrialKeycloak()
  const auth = new Idpass(keycloak.adapter(noEmail), {returnTo, identityProviders: () => twitterRecords(admin())})
  const login = loginWithTwitter(auth)
  await tick()
  assert.ok(keycloak.pending, 'Keycloak adres formunu açar')

  // A wrong address keeps the form open. The address of another account ends the sign-in.
  assert.equal(keycloak.submitEmail('adres-degil'), 'invalidEmailMessage')
  assert.equal(keycloak.submitEmail('VAR@id-p265.example.test'), 'federated_identity_account_exists')
  const state = await login

  assert.equal(state.authenticated, false)
  assert.equal(auth.identity, null)
  assert.equal(auth.sharedData(), null)
  assert.equal(keycloak.links.size, 0)
  assert.deepEqual(keycloak.users.map(user => user.id), ['kc-var'])
  assert.equal(keycloak.users[0].emailVerified, true)
  assert.ok(!keycloak.requests.some(request => request.action === 'VERIFY_EMAIL'))
  auth.close()
})
