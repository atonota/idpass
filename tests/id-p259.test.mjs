import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'
import {ConnectedApps, KeycloakConsents} from '@atonota/idpass/consent'

// ID-P259 (IP-B47): revoking an application consent is a sensitive operation.
// An old sign-in must prove itself again. Only then is the consent removed and the app hidden from the account screen.
// After the revoke, the application's old token can not read new data.
const ORIGIN = 'http://localhost:8080'
const TRIAL_REALM = 'id-p259'
const ISSUER = `${ORIGIN}/realms/${TRIAL_REALM}`
const ACCOUNT_CLIENT = 'id-p259-hesap'
const APPLICATIONS = `/realms/${TRIAL_REALM}/account/applications`

// Stands in for Keycloak 26 in its own trial realm. Each test opens a new one, so the cases share nothing.
// Keycloak 26 also ends the client's sessions and tokens when the consent is revoked. This stand-in does the same.
class IdP259Keycloak {
  #users = new Map()
  #clock
  #pending = null
  #seq = 0
  #accountTokens = new Map()
  #appTokens = new Map()
  consents = new Map()
  prompts = []
  requests = []

  constructor(clock) { this.#clock = clock }

  #digest(subject, password) { return createHash('sha256').update(subject + ':' + password).digest('hex') }

  addUser({subject, email, password}) {
    this.#users.set(email, {subject, digest: this.#digest(subject, password)})
    this.consents.set(subject, new Map())
  }

  // The user approves the consent screen of a third party application. Keycloak gives that app its own token.
  approve(subject, clientId, name, scopes) {
    this.consents.get(subject).set(clientId, {name, scopes: [...scopes]})
    const token = 'app-token-' + clientId + '-' + ++this.#seq
    this.#appTokens.set(token, {subject, clientId})
    return token
  }

  // Token introspection for the application's resource server.
  introspect(token) {
    const entry = this.#appTokens.get(token)
    if (!entry || !this.consents.get(entry.subject)?.has(entry.clientId)) return {active: false}
    return {active: true, sub: entry.subject, azp: entry.clientId}
  }

  get prompt() { return this.#pending?.request ?? null }

  finishPrompt({email, password}) {
    const pending = this.#pending
    assert.ok(pending, 'Keycloak doğrulama ekranı açık değil')
    const user = this.#users.get(email)
    if (!user || user.digest !== this.#digest(user.subject, password)) throw new Error('invalid_credentials')
    this.#pending = null
    pending.resolve({user, authTime: Math.floor(this.#clock.now() / 1000)})
  }

  cancelPrompt() {
    const pending = this.#pending
    assert.ok(pending, 'Keycloak doğrulama ekranı açık değil')
    this.#pending = null
    pending.reject(new Error('access_denied'))
  }

  adapter() {
    const server = this
    let session = null
    const mint = ({user, authTime}) => {
      const now = Math.floor(server.#clock.now() / 1000)
      const common = {iss: ISSUER, sub: user.subject, azp: ACCOUNT_CLIENT, iat: now, exp: now + 3600, auth_time: authTime, acr: '1', amr: ['pwd'], email_verified: true}
      session = {user, authTime}
      for (const [token, subject] of server.#accountTokens) if (subject === user.subject) server.#accountTokens.delete(token)
      client.token = 'kc-account-token-' + ++server.#seq
      server.#accountTokens.set(client.token, user.subject)
      client.authenticated = true
      client.tokenParsed = {...common}
      client.idTokenParsed = {...common, aud: ACCOUNT_CLIENT}
    }
    const client = {
      authServerUrl: ORIGIN,
      realm: TRIAL_REALM,
      clientId: ACCOUNT_CLIENT,
      authenticated: false,
      async init() { return false },
      async createLoginUrl() { return ISSUER + '/protocol/openid-connect/auth' },
      async login(options = {}) {
        for (const field of ['password', 'username']) assert.equal(field in options, false, 'giriş seçenekleri ' + field + ' taşımaz')
        const request = Object.freeze({prompt: options.prompt, maxAge: options.maxAge})
        server.prompts.push(request)
        const gate = Promise.withResolvers()
        server.#pending = {request, resolve: gate.resolve, reject: gate.reject}
        mint(await gate.promise)
      },
      async updateToken() {
        if (!session) throw new Error('invalid_grant')
        return false
      },
      async logout() { session = null },
      clearToken() {
        client.authenticated = false
        client.token = client.tokenParsed = client.idTokenParsed = undefined
      },
    }
    return client
  }

  // Keycloak 26 Account REST API. It answers only for the account that owns the token.
  fetch = async (url, init = {}) => {
    const {pathname} = new URL(url)
    this.requests.push({method: init.method, pathname})
    const subject = this.#accountTokens.get((init.headers?.Authorization ?? '').replace(/^Bearer /, ''))
    if (!subject) return new Response(null, {status: 401})
    const consents = this.consents.get(subject)
    if (init.method === 'GET' && pathname === APPLICATIONS) {
      return Response.json([...consents].map(([clientId, consent]) => ({
        clientId, clientName: consent.name, consent: {grantedScopes: consent.scopes.map(name => ({name}))},
      })))
    }
    const match = pathname.match(/^\/realms\/[^/]+\/account\/applications\/([^/]+)\/consent$/)
    if (init.method === 'DELETE' && match) {
      if (!consents.delete(decodeURIComponent(match[1]))) return new Response(null, {status: 404})
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 404})
  }
}

// The third party "Takvim" application. It reads data only with a token that Keycloak still reports as active.
class TakvimApi {
  #keycloak
  #events = []
  constructor(keycloak) { this.#keycloak = keycloak }
  add(subject, title) { this.#events.push({subject, title}) }
  read(token) {
    const answer = this.#keycloak.introspect(token)
    if (!answer.active) return {status: 401, events: []}
    return {status: 200, events: this.#events.filter(event => event.subject === answer.sub).map(event => event.title)}
  }
}

const tick = () => new Promise(resolve => setImmediate(resolve))

async function openSpace() {
  let ms = Date.UTC(2026, 11, 24, 9, 0)
  const clock = {now: () => ms, advance: seconds => { ms += seconds * 1000 }}
  const keycloak = new IdP259Keycloak(clock)
  const password = 'Deneme-Parola-P259!'
  keycloak.addUser({subject: 'u-p259-ece', email: 'ece@id-p259.example.test', password})
  keycloak.addUser({subject: 'u-p259-baska', email: 'baska@id-p259.example.test', password: 'Baska-Parola-P259!'})
  const takvimToken = keycloak.approve('u-p259-ece', 'takvim', 'Takvim', ['profile'])
  keycloak.approve('u-p259-ece', 'muhasebe', 'Muhasebe', ['profile', 'email'])
  const takvim = new TakvimApi(keycloak)
  takvim.add('u-p259-ece', 'Eski toplantı')

  const adapter = keycloak.adapter()
  const auth = new Idpass(adapter, {returnTo: 'https://hesap.id-p259.example.test/', now: clock.now, tabs: false})
  const apps = new ConnectedApps(auth, new KeycloakConsents(adapter, {fetch: keycloak.fetch}), {verify: true})

  const login = auth.login()
  await tick()
  keycloak.finishPrompt({email: 'ece@id-p259.example.test', password})
  await login
  await apps.load()
  assert.deepEqual(apps.state.apps.map(app => app.clientId), ['takvim', 'muhasebe'])
  assert.deepEqual(takvim.read(takvimToken), {status: 200, events: ['Eski toplantı']})

  // The sign-in is now 10 minutes old. Revoking a consent needs a sign-in in the last 5 minutes.
  clock.advance(600)
  return {clock, keycloak, auth, apps, takvim, takvimToken, password}
}

const deletes = keycloak => keycloak.requests.filter(request => request.method === 'DELETE')

test('id-p259.test.mjs#bir: IP-B47 tekrar doğrulamadan sonra uygulama izni kalkar ve eski izin yeni veriyi okuyamaz', async () => {
  const space = await openSpace()
  assert.equal(space.auth.isVerifiedFor('revoke-consent'), false)

  const revoking = space.apps.revoke('takvim')
  await tick()
  // Keycloak asks for a new sign-in. Nothing is removed before it finishes.
  assert.deepEqual(space.keycloak.prompt, {prompt: 'login', maxAge: 300})
  assert.equal(space.apps.state.status, 'verifying')
  assert.deepEqual(deletes(space.keycloak), [])
  assert.equal(space.keycloak.consents.get('u-p259-ece').has('takvim'), true)

  space.keycloak.finishPrompt({email: 'ece@id-p259.example.test', password: space.password})
  await revoking

  // The revoked application is gone from the account screen. The other application stays.
  assert.equal(space.apps.state.status, 'ready')
  assert.deepEqual(space.apps.state.apps.map(app => app.clientId), ['muhasebe'])
  assert.deepEqual(deletes(space.keycloak).map(request => request.pathname), [`${APPLICATIONS}/takvim/consent`])

  // New data is written after the revoke. The old token of the application can not read it.
  space.takvim.add('u-p259-ece', 'Yeni gizli toplantı')
  assert.deepEqual(space.takvim.read(space.takvimToken), {status: 401, events: []})

  const seen = JSON.stringify({state: space.apps.state, prompts: space.keycloak.prompts})
  assert.equal(seen.includes(space.password), false)
  assert.equal(seen.includes('token'), false)
  space.auth.close()
})

test('id-p259.test.mjs#iki: IP-B47 tekrar doğrulama iptal edilir ya da başka hesapla biterse izin kalkmaz', async () => {
  const space = await openSpace()

  const cancelled = space.apps.revoke('takvim')
  await tick()
  assert.deepEqual(space.keycloak.prompt, {prompt: 'login', maxAge: 300})
  space.keycloak.cancelPrompt()
  await assert.rejects(cancelled, {code: 'REAUTH_CANCELLED'})
  assert.equal(space.apps.state.status, 'ready')
  assert.deepEqual(space.apps.state.apps.map(app => app.clientId), ['takvim', 'muhasebe'])

  const otherAccount = space.apps.revoke('takvim')
  await tick()
  space.keycloak.finishPrompt({email: 'baska@id-p259.example.test', password: 'Baska-Parola-P259!'})
  await assert.rejects(otherAccount, {code: 'IDENTITY_MISMATCH'})

  // The consent is still there. The application keeps its access until a real revoke.
  assert.deepEqual(deletes(space.keycloak), [])
  assert.equal(space.keycloak.consents.get('u-p259-ece').has('takvim'), true)
  assert.deepEqual(space.takvim.read(space.takvimToken), {status: 200, events: ['Eski toplantı']})
  space.auth.close()
})
