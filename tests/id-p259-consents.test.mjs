import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'
import {mountConsentScreen, MESSAGES} from '../examples/consents/page.mjs'

// ID-P259 (IP-B47): the examples/consents account screen removes one application consent.
// An old sign-in proves itself again first. The list is checked after a rejection and after a removal.
const ORIGIN = 'http://localhost:8080'
const REALM = 'id-p259-ornek'
const ISSUER = `${ORIGIN}/realms/${REALM}`
const ACCOUNT_CLIENT = 'id-p259-ornek-hesap'
const APPLICATIONS = `/realms/${REALM}/account/applications`

// Stands in for Keycloak 26 in its own trial realm. Each test opens a new one.
// Removing a consent also ends that application's tokens, like Keycloak 26.
class TrialKeycloak {
  #users = new Map()
  #clock
  #pending = null
  #seq = 0
  #accountTokens = new Map()
  #appTokens = new Map()
  consents = new Map()
  prompts = []
  deletes = []

  constructor(clock) { this.#clock = clock }

  #digest(subject, password) { return createHash('sha256').update(subject + ':' + password).digest('hex') }

  addUser({subject, email, password}) {
    this.#users.set(email, {subject, digest: this.#digest(subject, password)})
    this.consents.set(subject, new Map())
  }

  approve(subject, clientId, name) {
    this.consents.get(subject).set(clientId, name)
    const token = 'app-' + clientId + '-' + ++this.#seq
    this.#appTokens.set(token, {subject, clientId})
    return token
  }

  active(token) {
    const entry = this.#appTokens.get(token)
    return Boolean(entry && this.consents.get(entry.subject)?.has(entry.clientId))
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
    const client = {
      authServerUrl: ORIGIN, realm: REALM, clientId: ACCOUNT_CLIENT, authenticated: false,
      async init() { return false },
      async createLoginUrl() { return ISSUER + '/protocol/openid-connect/auth' },
      async login(options = {}) {
        for (const field of ['password', 'username']) assert.equal(field in options, false)
        const request = Object.freeze({prompt: options.prompt, maxAge: options.maxAge})
        server.prompts.push(request)
        const gate = Promise.withResolvers()
        server.#pending = {request, resolve: gate.resolve, reject: gate.reject}
        const {user, authTime} = await gate.promise
        const now = Math.floor(server.#clock.now() / 1000)
        const claims = {iss: ISSUER, sub: user.subject, azp: ACCOUNT_CLIENT, iat: now, exp: now + 3600,
          auth_time: authTime, acr: '1', amr: ['pwd'], email_verified: true}
        session = user
        client.token = 'kc-account-' + ++server.#seq
        server.#accountTokens.set(client.token, user.subject)
        client.authenticated = true
        client.tokenParsed = {...claims}
        client.idTokenParsed = {...claims, aud: ACCOUNT_CLIENT}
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
    const subject = this.#accountTokens.get((init.headers?.Authorization ?? '').replace(/^Bearer /, ''))
    if (!subject) return new Response(null, {status: 401})
    const consents = this.consents.get(subject)
    if (init.method === 'GET' && pathname === APPLICATIONS) {
      if (this.deletes.length && this.readFailures > 0) {
        this.readFailures--
        return new Response(null, {status: 503})
      }
      return Response.json([...consents].map(([clientId, name]) => ({
        clientId, clientName: name, consent: {grantedScopes: [{name: 'profile'}]},
      })))
    }
    const match = pathname.match(/^\/realms\/[^/]+\/account\/applications\/([^/]+)\/consent$/)
    if (init.method === 'DELETE' && match) {
      this.deletes.push(pathname)
      if (!consents.delete(decodeURIComponent(match[1]))) return new Response(null, {status: 404})
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 404})
  }
}

// A small DOM with only the parts the example uses.
class Node extends EventTarget {
  children = []
  textContent = ''
  disabled = false
  attributes = {}
  constructor(tag, ownerDocument) { super(); this.tag = tag; this.ownerDocument = ownerDocument }
  setAttribute(name, value) { this.attributes[name] = String(value) }
  replaceChildren(...children) { this.children = children }
  click() { if (!this.disabled) this.dispatchEvent(new Event('click')) }
}
function page() {
  const document = {createElement: tag => new Node(tag, document)}
  return new Node('div', document)
}
const rows = root => root.children[1].children.map(item => ({
  name: item.children[0].textContent, disabled: item.children[1].disabled,
}))
const statusText = root => root.children[0].textContent
const button = (root, name) => root.children[1].children.find(item => item.children[0].textContent === name).children[1]
const tick = () => new Promise(resolve => setImmediate(resolve))
// Waits until the screen has finished its current step.
const settle = apps => new Promise(resolve => {
  const stop = apps.subscribe(state => {
    if (state.status === 'ready' || state.status === 'error') queueMicrotask(() => { stop(); resolve() })
  })
}).then(tick)

async function openScreen() {
  let ms = Date.UTC(2026, 11, 24, 18, 0)
  const clock = {now: () => ms, advance: seconds => { ms += seconds * 1000 }}
  const keycloak = new TrialKeycloak(clock)
  const password = 'Deneme-Parola-P259-Ornek!'
  keycloak.addUser({subject: 'u-ornek-ece', email: 'ece@id-p259-ornek.example.test', password})
  keycloak.addUser({subject: 'u-ornek-baska', email: 'baska@id-p259-ornek.example.test', password: 'Baska-P259-Ornek!'})
  const takvimToken = keycloak.approve('u-ornek-ece', 'takvim', 'Takvim')
  keycloak.approve('u-ornek-ece', 'muhasebe', 'Muhasebe')

  const adapter = keycloak.adapter()
  const auth = new Idpass(adapter, {returnTo: 'https://hesap.id-p259-ornek.example.test/', now: clock.now, tabs: false})
  const login = auth.login()
  await tick()
  keycloak.finishPrompt({email: 'ece@id-p259-ornek.example.test', password})
  await login

  const root = page()
  const screen = mountConsentScreen(root, {auth, adapter, fetch: keycloak.fetch})
  await screen.ready
  assert.deepEqual(rows(root), [{name: 'Takvim', disabled: false}, {name: 'Muhasebe', disabled: false}])
  // The sign-in is now 10 minutes old. Removing a consent needs one from the last 5 minutes.
  clock.advance(600)
  return {keycloak, auth, root, screen, password, takvimToken}
}

for (const count of [1, 2]) {
  test(`İzin kaldırıldıktan sonra liste ${count} kez okunamazsa ekran eski sonucu bildirmez`, async t => {
    const s = await openScreen()
    t.after(() => { s.screen.close(); s.auth.close() })
    s.keycloak.readFailures = count
    const pending = s.screen.revoke('takvim')
    await tick()
    s.keycloak.finishPrompt({email: 'ece@id-p259-ornek.example.test', password: s.password})
    await pending
    assert.deepEqual(s.keycloak.deletes, [`${APPLICATIONS}/takvim/consent`])
    assert.match(statusText(s.root), /doğrulanamadı/)
    assert.equal(s.keycloak.readFailures, 0)
    assert.deepEqual(rows(s.root), count === 1 ? [{name: 'Muhasebe', disabled: false}] : [])
  })
}

test('id-p259-consents.test.mjs#bir: IP-B47 örnek ekran yeniden doğrulamadan sonra izni kaldırır ve listeyi günceller', async () => {
  const s = await openScreen()

  button(s.root, 'Takvim').click()
  await tick()
  // Keycloak asks for a new sign-in. Nothing is removed and the buttons wait.
  assert.deepEqual(s.keycloak.prompt, {prompt: 'login', maxAge: 300})
  assert.equal(statusText(s.root), MESSAGES.verifying)
  assert.deepEqual(rows(s.root), [{name: 'Takvim', disabled: true}, {name: 'Muhasebe', disabled: true}])
  assert.deepEqual(s.keycloak.deletes, [])

  s.keycloak.finishPrompt({email: 'ece@id-p259-ornek.example.test', password: s.password})
  await settle(s.screen.apps)

  // Only Takvim is gone from the screen and from the server.
  assert.deepEqual(rows(s.root), [{name: 'Muhasebe', disabled: false}])
  assert.equal(statusText(s.root), MESSAGES.removed)
  assert.deepEqual(s.keycloak.deletes, [`${APPLICATIONS}/takvim/consent`])
  assert.equal(s.keycloak.consents.get('u-ornek-ece').has('takvim'), false)
  // The old permission of Takvim can not read new data.
  assert.equal(s.keycloak.active(s.takvimToken), false)
  s.screen.close()
  s.auth.close()
})

test('id-p259-consents.test.mjs#iki: IP-B47 örnek ekranda doğrulama reddedilirse izin ve liste aynen kalır', async () => {
  const s = await openScreen()
  button(s.root, 'Takvim').click()
  await tick()
  assert.deepEqual(s.keycloak.prompt, {prompt: 'login', maxAge: 300})
  s.keycloak.cancelPrompt()
  await settle(s.screen.apps)
  assert.equal(statusText(s.root), MESSAGES.cancelled)
  assert.deepEqual(rows(s.root), [{name: 'Takvim', disabled: false}, {name: 'Muhasebe', disabled: false}])

  button(s.root, 'Takvim').click()
  await tick()
  s.keycloak.finishPrompt({email: 'baska@id-p259-ornek.example.test', password: 'Baska-P259-Ornek!'})
  await settle(s.screen.apps)
  assert.equal(statusText(s.root), MESSAGES.mismatch)
  assert.deepEqual(rows(s.root).map(row => row.name), ['Takvim', 'Muhasebe'])

  assert.deepEqual(s.keycloak.deletes, [])
  assert.equal(s.keycloak.consents.get('u-ornek-ece').has('takvim'), true)
  assert.equal(s.keycloak.active(s.takvimToken), true)
  assert.equal(JSON.stringify(s.root).includes(s.password), false)
  s.screen.close()
  s.auth.close()
})
