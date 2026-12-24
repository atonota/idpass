import test from 'node:test'
import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'
import {createHash, randomUUID} from 'node:crypto'
import {IdentityTokenVerifier} from '../headless.mjs'
import {ReactLogin, useIdpassLogin} from '../sdk/react/login.mjs'

const realm = JSON.parse(await readFile(new URL('../keycloak.json', import.meta.url), 'utf8'))
const clientId = 'idpass-local'
const client = realm.clients.find(entry => entry.clientId === clientId)
const redirectUri = client.redirectUris[0]
const issuer = `http://localhost:8080/realms/${realm.realm}`
const app = {url: 'http://localhost:8080', realm: realm.realm, clientId, redirectUri}

const b64 = bytes => Buffer.from(bytes).toString('base64url')
const json = value => b64(new TextEncoder().encode(JSON.stringify(value)))
const RS256 = {name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'}

// Stands in for the jose package. Signatures are checked with WebCrypto.
const jose = {
  createLocalJWKSet(jwks) {
    return async header => {
      const found = jwks.keys.filter(key => key.kid === header.kid)
      if (found.length !== 1) throw Object.assign(new Error('no key'), {code: 'ERR_JWKS_NO_MATCHING_KEY'})
      return crypto.subtle.importKey('jwk', {kty: 'RSA', n: found[0].n, e: found[0].e}, RS256, false, ['verify'])
    }
  },
  async jwtVerify(token, getKey, {issuer: iss, audience, algorithms}) {
    const [h, p, s] = token.split('.')
    const header = JSON.parse(Buffer.from(h, 'base64url'))
    if (!algorithms.includes(header.alg)) throw new Error('alg')
    const key = await getKey(header, {payload: p, signature: s})
    const ok = await crypto.subtle.verify(RS256, key, Buffer.from(s, 'base64url'), new TextEncoder().encode(`${h}.${p}`))
    if (!ok) throw new Error('signature')
    const payload = JSON.parse(Buffer.from(p, 'base64url'))
    if (payload.iss !== iss || ![payload.aud].flat().includes(audience)) throw new Error('claims')
    return {payload, protectedHeader: header}
  },
}

// One Keycloak realm per trial. It signs the demo account's tokens.
async function trialProvider() {
  const pair = await crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
  const {n, e} = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const jwk = {kid: 'k1', kty: 'RSA', alg: 'RS256', use: 'sig', n, e}
  return {
    fetch: async url => {
      assert.equal(url, `${issuer}/protocol/openid-connect/certs`)
      return {ok: true, json: async () => ({keys: [jwk]})}
    },
    async sign(claims) {
      const now = Math.floor(Date.now() / 1000)
      const head = json({alg: 'RS256', typ: 'JWT', kid: 'k1'})
      const body = json({typ: 'ID', iss: issuer, aud: clientId, azp: clientId, sub: 'demo-user', iat: now, exp: now + 300, ...claims})
      const signature = await crypto.subtle.sign(RS256, pair.privateKey, new TextEncoder().encode(`${head}.${body}`))
      return `${head}.${body}.${b64(new Uint8Array(signature))}`
    },
  }
}

class MemoryStorage {
  #items = new Map()
  getItem(key) { return this.#items.has(key) ? this.#items.get(key) : null }
  setItem(key, value) { this.#items.set(key, String(value)) }
  removeItem(key) { this.#items.delete(key) }
  get size() { return this.#items.size }
}

// One browser tab. keycloak-js keeps its PKCE data in localStorage, idpass uses sessionStorage.
function browserTab() {
  const tab = {
    session: new MemoryStorage(),
    local: new MemoryStorage(),
    location: {href: redirectUri, assigned: null, assign(url) { this.assigned = url }},
    history: {state: null, replaceState(_state, _title, url) { tab.location.href = new URL(url, tab.location.href).href }},
  }
  return tab
}

// Stands in for keycloak-js 26 in the tab. Only the calls the React module makes are covered.
function keycloakFor(tab, provider, {nonce} = {}) {
  return class TrialKeycloak {
    static instances = []
    authenticated = false
    cleared = 0

    constructor(config) {
      this.config = config
      TrialKeycloak.instances.push(this)
    }

    async init(options) {
      this.initOptions = options
      this.seenHref = tab.location.href
      const url = new URL(tab.location.href)
      const params = new URLSearchParams(url.hash.slice(1))
      const state = params.get('state')
      const saved = state && tab.local.getItem('kc-callback-' + state)
      if (!saved || !params.get('code')) return false
      tab.local.removeItem('kc-callback-' + state)
      const callback = JSON.parse(saved)
      this.idToken = await provider.sign({nonce: nonce ?? callback.nonce})
      this.token = 'access'
      this.tokenParsed = {iss: issuer, sub: 'demo-user', azp: clientId}
      this.authenticated = true
      tab.history.replaceState(null, '', url.origin + url.pathname)
      return true
    }

    async createLoginUrl({redirectUri: target}) {
      const state = randomUUID(), callbackNonce = randomUUID(), verifier = b64(crypto.getRandomValues(new Uint8Array(32)))
      tab.local.setItem('kc-callback-' + state, JSON.stringify({state, nonce: callbackNonce, verifier, redirectUri: target}))
      const url = new URL(`${this.config.url}/realms/${this.config.realm}/protocol/openid-connect/auth`)
      for (const [name, value] of Object.entries({
        client_id: this.config.clientId, redirect_uri: target, state, response_mode: this.initOptions.responseMode,
        response_type: 'code', scope: 'openid', nonce: callbackNonce,
        code_challenge: b64(createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256',
      })) url.searchParams.set(name, value)
      return url.href
    }

    clearToken() {
      this.cleared++
      this.authenticated = false
      this.idToken = this.token = this.tokenParsed = undefined
    }
  }
}

// Runs a function component with the useState and useEffect calls the hook makes.
function mount(component) {
  let slot, hasSlot = false, effect, cleanup, value
  const react = {
    useState(initial) {
      if (!hasSlot) { slot = initial; hasSlot = true }
      return [slot, next => { slot = next; render() }]
    },
    useEffect(run) { effect ??= run },
  }
  const render = () => { value = component(react) }
  render()
  cleanup = effect()
  return {get value() { return value }, unmount() { cleanup?.() }}
}

async function page(tab, Keycloak, verifier) {
  const login = new ReactLogin({app, Keycloak, verifier, storage: tab.session, location: tab.location, history: tab.history})
  const view = mount(react => useIdpassLogin(react, login))
  await login.start()
  return {login, view, adapter: Keycloak.instances.at(-1)}
}

async function trial(options) {
  const provider = await trialProvider()
  const tab = browserTab()
  const Keycloak = keycloakFor(tab, provider, options)
  const verifier = IdentityTokenVerifier.forClient(realm, clientId, {library: jose, fetch: provider.fetch, cooldownMs: 0})
  return {tab, Keycloak, verifier}
}

// The person signs in on idpass. Keycloak sends the code back with the given state.
async function leaveForSignIn(tab, Keycloak, verifier) {
  const first = await page(tab, Keycloak, verifier)
  assert.equal(first.view.value.status, 'guest')
  await first.login.signIn()
  first.view.unmount()
  assert.equal(first.login.listenerCount, 0)
  return new URL(tab.location.assigned)
}

test('ID-195-A React uygulaması ve kayıtlı dönüş adresi: demo hesabı tanınır', async () => {
  const {tab, Keycloak, verifier} = await trial()
  assert.ok(client.redirectUris.includes(app.redirectUri))
  const loginUrl = await leaveForSignIn(tab, Keycloak, verifier)
  assert.equal(Keycloak.instances[0].initOptions.flow, 'standard')
  assert.equal(Keycloak.instances[0].initOptions.pkceMethod, 'S256')
  assert.equal(loginUrl.searchParams.get('code_challenge_method'), 'S256')
  assert.equal(loginUrl.searchParams.get('redirect_uri'), redirectUri)

  tab.location.href = `${redirectUri}#state=${loginUrl.searchParams.get('state')}&session_state=s1&code=c1`
  const back = await page(tab, Keycloak, verifier)
  assert.deepEqual(back.view.value, {status: 'authenticated', authenticated: true, identity: {issuer, subject: 'demo-user'}})
  assert.equal(JSON.stringify(back.view.value).includes(back.adapter.idToken), false)
  assert.equal(tab.location.href, redirectUri)
  assert.equal(tab.session.size, 0)

  // The component closes. Its sign-in listener goes away.
  assert.equal(back.login.listenerCount, 1)
  back.view.unmount()
  assert.equal(back.login.listenerCount, 0)
})

test('ID-195-B React için farklı state değeri: istek reddedilir', async () => {
  const {tab, Keycloak, verifier} = await trial()
  await leaveForSignIn(tab, Keycloak, verifier)

  tab.location.href = `${redirectUri}#state=baska-state&session_state=s1&code=c1`
  const back = await page(tab, Keycloak, verifier)
  assert.deepEqual(back.view.value, {status: 'rejected', authenticated: false, identity: null})
  assert.equal(back.adapter.authenticated, false)
  // keycloak-js did not see the foreign return.
  assert.equal(back.adapter.seenHref, redirectUri)
  assert.equal(tab.session.size, 0)
  back.view.unmount()
  assert.equal(back.login.listenerCount, 0)
})

test('ID-195-B React başka girişin nonce değerini reddeder', async () => {
  const {tab, Keycloak, verifier} = await trial({nonce: 'baska-nonce'})
  const loginUrl = await leaveForSignIn(tab, Keycloak, verifier)

  tab.location.href = `${redirectUri}#state=${loginUrl.searchParams.get('state')}&session_state=s1&code=c1`
  const back = await page(tab, Keycloak, verifier)
  assert.deepEqual(back.view.value, {status: 'rejected', authenticated: false, identity: null})
  assert.equal(back.adapter.cleared, 1)
  assert.equal(back.adapter.authenticated, false)
})

const CALLBACK_NAMES = ['code', 'state', 'session_state', 'iss', 'error', 'error_description', 'error_uri']

// The person comes back with the state this tab started. Only the return address differs.
async function returnWith(make) {
  const {tab, Keycloak, verifier} = await trial()
  const loginUrl = await leaveForSignIn(tab, Keycloak, verifier)
  tab.location.href = make(loginUrl.searchParams.get('state'))
  const back = await page(tab, Keycloak, verifier)
  return {tab, back}
}

// keycloak-js must not read any part of a broken return.
function assertScrubbed(back) {
  assert.equal(back.adapter.seenHref.includes('#'), false, back.adapter.seenHref)
  const seen = new URL(back.adapter.seenHref)
  for (const name of CALLBACK_NAMES) assert.equal(seen.searchParams.has(name), false, name)
}

const wrongPath = new URL('baska-yol', redirectUri).href
const brokenReturns = [
  ['yanlış dönüş yolu', s => `${wrongPath}#state=${s}&session_state=s1&code=c1`],
  ['fazladan sorgu', s => `${redirectUri}?x=1#state=${s}&code=c1`],
  ['boş sorgu işareti', s => `${redirectUri}?#state=${s}&code=c1`],
  ['sorguda kod', s => `${redirectUri}?code=sahte#state=${s}&code=c1`],
  ['yalnız sorguda dönüş', s => `${redirectUri}?state=${s}&code=c1`],
  ['iki state', s => `${redirectUri}#state=${s}&state=${s}&code=c1`],
  ['iki kod', s => `${redirectUri}#state=${s}&code=c1&code=c2`],
  ['boş kod', s => `${redirectUri}#state=${s}&code=`],
  ['kod ve hata birlikte', s => `${redirectUri}#state=${s}&code=c1&error=access_denied`],
  ['başka iss', s => `${redirectUri}#state=${s}&code=c1&iss=${encodeURIComponent('https://sahte.example/realms/x')}`],
  ['iki iss', s => `${redirectUri}#state=${s}&code=c1&iss=${encodeURIComponent(issuer)}&iss=${encodeURIComponent(issuer)}`],
  ['bilinmeyen alan', s => `${redirectUri}#state=${s}&code=c1&redirect_uri=x`],
  ['bozuk kaçış', s => `${redirectUri}#state=${s}&code=c1%ZZ`],
  ['ikinci diyez', s => `${redirectUri}#state=${s}&code=c1#code=c2`],
  ['adsız parça', s => `${redirectUri}#state=${s}&code=c1&=x`],
  ['eşittirsiz parça', s => `${redirectUri}#state=${s}&code=c1&ek`],
]

for (const [label, make] of brokenReturns) {
  test(`ID-195-B React bozuk dönüşü reddeder: ${label}`, async () => {
    const {tab, back} = await returnWith(make)
    assert.deepEqual(back.view.value, {status: 'rejected', authenticated: false, identity: null})
    assert.equal(back.adapter.authenticated, false)
    assertScrubbed(back)
    assert.equal(tab.session.size, 0)
    back.view.unmount()
  })
}

test('ID-195-A React eşleşen iss değeriyle dönüşü kabul eder', async () => {
  const {tab, back} = await returnWith(s =>
    `${redirectUri}#state=${s}&session_state=s1&iss=${encodeURIComponent(issuer)}&code=c1`)
  assert.deepEqual(back.view.value, {status: 'authenticated', authenticated: true, identity: {issuer, subject: 'demo-user'}})
  assert.equal(tab.location.href, redirectUri)
  back.view.unmount()
})

test('ID-195-B React iptal edilen girişte konuk kalır', async () => {
  const {tab, back} = await returnWith(s => `${redirectUri}#state=${s}&error=access_denied`)
  assert.deepEqual(back.view.value, {status: 'guest', authenticated: false, identity: null})
  assertScrubbed(back)
  assert.equal(tab.session.size, 0)
  back.view.unmount()
})

test('ID-195 oturum süresi dolunca kullanıcı yeniden giriş yapabilir', async () => {
  const {tab, back} = await returnWith(s => `${redirectUri}#state=${s}&code=c1`)
  assert.equal(back.view.value.authenticated, true)
  back.adapter.onTokenExpired()
  assert.equal(back.adapter.authenticated, false)
  assert.equal(back.view.value.status, 'guest')
  tab.location.assigned = ''
  await back.login.signIn()
  assert.ok(tab.location.assigned)
  back.view.unmount()
})

test('ID-195 başka işlemin iptal yanıtı reddedilir', async () => {
  const {back} = await returnWith(() => `${redirectUri}#state=baska&error=access_denied`)
  assert.equal(back.view.value.status, 'rejected')
  assertScrubbed(back)
  back.view.unmount()
})

test('ID-195 doğrulama sırasında oturum biterse giriş reddedilir', async () => {
  const {tab, Keycloak, verifier} = await trial()
  const loginUrl = await leaveForSignIn(tab, Keycloak, verifier)
  tab.location.href = `${redirectUri}#state=${loginUrl.searchParams.get('state')}&code=c1`
  const delayed = {
    issuer, clientId,
    async verify(...args) {
      const identity = await verifier.verify(...args)
      Keycloak.instances.at(-1).onTokenExpired()
      return identity
    },
  }
  const back = await page(tab, Keycloak, delayed)
  assert.equal(back.login.snapshot.status, 'rejected')
  assert.equal(back.adapter.authenticated, false)
  back.view.unmount()
})
