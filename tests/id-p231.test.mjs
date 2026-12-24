// ID-P231 (IP-B19): the app signs in with the code flow of a standard OIDC library.
// Then it sends a protected request to its own server. The server must know the same person
// on the next request. A return that belongs to another sign-in request must not open a session.
//
// The app server checks the Bearer token with IdentityTokenVerifier#verifyAccessToken.
//
// Tests A and B always run. A small HTTP server stands in for Keycloak and signs real RS256 tokens.
// Tests C and D run only against a live Keycloak with the real keycloak-js and jose packages:
//   IDPASS_P231_KEYCLOAK  Keycloak address, for example http://127.0.0.1:18231 (realm keycloak.json)
//   IDPASS_P231_MODULES   folder whose node_modules holds keycloak-js 26 and jose
//   IDPASS_P231_USERS     two trial accounts as user:password,user:password
// CI has none of these, so C and D are skipped there. A skip is not a pass.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {readFileSync} from 'node:fs'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {IdentityTokenVerifier} from '../keys.mjs'
import {Idpass} from '../headless.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url)))
const client = realm.clients.find(c => c.clientId === 'idpass-local')
const returnTo = client.redirectUris[0]
const RS256 = {name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'}
const b64 = value => Buffer.from(value).toString('base64url')

// Stands in for jose when the real package is not installed. Signatures are checked with WebCrypto.
const joseStandIn = {
  createLocalJWKSet(jwks) {
    return async header => {
      const found = jwks.keys.filter(key => key.kid === header.kid)
      if (found.length !== 1) throw Object.assign(new Error('no key'), {code: 'ERR_JWKS_NO_MATCHING_KEY'})
      return crypto.subtle.importKey('jwk', {kty: 'RSA', n: found[0].n, e: found[0].e}, RS256, false, ['verify'])
    }
  },
  async jwtVerify(token, getKey, {issuer, audience, algorithms}) {
    const [h, p, s] = token.split('.')
    const header = JSON.parse(Buffer.from(h, 'base64url'))
    if (!algorithms.includes(header.alg)) throw new Error('alg')
    const key = await getKey(header, {payload: p, signature: s})
    const ok = await crypto.subtle.verify(RS256, key, Buffer.from(s, 'base64url'), new TextEncoder().encode(`${h}.${p}`))
    if (!ok) throw new Error('signature')
    const payload = JSON.parse(Buffer.from(p, 'base64url'))
    if (payload.iss !== issuer) throw new Error('issuer')
    if (audience !== undefined && ![payload.aud].flat().includes(audience)) throw new Error('audience')
    return {payload, protectedHeader: header}
  },
}

function listen(handler) {
  return new Promise(resolve => {
    const server = createServer(handler)
    const close = () => new Promise(done => { server.close(done); server.closeAllConnections() })
    server.listen(0, '127.0.0.1', () => resolve({server, close, origin: `http://127.0.0.1:${server.address().port}`}))
  })
}

// The app's own server. It knows a person only from a verified Bearer token on each request.
async function appServer(verifier) {
  const seen = []
  const {close, origin} = await listen(async (req, res) => {
    const header = req.headers.authorization ?? ''
    const token = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(header)?.[1]
    try {
      if (!token) throw new Error('no token')
      const identity = await verifier.verifyAccessToken(token)
      seen.push(identity.subject)
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({subject: identity.subject}))
    } catch {
      res.writeHead(401, {'content-type': 'application/json'}).end(JSON.stringify({error: 'Giriş gerekli'}))
    }
  })
  const call = async token => {
    const response = await fetch(origin + '/api/me', {headers: token ? {authorization: 'Bearer ' + token} : {}})
    return {status: response.status, body: await response.json()}
  }
  return {call, seen, close}
}

// A local realm that publishes one key and signs tokens with it.
async function localRealm() {
  const pair = await crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
  const other = await crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
  const {n, e} = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const {close, origin} = await listen((req, res) => {
    if (req.url !== `/realms/${realm.realm}/protocol/openid-connect/certs`) return res.writeHead(404).end()
    res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({keys: [{kid: 'k1', kty: 'RSA', alg: 'RS256', use: 'sig', n, e}]}))
  })
  const issuer = `${origin}/realms/${realm.realm}`
  // A claim given as undefined is left out of the token.
  const sign = async (claims, {forge = false, kid = 'k1'} = {}) => {
    const now = Math.floor(Date.now() / 1000)
    const head = b64(JSON.stringify({alg: 'RS256', typ: 'JWT', kid}))
    const body = b64(JSON.stringify({typ: 'Bearer', iss: issuer, aud: client.clientId, azp: client.clientId, sub: 'user-1',
      iat: now, exp: now + 300, jti: crypto.randomUUID(), ...claims}))
    const signature = await crypto.subtle.sign(RS256, forge ? other.privateKey : pair.privateKey, new TextEncoder().encode(`${head}.${body}`))
    return `${head}.${body}.${b64(new Uint8Array(signature))}`
  }
  return {issuer, sign, close}
}

test('ID-P231-A sunucu korumalı istekte kişiyi tanır ve sonraki istekte de aynı kişiyi tanır', async t => {
  const kc = await localRealm()
  const verifier = new IdentityTokenVerifier({issuer: kc.issuer, clientId: client.clientId, library: joseStandIn})
  const api = await appServer(verifier)
  t.after(() => Promise.all([api.close(), kc.close()]))

  const token = await kc.sign({sub: 'user-1'})
  const first = await api.call(token)
  assert.deepEqual(first, {status: 200, body: {subject: 'user-1'}})
  // The next request carries the renewed token of the same sign-in.
  const renewed = await kc.sign({sub: 'user-1'})
  assert.notEqual(renewed, token)
  const next = await api.call(renewed)
  assert.deepEqual(next, {status: 200, body: {subject: 'user-1'}})
  assert.deepEqual(api.seen, ['user-1', 'user-1'])
})

test('ID-P231-B sunucu başka isteğe ait veya geçersiz jetonla oturum açmaz', async t => {
  const kc = await localRealm()
  const verifier = new IdentityTokenVerifier({issuer: kc.issuer, clientId: client.clientId, library: joseStandIn})
  const api = await appServer(verifier)
  t.after(() => Promise.all([api.close(), kc.close()]))
  const refused = {status: 401, body: {error: 'Giriş gerekli'}}

  assert.deepEqual(await api.call(), refused)
  // A token that another client asked for.
  assert.deepEqual(await api.call(await kc.sign({azp: 'idpass-portal'})), refused)
  // The client that requested the token does not select its recipient.
  for (const aud of ['account', undefined, ['account', 'idpass-portal']]) {
    assert.deepEqual(await api.call(await kc.sign({aud})), refused)
  }
  // An ID token is not a key to the server.
  assert.deepEqual(await api.call(await kc.sign({typ: 'ID', aud: client.clientId})), refused)
  assert.deepEqual(await api.call(await kc.sign({exp: Math.floor(Date.now() / 1000) - 1})), refused)
  assert.deepEqual(await api.call(await kc.sign({iss: 'http://127.0.0.1:1/realms/idpass-local'})), refused)
  assert.deepEqual(await api.call(await kc.sign({}, {forge: true})), refused)
  assert.deepEqual(await api.call(await kc.sign({}, {kid: 'k2'})), refused)
  assert.deepEqual(await api.call(await kc.sign({azp: undefined})), refused)
  assert.deepEqual(await api.call(await kc.sign({typ: 'Refresh'})), refused)
  assert.deepEqual(await api.call(await kc.sign({typ: undefined})), refused)
  assert.deepEqual(await api.call(await kc.sign({sub: undefined})), refused)
  assert.deepEqual(await api.call(await kc.sign({iat: Math.floor(Date.now() / 1000) + 60})), refused)
  assert.deepEqual(api.seen, [])
  // The same server still knows a valid token, so each refusal above comes from its own check.
  assert.deepEqual(await api.call(await kc.sign({})), {status: 200, body: {subject: 'user-1'}})
})

// ---- Live Keycloak with keycloak-js and jose ----

const LIVE = process.env.IDPASS_P231_KEYCLOAK
const MODULES = process.env.IDPASS_P231_MODULES
const USERS = (process.env.IDPASS_P231_USERS ?? '').split(',').filter(Boolean).map(item => {
  const at = item.indexOf(':')
  return {username: item.slice(0, at), password: item.slice(at + 1)}
})
const skipLive = !(LIVE && MODULES && USERS.length === 2) && 'Canlı Keycloak, keycloak-js ve deneme hesapları verilmedi'

async function liveLibraries() {
  const from = name => import(pathToFileURL(join(MODULES, 'node_modules', name)).href)
  const [{default: Keycloak}, jose] = await Promise.all([
    import(pathToFileURL(join(MODULES, 'node_modules/keycloak-js/lib/keycloak.js')).href),
    from('jose/dist/webapi/index.js'),
  ])
  // The app turns off the third-party login iframe. The server checks the session on every refresh.
  class AppKeycloak extends Keycloak {
    init(options) { return super.init({...options, checkLoginIframe: false}) }
  }
  return {Keycloak: AppKeycloak, jose}
}

// One browser profile. Its storage outlives page loads. keycloak-js reads the browser globals,
// so a page load installs this profile's globals before the library runs.
function browser() {
  const items = {}
  const storage = Object.create(null)
  Object.defineProperties(storage, {
    getItem: {value: key => (Object.hasOwn(items, key) ? items[key] : null)},
    setItem: {value: (key, value) => { items[key] = String(value); storage[key] = String(value) }},
    removeItem: {value: key => { delete items[key]; delete storage[key] }},
  })
  const navigations = []
  const load = href => {
    const location = {
      get href() { return href },
      set href(next) { navigations.push(String(next)) },
      get origin() { return new URL(href).origin },
      assign(next) { navigations.push(String(next)) },
      replace(next) { navigations.push(String(next)) },
    }
    const history = {state: null, replaceState(state, title, next) { href = new URL(next, href).href }}
    const page = {location, history, localStorage: storage, isSecureContext: true, document: {baseURI: href, cookie: ''},
      addEventListener() {}, removeEventListener() {}, setTimeout, clearTimeout}
    page.window = page
    for (const [key, value] of Object.entries(page)) {
      Object.defineProperty(globalThis, key, {value, configurable: true, writable: true})
    }
    return location
  }
  return {load, navigations, get address() { return navigations.at(-1) }}
}

// The person types the trial password on the Keycloak screen. Returns the address Keycloak sends back.
async function signInAtKeycloak(authUrl, {username, password}) {
  const jar = new Map()
  const send = async (url, init = {}) => {
    const cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
    const response = await fetch(url, {...init, redirect: 'manual', headers: {...init.headers, ...(cookie ? {cookie} : {})}})
    for (const line of response.headers.getSetCookie()) {
      const [pair] = line.split(';')
      const at = pair.indexOf('=')
      jar.set(pair.slice(0, at), pair.slice(at + 1))
    }
    return response
  }
  const page = await send(authUrl)
  assert.equal(page.status, 200)
  const html = await page.text()
  // The idpass theme names the form at-form-login. The stock Keycloak theme names it kc-form-login.
  const action = /<form[^>]*id="(?:at|kc)-form-login"[^>]*action="([^"]+)"/.exec(html)?.[1]
  assert.ok(action, 'Keycloak giriş formu bulunamadı')
  const answer = await send(action.replaceAll('&amp;', '&'), {
    method: 'POST', headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({username, password, credentialId: ''}).toString(),
  })
  assert.equal(answer.status, 302, 'Keycloak girişi tamamlamadı')
  return answer.headers.get('location')
}

// One page load of the app: a fresh keycloak-js object and a fresh Idpass client.
// The page is closed when the test ends, so no timer of the library stays behind.
async function openApp(t, libraries, tab, href) {
  tab.load(href)
  const keycloak = new libraries.Keycloak({url: LIVE, realm: realm.realm, clientId: client.clientId})
  const app = new Idpass(keycloak, {returnTo})
  t.after(() => { app.close(); keycloak.clearToken() })
  await app.start()
  return {keycloak, app}
}

// keycloak-js sends the page to Keycloak and its promise never settles, as the page is gone.
// Returns the address the page was sent to.
async function leaveForLogin(app, tab) {
  const count = tab.navigations.length
  app.login().catch(() => {})
  for (let i = 0; i < 100 && tab.navigations.length === count; i++) await new Promise(resolve => setTimeout(resolve, 50))
  assert.equal(tab.navigations.length, count + 1, 'Uygulama Keycloak giriş sayfasına gitmedi')
  return tab.address
}

async function liveServer(libraries) {
  const verifier = new IdentityTokenVerifier({issuer: `${LIVE}/realms/${realm.realm}`, clientId: client.clientId, library: libraries.jose})
  return appServer(verifier)
}

test('ID-P231-C canlı: keycloak-js kod akışından sonra sunucu aynı kişiyi iki istekte tanır', {skip: skipLive}, async t => {
  const libraries = await liveLibraries()
  const api = await liveServer(libraries)
  t.after(() => api.close())
  const tab = browser()

  const guest = await openApp(t, libraries, tab, returnTo)
  assert.equal(guest.app.state.authenticated, false)
  assert.equal((await api.call(guest.keycloak.token)).status, 401)
  const authUrl = new URL(await leaveForLogin(guest.app, tab))
  assert.equal(authUrl.origin + authUrl.pathname, `${LIVE}/realms/${realm.realm}/protocol/openid-connect/auth`)
  assert.equal(authUrl.searchParams.get('response_type'), 'code')
  assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256')

  const back = await signInAtKeycloak(authUrl.href, USERS[0])
  const {keycloak, app} = await openApp(t, libraries, tab, back)
  assert.equal(app.state.authenticated, true)
  assert.equal(keycloak.tokenParsed.preferred_username, USERS[0].username)
  const subject = app.identity.subject

  const first = await api.call(keycloak.token)
  assert.deepEqual(first, {status: 200, body: {subject}})
  // authorize() renews the token at Keycloak before the next protected request.
  const before = keycloak.token
  await app.authorize()
  assert.notEqual(keycloak.token, before)
  const next = await api.call(keycloak.token)
  assert.deepEqual(next, {status: 200, body: {subject}})
  assert.deepEqual(api.seen, [subject, subject])
  // keycloak-js sent the ID token too. The server does not take it as access.
  assert.equal((await api.call(keycloak.idToken)).status, 401)
  app.close()
})

test('ID-P231-D canlı: başka giriş isteğinin dönüşü bu tarayıcıda oturum açmaz', {skip: skipLive}, async t => {
  const libraries = await liveLibraries()
  const api = await liveServer(libraries)
  t.after(() => api.close())
  const mine = browser()
  const theirs = browser()

  // This browser starts its own sign-in, so it holds a waiting request of its own.
  const own = await openApp(t, libraries, mine, returnTo)
  await leaveForLogin(own.app, mine)
  own.app.close()

  // Another browser signs in. Its return carries the code and state of that other request.
  const other = await openApp(t, libraries, theirs, returnTo)
  const foreignReturn = await signInAtKeycloak(await leaveForLogin(other.app, theirs), USERS[1])
  other.app.close()

  const victim = await openApp(t, libraries, mine, foreignReturn)
  assert.equal(victim.app.state.authenticated, false)
  assert.equal(victim.app.identity, null)
  assert.equal(victim.keycloak.token, undefined)
  assert.equal((await api.call(victim.keycloak.token)).status, 401)
  victim.app.close()

  // The return still belongs to its own browser. There it opens that person's session.
  const owner = await openApp(t, libraries, theirs, foreignReturn)
  assert.equal(owner.app.state.authenticated, true)
  assert.equal(owner.keycloak.tokenParsed.preferred_username, USERS[1].username)
  assert.deepEqual(await api.call(owner.keycloak.token), {status: 200, body: {subject: owner.app.identity.subject}})
  assert.deepEqual(api.seen, [owner.app.identity.subject])
  owner.app.close()
})
