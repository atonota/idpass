// The independent idpass account entry. It signs the person in with the account area's own Keycloak client
// and opens only that person's security screen.
// The flow is OpenID Connect authorization code with PKCE (S256), state and nonce.
// The answer must be made for this client. An ID token for another application never opens the account screen.
// The page gets only the screen name and the verified owner. Codes, tokens and proofs stay on the server side.
// Every sign-in is bound to the browser session that started it. The session id lives only on the server.
// It is never read from the address, the callback or any value the page sends.
import {createHash, createPublicKey, randomBytes, verify as verifySignature} from 'node:crypto'

const SEGMENT = /^[A-Za-z0-9._~-]{1,255}$/
const STATE = /^[A-Za-z0-9_-]{43}$/
const DEFAULT_TTL_MS = 10 * 60 * 1000
const DEFAULT_SESSION_TTL_MS = 8 * 60 * 60 * 1000
const FAILED = 'Hesap ekranı açılamadı'

function fail() {
  return Object.assign(new Error(FAILED), {code: 'ACCOUNT_ENTRY_FAILED'})
}

function realmIssuer(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
  const url = new URL(value)
  if (url.username || url.password || url.search || url.hash || !/\/realms\/[^/]+$/.test(url.pathname) ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
    throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
  }
  return url.origin + url.pathname
}

function callbackAddress(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz dönüş adresi')
  const url = new URL(value)
  if (url.username || url.password || url.search || url.hash ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
    throw new TypeError('Geçersiz dönüş adresi')
  }
  return url.href
}

const random = () => randomBytes(32).toString('base64url')

// Reads the claims of a token that the signature check already accepted. Used only for extra client checks.
function claimsOf(idToken) {
  const parts = idToken.split('.')
  if (parts.length !== 3) return null
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    return payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : null
  } catch {
    return null
  }
}

// The store key joins the server-side session id and the state. Another browser with the same state
// builds another key, so it cannot find, use or burn the original sign-in.
function transactionKey(sessionId, state) {
  return createHash('sha256').update('idpass-account-entry\0').update(sessionId).update('\0').update(state).digest('base64url')
}

// Server-side browser sessions for one server process.
// issue() gives {cookie, session}. Send cookie only in a header like
//   __Host-idpass-account=<cookie>; Path=/; Secure; HttpOnly; SameSite=Lax
// SameSite=Lax lets the browser bring the cookie on the top-level return from Keycloak.
// resolve(cookie) turns the cookie the browser sent back into the opaque session handle, or null.
// The handle has no readable id. Only idOf() on this store can read it, so page data cannot name a session.
// Give a shared store with the same methods when several servers answer the callback.
export class MemoryBrowserSessions {
  #byCookie = new Map()
  #access = new WeakMap()
  #handles = new WeakMap()
  #now
  #ttl

  constructor({now = () => Date.now(), ttlMs = DEFAULT_SESSION_TTL_MS} = {}) {
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new TypeError('Geçersiz oturum süresi')
    this.#now = now
    this.#ttl = ttlMs
  }

  issue() {
    const now = this.#now()
    for (const [key, item] of this.#byCookie) if (item.expires <= now) this.#byCookie.delete(key)
    const cookie = random()
    const session = Object.freeze(Object.create(null))
    const key = createHash('sha256').update(cookie).digest('base64url')
    const item = Object.freeze({id: random(), key, expires: now + this.#ttl, session})
    this.#byCookie.set(key, item)
    this.#handles.set(session, item)
    return Object.freeze({cookie, session})
  }

  resolve(cookie) {
    if (typeof cookie !== 'string' || !STATE.test(cookie)) return null
    const key = createHash('sha256').update(cookie).digest('base64url')
    const item = this.#byCookie.get(key)
    if (!item) return null
    if (item.expires <= this.#now()) {
      this.#byCookie.delete(key)
      return null
    }
    return item.session
  }

  idOf(session) {
    if (!session || typeof session !== 'object') return null
    const item = this.#handles.get(session)
    if (!item || item.expires <= this.#now() || this.#byCookie.get(item.key) !== item) return null
    return item.id
  }

  // Server only. Never serialize the grant into a page or a cookie.
  bind(session, grant) {
    if (!this.idOf(session)) throw fail()
    this.#access.set(session, grant)
  }

  access(session) {
    const grant = this.idOf(session) && this.#access.get(session)
    return grant && grant.expires > this.#now() ? grant : null
  }

  // Ends the session, for example at sign-out. Its waiting sign-ins can no longer be found.
  end(session) {
    this.#access.delete(session)
    const item = session && typeof session === 'object' ? this.#handles.get(session) : undefined
    if (item && this.#byCookie.get(item.key) === item) this.#byCookie.delete(item.key)
  }
}

// Keeps waiting sign-ins in memory for one server process. Each key can be taken once.
// take() reads and removes in one step, with no wait between, so two answers cannot both win.
// A shared store must do the same in one atomic step, for example Redis GETDEL.
export class MemoryEntryTransactions {
  #items = new Map()
  #now
  #ttl

  constructor({now = () => Date.now(), ttlMs = DEFAULT_TTL_MS} = {}) {
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new TypeError('Geçersiz bekleme süresi')
    this.#now = now
    this.#ttl = ttlMs
  }

  async put(state, record) {
    const now = this.#now()
    for (const [key, item] of this.#items) if (item.expires <= now) this.#items.delete(key)
    this.#items.set(state, {record, expires: now + this.#ttl})
  }

  async take(state) {
    const item = this.#items.get(state)
    this.#items.delete(state)
    if (!item || item.expires <= this.#now()) return null
    return item.record
  }
}

// Shared stores for several servers that answer the same account address.
// client is a Redis client with set(key, value, {PX} or {XX, KEEPTTL}), get(key), getDel(key) and del(key), like node-redis 4.
// Values are JSON text and every key expires by itself (PX). Cookies are kept only as SHA-256 hashes.
function redisClient(client) {
  for (const name of ['set', 'get', 'getDel', 'del']) {
    if (!client || typeof client[name] !== 'function') throw new TypeError('Geçersiz ortak depo bağlantısı')
  }
  return client
}

function prefixOf(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9:._-]{1,64}$/.test(value)) throw new TypeError('Geçersiz ortak depo öneki')
  return value
}

function parsed(raw) {
  if (typeof raw !== 'string') return null
  try {
    const value = JSON.parse(raw)
    return value && typeof value === 'object' && !Array.isArray(value) ? value : null
  } catch {
    return null
  }
}

// Browser sessions shared by several servers. A session issued on server A resolves on server B.
// issue(), resolve(), bind() and end() are async. idOf() and access() read the handle of this request only.
export class SharedBrowserSessions {
  #client
  #prefix
  #handles = new WeakMap()
  #now
  #ttl

  constructor({client, prefix = 'idpass:account:session:', now = () => Date.now(), ttlMs = DEFAULT_SESSION_TTL_MS} = {}) {
    this.#client = redisClient(client)
    this.#prefix = prefixOf(prefix)
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new TypeError('Geçersiz oturum süresi')
    this.#now = now
    this.#ttl = ttlMs
  }

  #handle(key, id, expires, grant) {
    const session = Object.freeze(Object.create(null))
    this.#handles.set(session, {key, id, expires, grant, ended: false})
    return session
  }

  async issue() {
    const cookie = random()
    const key = this.#prefix + createHash('sha256').update(cookie).digest('base64url')
    const id = random()
    const expires = this.#now() + this.#ttl
    await this.#client.set(key, JSON.stringify({id, expires}), {PX: this.#ttl})
    return Object.freeze({cookie, session: this.#handle(key, id, expires, null)})
  }

  async resolve(cookie) {
    if (typeof cookie !== 'string' || !STATE.test(cookie)) return null
    const key = this.#prefix + createHash('sha256').update(cookie).digest('base64url')
    let item
    try { item = parsed(await this.#client.get(key)) } catch { return null }
    if (!item || typeof item.id !== 'string' || !STATE.test(item.id) || !Number.isSafeInteger(item.expires) ||
        !(item.expires > this.#now())) return null
    const g = item.grant
    const grant = g && typeof g.token === 'string' && typeof g.subject === 'string' && Number.isSafeInteger(g.expires)
      ? Object.freeze({token: g.token, subject: g.subject, expires: g.expires}) : null
    return this.#handle(key, item.id, item.expires, grant)
  }

  idOf(session) {
    if (!session || typeof session !== 'object') return null
    const item = this.#handles.get(session)
    if (!item || item.ended || !(item.expires > this.#now())) return null
    return item.id
  }

  // Server only. The grant goes to the shared store, never into a page or a cookie.
  async bind(session, grant) {
    if (!this.idOf(session)) throw fail()
    const item = this.#handles.get(session)
    const saved = Object.freeze({token: grant.token, subject: grant.subject, expires: grant.expires})
    // A callback cannot recreate a revoked session or extend its original lifetime.
    const result = await this.#client.set(item.key,
      JSON.stringify({id: item.id, expires: item.expires, grant: saved}), {XX: true, KEEPTTL: true})
    if (result !== 'OK') throw fail()
    item.grant = saved
  }

  access(session) {
    const grant = this.idOf(session) && this.#handles.get(session).grant
    return grant && grant.expires > this.#now() ? grant : null
  }

  // Ends the session on every server, for example at sign-out.
  async end(session) {
    const item = session && typeof session === 'object' ? this.#handles.get(session) : undefined
    if (!item) return
    item.ended = true
    await this.#client.del(item.key)
  }
}

// Waiting sign-ins shared by several servers. take() uses GETDEL, so the read and the delete are one atomic step.
// Two answers for the same key on two servers cannot both win.
export class SharedEntryTransactions {
  #client
  #prefix
  #now
  #ttl

  constructor({client, prefix = 'idpass:account:entry:', now = () => Date.now(), ttlMs = DEFAULT_TTL_MS} = {}) {
    this.#client = redisClient(client)
    this.#prefix = prefixOf(prefix)
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new TypeError('Geçersiz bekleme süresi')
    this.#now = now
    this.#ttl = ttlMs
  }

  async put(key, record) {
    await this.#client.set(this.#prefix + key, JSON.stringify(record), {PX: this.#ttl})
  }

  async take(key) {
    const record = parsed(await this.#client.getDel(this.#prefix + key))
    if (!record || !(record.expires > this.#now())) return null
    return Object.freeze(record)
  }
}

// tokens.exchange({code, codeVerifier, clientId, redirectUri, signal}) asks Keycloak for this client's tokens.
// verifyIdToken(idToken, {nonce}) checks the Keycloak signature and returns {issuer, subject}.
// IdentityTokenVerifier#verify from keys.mjs fits this shape.
// transactions keeps the PKCE proof and nonce between start and complete.
// sessions is the server's browser session store. Its idOf(session) gives the server-side id or null.
export class AccountEntry {
  #issuer
  #clientId
  #redirectUri
  #tokens
  #verify
  #verifyAccess
  #transactions
  #sessions
  #now
  #ttl

  constructor({issuer, clientId, redirectUri, tokens, verifyIdToken, verifyAccessToken, sessions, transactions = new MemoryEntryTransactions(),
    now = () => Date.now(), ttlMs = DEFAULT_TTL_MS} = {}) {
    this.#issuer = realmIssuer(issuer)
    if (typeof clientId !== 'string' || !SEGMENT.test(clientId)) throw new TypeError('Geçersiz istemci kimliği')
    this.#redirectUri = callbackAddress(redirectUri)
    if (!tokens || typeof tokens.exchange !== 'function') throw new TypeError('Geçersiz belirteç bağlantısı')
    if (typeof verifyIdToken !== 'function') throw new TypeError('Geçersiz kimlik doğrulayıcı')
    if (!transactions || typeof transactions.put !== 'function' || typeof transactions.take !== 'function') {
      throw new TypeError('Geçersiz giriş deposu')
    }
    if (!sessions || typeof sessions.idOf !== 'function') throw new TypeError('Geçersiz oturum deposu')
    if (typeof sessions.bind !== 'function' || typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz erişim doğrulayıcı')
    this.#verifyAccess = verifyAccessToken
    this.#sessions = sessions
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new TypeError('Geçersiz bekleme süresi')
    this.#clientId = clientId
    this.#tokens = tokens
    this.#verify = verifyIdToken
    this.#transactions = transactions
    this.#now = now
    this.#ttl = ttlMs
  }

  // The server-side id of the browser session, or null. Strings and plain objects from the page give null.
  #sessionId(session) {
    let id
    try { id = this.#sessions.idOf(session) } catch { return null }
    return typeof id === 'string' && id !== '' ? id : null
  }

  // Starts the sign-in for one browser. session is the handle the server's store resolved from the cookie.
  // Takes no other options, so nothing from the page reaches Keycloak.
  // Resolves to {url, state}. Send the browser to url.
  async start(session) {
    if (arguments.length !== 1) throw new TypeError('Giriş seçenekleri sunucuda belirlenir')
    const sessionId = this.#sessionId(session)
    if (!sessionId) throw fail()
    const state = random()
    const nonce = random()
    const codeVerifier = random()
    await this.#transactions.put(transactionKey(sessionId, state),
      Object.freeze({sessionId, nonce, codeVerifier, expires: this.#now() + this.#ttl}))
    const url = new URL(this.#issuer + '/protocol/openid-connect/auth')
    url.searchParams.set('client_id', this.#clientId)
    url.searchParams.set('redirect_uri', this.#redirectUri)
    url.searchParams.set('response_type', 'code')
    url.searchParams.set('scope', 'openid')
    url.searchParams.set('state', state)
    url.searchParams.set('nonce', nonce)
    url.searchParams.set('code_challenge', createHash('sha256').update(codeVerifier).digest('base64url'))
    url.searchParams.set('code_challenge_method', 'S256')
    return Object.freeze({url: url.href, state})
  }

  // input is {url, session, signal?}. url is the full address Keycloak sent the browser back to.
  // session is the handle the server's store resolved from this request's cookie. It is never read from url.
  // Resolves to {screen: 'security', issuer, subject}. Any doubt refuses the screen.
  async complete(input) {
    if (!input || typeof input !== 'object' || typeof input.url !== 'string') throw fail()
    const session = input.session
    const sessionId = this.#sessionId(session)
    if (!sessionId) throw fail()
    let url
    try { url = new URL(input.url) } catch { throw fail() }
    const expected = new URL(this.#redirectUri)
    if (url.origin !== expected.origin || url.pathname !== expected.pathname || url.hash) throw fail()
    const params = url.searchParams
    const state = params.get('state')
    if (params.getAll('state').length !== 1 || !STATE.test(state ?? '')) throw fail()

    // The state and this browser's session are used up together here, whatever happens next.
    // Another browser builds another key, so its try leaves the original sign-in untouched.
    const record = await this.#transactions.take(transactionKey(sessionId, state))
    if (!record || record.sessionId !== sessionId || !(record.expires > this.#now())) throw fail()
    if (params.has('error')) throw fail()
    // Keycloak names itself once in the answer (RFC 9207). A repeated or foreign iss is refused.
    const iss = params.getAll('iss')
    if (iss.length > 1 || (iss.length === 1 && iss[0] !== this.#issuer)) throw fail()
    const code = params.get('code')
    if (params.getAll('code').length !== 1 || !code || code.length > 2048) throw fail()

    let answer
    try {
      answer = await this.#tokens.exchange(Object.freeze({
        code, codeVerifier: record.codeVerifier, clientId: this.#clientId, redirectUri: this.#redirectUri, signal: input.signal,
      }))
    } catch {
      throw fail()
    }
    const idToken = answer?.id_token
    if (typeof idToken !== 'string' || idToken === '') throw fail()

    let verified
    try {
      verified = await this.#verify(idToken, {nonce: record.nonce})
    } catch {
      throw fail()
    }
    // Checked again here, so a loose verifier cannot open the screen for another client's token.
    const claims = claimsOf(idToken)
    if (!claims || claims.iss !== this.#issuer || verified?.issuer !== this.#issuer) throw fail()
    const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (!audience.includes(this.#clientId)) throw fail()
    if ((audience.length > 1 || claims.azp !== undefined) && claims.azp !== this.#clientId) throw fail()
    if (claims.nonce !== record.nonce) throw fail()
    if (typeof claims.sub !== 'string' || !SEGMENT.test(claims.sub) || verified.subject !== claims.sub) throw fail()

    const token = answer.access_token
    if (typeof token !== 'string' || !token.trim()) throw fail()
    try {
      const access = await this.#verifyAccess(token)
      const aud = Array.isArray(access.aud) ? access.aud : [access.aud]
      if (access.iss !== this.#issuer || access.sub !== claims.sub || access.azp !== this.#clientId ||
          !aud.includes(this.#clientId) || !Number.isSafeInteger(access.exp) ||
          !(access.exp * 1000 > this.#now()) || this.#sessionId(session) !== sessionId) throw fail()
      await this.#sessions.bind(session, Object.freeze({token, subject: claims.sub, expires: access.exp * 1000}))
    } catch { throw fail() }
    return Object.freeze({screen: 'security', issuer: this.#issuer, subject: claims.sub})
  }
}

// Production token exchange. Keycloak 26 token endpoint for the account area's public client:
//   POST /realms/{realm}/protocol/openid-connect/token
// The PKCE proof binds the code to this sign-in. The answer is returned once and never stored here.
export class KeycloakTokenEndpoint {
  #endpoint
  #fetch

  constructor({issuer, fetch = globalThis.fetch} = {}) {
    this.#endpoint = realmIssuer(issuer) + '/protocol/openid-connect/token'
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#fetch = fetch
  }

  async exchange({code, codeVerifier, clientId, redirectUri, signal} = {}) {
    for (const value of [code, codeVerifier, clientId, redirectUri]) {
      if (typeof value !== 'string' || value === '') throw new TypeError('Geçersiz belirteç isteği')
    }
    const response = await this.#fetch(this.#endpoint, {
      method: 'POST', redirect: 'error', cache: 'no-store', credentials: 'omit', signal,
      headers: {'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json'},
      body: new URLSearchParams({
        grant_type: 'authorization_code', code, code_verifier: codeVerifier, client_id: clientId, redirect_uri: redirectUri,
      }).toString(),
    })
    if (!response.ok) throw new Error('Kimlik sağlayıcı isteği tamamlamadı')
    return response.json()
  }
}

const B64URL = /^[A-Za-z0-9_-]+$/
const BASE_HEADERS = Object.freeze({
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
})
const HTML_HEADERS = Object.freeze({
  ...BASE_HEADERS,
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
})

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => (
    {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]
  ))
}

function wantsJson(request) {
  const accept = String(request.headers.get('accept') ?? '').toLowerCase()
  return accept.includes('application/json') && !accept.includes('text/html')
}

// Verifies Keycloak 26 RS256 ID and access tokens for the independent account client using built-in node:crypto
// against GET /realms/{realm}/protocol/openid-connect/certs. Tokens of any other client or realm are refused.
export class KeycloakEntryVerifier {
  #issuer
  #clientId
  #fetch
  #now
  #cooldownMs
  #keys = null
  #pending = null
  #lastRefresh = -Infinity
  #validUntil = -Infinity

  constructor({issuer, clientId = 'idpass-account', fetch = globalThis.fetch, now = () => Date.now(), cooldownMs = 30_000} = {}) {
    this.#issuer = realmIssuer(issuer)
    if (typeof clientId !== 'string' || !SEGMENT.test(clientId)) throw new TypeError('Geçersiz istemci kimliği')
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    if (!Number.isFinite(cooldownMs) || cooldownMs < 0) throw new TypeError('Geçersiz yenileme aralığı')
    this.#clientId = clientId
    this.#fetch = fetch
    this.#now = now
    this.#cooldownMs = cooldownMs
  }

  get issuer() { return this.#issuer }
  get clientId() { return this.#clientId }
  get certsUrl() { return this.#issuer + '/protocol/openid-connect/certs' }

  #refresh() {
    if (this.#pending) return this.#pending
    this.#pending = this.#download().finally(() => { this.#pending = null })
    return this.#pending
  }

  async #download() {
    this.#lastRefresh = this.#now()
    const response = await this.#fetch(this.certsUrl, {
      method: 'GET', redirect: 'error', cache: 'no-store', credentials: 'omit',
      headers: {Accept: 'application/json'},
    })
    if (!response?.ok) throw fail()
    const body = await response.json()
    if (!body || typeof body !== 'object' || !Array.isArray(body.keys)) throw fail()
    const next = new Map()
    for (const item of body.keys) {
      if (!item || typeof item !== 'object' || item.kty !== 'RSA') continue
      if (typeof item.kid !== 'string' || item.kid === '') continue
      if (item.use !== undefined && item.use !== 'sig') continue
      if (item.alg !== undefined && item.alg !== 'RS256') continue
      if (typeof item.n !== 'string' || !item.n || typeof item.e !== 'string' || !item.e) continue
      next.set(item.kid, createPublicKey({key: {kty: 'RSA', n: item.n, e: item.e}, format: 'jwk'}))
    }
    if (next.size === 0) throw fail()
    this.#keys = next
    this.#validUntil = this.#now() + 60_000
    return next
  }

  async #keyFor(kid) {
    if (this.#keys === null || this.#now() >= this.#validUntil) {
      if (!this.#pending && this.#now() - this.#lastRefresh < this.#cooldownMs && this.#keys === null) throw fail()
      if (this.#pending || this.#now() - this.#lastRefresh >= this.#cooldownMs) await this.#refresh()
    }
    let key = this.#keys?.get(kid)
    if (!key) {
      if (this.#pending) await this.#pending
      else if (this.#now() - this.#lastRefresh >= this.#cooldownMs) await this.#refresh()
      key = this.#keys?.get(kid)
    }
    if (!key) throw fail()
    return key
  }

  async #verifyJwt(token, expectedTyp) {
    if (typeof token !== 'string') throw fail()
    const parts = token.split('.')
    if (parts.length !== 3 || parts.some(part => !B64URL.test(part))) throw fail()
    let header
    let payload
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'))
      payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    } catch {
      throw fail()
    }
    if (!header || typeof header !== 'object' || Array.isArray(header) ||
        header.alg !== 'RS256' || typeof header.kid !== 'string' || header.kid === '') {
      throw fail()
    }
    const key = await this.#keyFor(header.kid)
    const ok = verifySignature(
      'RSA-SHA256',
      Buffer.from(parts[0] + '.' + parts[1], 'utf8'),
      key,
      Buffer.from(parts[2], 'base64url'),
    )
    if (!ok || !payload || typeof payload !== 'object' || Array.isArray(payload)) throw fail()
    if (payload.iss !== this.#issuer || payload.typ !== expectedTyp) throw fail()
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud]
    if (!aud.includes(this.#clientId)) throw fail()
    if (expectedTyp === 'Bearer') {
      if (payload.azp !== this.#clientId) throw fail()
    } else if ((aud.length > 1 || payload.azp !== undefined) && payload.azp !== this.#clientId) {
      throw fail()
    }
    if (typeof payload.sub !== 'string' || !SEGMENT.test(payload.sub)) throw fail()
    const nowMs = this.#now()
    const nowSec = Math.floor(nowMs / 1000)
    if (!Number.isSafeInteger(payload.exp) || !(payload.exp * 1000 > nowMs)) throw fail()
    if (!Number.isSafeInteger(payload.iat) || payload.iat > nowSec + 5) throw fail()
    if (payload.nbf !== undefined && (!Number.isSafeInteger(payload.nbf) || payload.nbf > nowSec + 5)) throw fail()
    return payload
  }

  async verifyIdToken(idToken, {nonce} = {}) {
    const payload = await this.#verifyJwt(idToken, 'ID')
    if (nonce !== undefined && payload.nonce !== nonce) throw fail()
    return Object.freeze({issuer: this.#issuer, subject: payload.sub})
  }

  async verifyAccessToken(token) {
    const payload = await this.#verifyJwt(token, 'Bearer')
    return Object.freeze({...payload})
  }
}

// Standalone HTTP entry for the independent account center.
// Direct GET / from a clean browser issues a server-bound HttpOnly SameSite=Lax cookie and redirects to Keycloak.
// GET <callback> exchanges the authorization code, verifies Keycloak's tokens for this client and redirects to /security.
// Foreign application cookies, bearer headers, URL parameters and tokens for other clients never open /security.
export class AccountCenter {
  #issuer
  #clientId
  #origin
  #callbackPath
  #cookieName
  #secureCookie
  #sessions
  #entry
  #verifyAccess
  #securityCenter
  #now

  constructor({issuer, clientId = 'idpass-account', redirectUri, sessions = new MemoryBrowserSessions(), transactions,
    tokens, verifier, verifyIdToken, verifyAccessToken, securityCenter, fetch = globalThis.fetch,
    now = () => Date.now(), ttlMs = DEFAULT_TTL_MS} = {}) {
    this.#issuer = realmIssuer(issuer)
    if (typeof clientId !== 'string' || !SEGMENT.test(clientId)) throw new TypeError('Geçersiz istemci kimliği')
    const callback = new URL(callbackAddress(redirectUri))
    if (callback.pathname === '/' || callback.pathname === '/security') throw new TypeError('Geçersiz dönüş adresi')
    if (securityCenter !== undefined && (!securityCenter || typeof securityCenter.load !== 'function')) {
      throw new TypeError('Geçersiz güvenlik ekranı')
    }
    let checkId = verifyIdToken
    let checkAccess = verifyAccessToken
    if (checkId === undefined && checkAccess === undefined) {
      const activeVerifier = verifier ?? new KeycloakEntryVerifier({issuer: this.#issuer, clientId, fetch, now})
      if (!activeVerifier || typeof activeVerifier.verifyIdToken !== 'function' ||
          typeof activeVerifier.verifyAccessToken !== 'function') {
        throw new TypeError('Geçersiz kimlik doğrulayıcı')
      }
      checkId = (idToken, options) => activeVerifier.verifyIdToken(idToken, options)
      checkAccess = token => activeVerifier.verifyAccessToken(token)
    }
    this.#clientId = clientId
    this.#origin = callback.origin
    this.#callbackPath = callback.pathname
    this.#secureCookie = callback.protocol === 'https:'
    this.#cookieName = this.#secureCookie ? '__Host-idpass-account' : 'idpass-account'
    this.#sessions = sessions
    this.#verifyAccess = checkAccess
    this.#securityCenter = securityCenter
    this.#now = now
    this.#entry = new AccountEntry({
      issuer: this.#issuer,
      clientId,
      redirectUri: callback.href,
      tokens: tokens ?? new KeycloakTokenEndpoint({issuer: this.#issuer, fetch}),
      verifyIdToken: checkId,
      verifyAccessToken: checkAccess,
      sessions,
      transactions,
      now,
      ttlMs,
    })
  }

  async #sessionFrom(request) {
    const raw = request.headers.get('cookie')
    if (typeof raw !== 'string' || raw === '') return null
    const found = []
    for (const part of raw.split(';')) {
      const at = part.indexOf('=')
      if (at < 1) continue
      if (part.slice(0, at).trim() === this.#cookieName) found.push(part.slice(at + 1).trim())
    }
    if (found.length !== 1) return null
    return await this.#sessions.resolve(found[0])
  }

  #cookieHeader(cookie) {
    return `${this.#cookieName}=${cookie}; Path=/;${this.#secureCookie ? ' Secure;' : ''} HttpOnly; SameSite=Lax`
  }

  async #verifiedGrant(session) {
    const grant = session ? await this.#sessions.access(session) : null
    if (!grant || typeof grant.token !== 'string' || !(grant.expires > this.#now())) return null
    try {
      const claims = await this.#verifyAccess(grant.token)
      const aud = Array.isArray(claims?.aud) ? claims.aud : [claims?.aud]
      if (!claims || claims.iss !== this.#issuer || claims.sub !== grant.subject ||
          claims.azp !== this.#clientId || !aud.includes(this.#clientId) ||
          !Number.isSafeInteger(claims.exp) || !(claims.exp * 1000 > this.#now())) {
        return null
      }
      return grant
    } catch {
      return null
    }
  }

  #deny(request, status = 403) {
    if (wantsJson(request)) {
      return new Response(JSON.stringify({error: FAILED}), {
        status,
        headers: {...BASE_HEADERS, 'Content-Type': 'application/json; charset=utf-8'},
      })
    }
    return new Response(
      `<!doctype html><html lang="tr"><meta charset="utf-8"><title>idpass</title>` +
      `<main data-screen="error"><p>${escapeHtml(FAILED)}</p></main></html>`,
      {status, headers: HTML_HEADERS},
    )
  }

  #renderHtml(view) {
    const devices = Array.isArray(view.devices)
      ? `<ul>${view.devices.map(d => `<li data-current="${d.current === true}">${escapeHtml(d.label)}</li>`).join('')}</ul>`
      : ''
    return (
      `<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>idpass — Güvenlik ekranı</title></head>` +
      `<body><main data-screen="security" data-subject="${escapeHtml(view.subject)}">` +
      `<h1>Güvenlik ekranı</h1>${devices}</main></body></html>`
    )
  }

  async respond(request) {
    if (!request || typeof request.url !== 'string' || typeof request.method !== 'string' ||
        !request.headers || typeof request.headers.get !== 'function') {
      throw new TypeError('Geçersiz HTTP isteği')
    }
    if (request.method !== 'GET') {
      return new Response(null, {status: 405, headers: {...BASE_HEADERS, Allow: 'GET'}})
    }
    let url
    try { url = new URL(request.url) } catch { return this.#deny(request, 403) }
    if (url.origin !== this.#origin) return this.#deny(request, 403)
    if (request.headers.get('authorization') !== null) return this.#deny(request, 403)

    if (url.pathname === '/') {
      if (url.search !== '') return this.#deny(request, 403)
      const existing = await this.#sessionFrom(request)
      if (await this.#verifiedGrant(existing)) {
        return new Response(null, {status: 303, headers: {...BASE_HEADERS, Location: this.#origin + '/security'}})
      }
      const issued = await this.#sessions.issue()
      const started = await this.#entry.start(issued.session)
      return new Response(null, {
        status: 303,
        headers: {...BASE_HEADERS, Location: started.url, 'Set-Cookie': this.#cookieHeader(issued.cookie)},
      })
    }

    if (url.pathname === this.#callbackPath) {
      const session = await this.#sessionFrom(request)
      try {
        await this.#entry.complete({url: request.url, session, signal: request.signal})
      } catch {
        return this.#deny(request, 403)
      }
      return new Response(null, {status: 303, headers: {...BASE_HEADERS, Location: this.#origin + '/security'}})
    }

    if (url.pathname === '/security') {
      if (url.search !== '') return this.#deny(request, 403)
      const session = await this.#sessionFrom(request)
      const grant = await this.#verifiedGrant(session)
      if (!grant) return this.#deny(request, 403)
      let view
      if (this.#securityCenter) {
        let detail
        try {
          detail = await this.#securityCenter.load({token: grant.token, subject: grant.subject, signal: request.signal})
        } catch {
          return this.#deny(request, 502)
        }
        view = Object.freeze({
          screen: 'security',
          issuer: this.#issuer,
          subject: grant.subject,
          alertsAvailable: detail.alertsAvailable,
          ...(detail.alertsError ? {alertsError: detail.alertsError} : {}),
          devices: detail.devices,
        })
      } else {
        view = Object.freeze({screen: 'security', issuer: this.#issuer, subject: grant.subject})
      }
      if (wantsJson(request)) {
        return new Response(JSON.stringify(view), {
          status: 200,
          headers: {...BASE_HEADERS, 'Content-Type': 'application/json; charset=utf-8'},
        })
      }
      return new Response(this.#renderHtml(view), {status: 200, headers: HTML_HEADERS})
    }

    return new Response(null, {status: 404, headers: BASE_HEADERS})
  }
}

export const ACCOUNT_CLIENT_ID = 'idpass-account'

// Keycloak 26 public OIDC client representation for the independent account center.
// Adds the client's own audience to access tokens so AccountEntry and SecurityCenter accept only its grants.
export function accountClientConfig({clientId = ACCOUNT_CLIENT_ID, redirectUri = 'http://localhost:5175/callback'} = {}) {
  if (typeof clientId !== 'string' || !SEGMENT.test(clientId)) throw new TypeError('Geçersiz istemci kimliği')
  const callback = new URL(callbackAddress(redirectUri))
  if (callback.pathname === '/' || callback.pathname === '/security') throw new TypeError('Geçersiz dönüş adresi')
  return Object.freeze({
    clientId,
    enabled: true,
    protocol: 'openid-connect',
    publicClient: true,
    standardFlowEnabled: true,
    implicitFlowEnabled: false,
    directAccessGrantsEnabled: false,
    redirectUris: Object.freeze([callback.href]),
    webOrigins: Object.freeze([callback.origin]),
    attributes: Object.freeze({
      'pkce.code.challenge.method': 'S256',
      'post.logout.redirect.uris': callback.origin + '/',
    }),
    protocolMappers: Object.freeze([
      Object.freeze({
        name: 'account audience',
        protocol: 'openid-connect',
        protocolMapper: 'oidc-audience-mapper',
        consentRequired: false,
        config: Object.freeze({
          'included.client.audience': clientId,
          'id.token.claim': 'false',
          'access.token.claim': 'true',
          'introspection.token.claim': 'true',
        }),
      }),
      Object.freeze({
        name: 'auth_time',
        protocol: 'openid-connect',
        protocolMapper: 'oidc-usersessionmodel-note-mapper',
        consentRequired: false,
        config: Object.freeze({
          'user.session.note': 'AUTH_TIME',
          'claim.name': 'auth_time',
          'jsonType.label': 'long',
          'access.token.claim': 'true',
          'id.token.claim': 'true',
          'introspection.token.claim': 'true',
        }),
      }),
      Object.freeze({
        name: 'risk',
        protocol: 'openid-connect',
        protocolMapper: 'oidc-usermodel-attribute-mapper',
        consentRequired: false,
        config: Object.freeze({
          'user.attribute': 'idp_risk',
          'claim.name': 'idp_risk',
          'jsonType.label': 'String',
          'id.token.claim': 'true',
          'access.token.claim': 'true',
          'introspection.token.claim': 'true',
        }),
      }),
    ]),
  })
}

// Registers the independent account center client on a realm configuration without altering other clients.
export function withAccountClient(realmConfig, options = {}) {
  if (!realmConfig || typeof realmConfig !== 'object' || Array.isArray(realmConfig) ||
      typeof realmConfig.realm !== 'string' || realmConfig.realm.trim() === '' ||
      !Array.isArray(realmConfig.clients)) {
    throw new TypeError('Geçersiz kimlik alanı yapılandırması')
  }
  const client = accountClientConfig(options)
  const others = realmConfig.clients.filter(entry => entry?.clientId !== client.clientId)
  return {...realmConfig, clients: [...others, client]}
}
