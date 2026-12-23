// The independent idpass account entry. It signs the person in with the account area's own Keycloak client
// and opens only that person's security screen.
// The flow is OpenID Connect authorization code with PKCE (S256), state and nonce.
// The answer must be made for this client. An ID token for another application never opens the account screen.
// The page gets only the screen name and the verified owner. Codes, tokens and proofs stay on the server side.
// Every sign-in is bound to the browser session that started it. The session id lives only on the server.
// It is never read from the address, the callback or any value the page sends.
import {createHash, randomBytes} from 'node:crypto'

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
