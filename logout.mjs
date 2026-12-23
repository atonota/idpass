const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
const NO_STORE_HEADERS = Object.freeze({'cache-control': 'no-store'})

const ALGORITHMS = Object.freeze({
  RS256: {
    kty: 'RSA',
    importAlgo: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'},
    verifyAlgo: {name: 'RSASSA-PKCS1-v1_5'},
  },
  RS384: {
    kty: 'RSA',
    importAlgo: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384'},
    verifyAlgo: {name: 'RSASSA-PKCS1-v1_5'},
  },
  RS512: {
    kty: 'RSA',
    importAlgo: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512'},
    verifyAlgo: {name: 'RSASSA-PKCS1-v1_5'},
  },
  PS256: {
    kty: 'RSA',
    importAlgo: {name: 'RSA-PSS', hash: 'SHA-256'},
    verifyAlgo: {name: 'RSA-PSS', saltLength: 32},
  },
  ES256: {
    kty: 'EC',
    crv: 'P-256',
    importAlgo: {name: 'ECDSA', namedCurve: 'P-256'},
    verifyAlgo: {name: 'ECDSA', hash: 'SHA-256'},
  },
  ES384: {
    kty: 'EC',
    crv: 'P-384',
    importAlgo: {name: 'ECDSA', namedCurve: 'P-384'},
    verifyAlgo: {name: 'ECDSA', hash: 'SHA-384'},
  },
  ES512: {
    kty: 'EC',
    crv: 'P-521',
    importAlgo: {name: 'ECDSA', namedCurve: 'P-521'},
    verifyAlgo: {name: 'ECDSA', hash: 'SHA-512'},
  },
})

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function validateEndpoint(rawUrl, errorMessage, requireRealm = false) {
  if (typeof rawUrl !== 'string' || rawUrl.trim() === '') throw new TypeError(errorMessage)
  let url
  try {
    url = new URL(rawUrl)
  } catch {
    throw new TypeError(errorMessage)
  }
  const allowedOrigin = url.protocol === 'https:' ||
    (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))
  if (url.username || url.password || url.hash || url.search || !allowedOrigin) {
    throw new TypeError(errorMessage)
  }
  if (requireRealm) {
    if (!/^\/realms\/[^/]+\/?$/.test(url.pathname)) throw new TypeError(errorMessage)
    return url.origin + url.pathname.replace(/\/+$/, '')
  }
  return url.href
}

function decodeBase64Url(segment) {
  if (typeof segment !== 'string' || segment === '' || segment.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error('Geçersiz çıkış bildirimi')
  }
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((segment.length + 3) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function decodeJsonPart(segment) {
  let parsed
  try {
    const text = new TextDecoder('utf-8', {fatal: true}).decode(decodeBase64Url(segment))
    parsed = JSON.parse(text)
  } catch {
    throw new Error('Geçersiz çıkış bildirimi')
  }
  if (!isPlainObject(parsed)) throw new Error('Geçersiz çıkış bildirimi')
  return parsed
}

function readHeader(headers, name) {
  if (!headers) return undefined
  if (typeof headers.get === 'function') return headers.get(name) ?? undefined
  if (isPlainObject(headers)) {
    const target = name.toLowerCase()
    for (const [key, value] of Object.entries(headers)) {
      if (key.toLowerCase() === target && typeof value === 'string') return value
    }
  }
  return undefined
}

async function importSigningJwk(jwk) {
  if (!isPlainObject(jwk)) return null
  if (jwk.use !== undefined && jwk.use !== 'sig') return null
  if (jwk.kty === 'RSA') {
    if (typeof jwk.n !== 'string' || typeof jwk.e !== 'string') return null
    const algs = jwk.alg && ALGORITHMS[jwk.alg]?.kty === 'RSA'
      ? [jwk.alg]
      : ['RS256', 'RS384', 'RS512', 'PS256']
    const entries = []
    for (const alg of algs) {
      const spec = ALGORITHMS[alg]
      try {
        const cryptoKey = await globalThis.crypto.subtle.importKey(
          'jwk',
          {kty: 'RSA', n: jwk.n, e: jwk.e},
          spec.importAlgo,
          false,
          ['verify']
        )
        entries.push({kid: typeof jwk.kid === 'string' ? jwk.kid : null, alg, kty: 'RSA', crv: null, cryptoKey})
      } catch {}
    }
    return entries
  }
  if (jwk.kty === 'EC') {
    if (typeof jwk.crv !== 'string' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') return null
    const algs = jwk.alg && ALGORITHMS[jwk.alg]?.kty === 'EC'
      ? [jwk.alg]
      : Object.keys(ALGORITHMS).filter(alg => ALGORITHMS[alg].kty === 'EC' && ALGORITHMS[alg].crv === jwk.crv)
    const entries = []
    for (const alg of algs) {
      const spec = ALGORITHMS[alg]
      if (spec.crv !== jwk.crv) continue
      try {
        const cryptoKey = await globalThis.crypto.subtle.importKey(
          'jwk',
          {kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y},
          spec.importAlgo,
          false,
          ['verify']
        )
        entries.push({kid: typeof jwk.kid === 'string' ? jwk.kid : null, alg, kty: 'EC', crv: jwk.crv, cryptoKey})
      } catch {}
    }
    return entries
  }
  return null
}

// Verifies OIDC Back-Channel Logout 1.0 tokens and closes only matching application sessions.
export class LogoutReceiver {
  #issuer
  #clientId
  #logoutUrl
  #sessionRequired
  #fetch
  #now
  #keys = []
  #seenJti = new Map()
  #clients = new Set()
  #listeners = new Set()
  #received = 0
  #closed = false

  constructor({issuer, clientId, logoutUrl, sessionRequired = true, fetch: fetchImpl, now = () => Date.now()} = {}) {
    this.#issuer = validateEndpoint(issuer, 'Geçersiz kimlik sağlayıcı adresi', true)
    if (typeof clientId !== 'string' || clientId.trim() === '') {
      throw new TypeError('Geçersiz istemci kimliği')
    }
    if (logoutUrl !== undefined) {
      this.#logoutUrl = validateEndpoint(logoutUrl, 'Geçersiz çıkış bildirim adresi', false)
    }
    if (fetchImpl !== undefined && typeof fetchImpl !== 'function') {
      throw new TypeError('Geçersiz ağ istemcisi')
    }
    if (typeof now !== 'function') {
      throw new TypeError('Geçersiz saat kaynağı')
    }
    this.#clientId = clientId
    this.#sessionRequired = Boolean(sessionRequired)
    this.#fetch = fetchImpl
    this.#now = now
  }

  static forClient(realmConfig, clientId, {authServerUrl = 'http://localhost:8080', fetch, now} = {}) {
    if (!isPlainObject(realmConfig) || typeof realmConfig.realm !== 'string' || realmConfig.realm.trim() === '') {
      throw new TypeError('Geçersiz kimlik alanı yapılandırması')
    }
    const client = Array.isArray(realmConfig.clients)
      ? realmConfig.clients.find(entry => entry?.clientId === clientId)
      : undefined
    if (!client || client.enabled === false || client.frontchannelLogout === true) {
      throw new TypeError('İstemci ortak çıkış bildirimi için kayıtlı değil')
    }
    const logoutUrl = client.attributes?.['backchannel.logout.url']
    if (typeof logoutUrl !== 'string' || logoutUrl.trim() === '') {
      throw new TypeError('İstemci çıkış bildirim adresi kayıtlı değil')
    }
    const sessionRequired = client.attributes?.['backchannel.logout.session.required'] !== 'false'
    const base = typeof authServerUrl === 'string' ? authServerUrl.replace(/\/+$/, '') : ''
    const issuer = `${base}/realms/${encodeURIComponent(realmConfig.realm)}`
    return new LogoutReceiver({issuer, clientId, logoutUrl, sessionRequired, fetch, now})
  }

  get issuer() { return this.#issuer }
  get clientId() { return this.#clientId }
  get logoutUrl() { return this.#logoutUrl }
  get sessionRequired() { return this.#sessionRequired }
  get received() { return this.#received }

  attach(target) {
    if (this.#closed) throw new Error('Alıcı kapalı')
    if (!target || typeof target.receiveLogout !== 'function') {
      throw new TypeError('Geçersiz oturum hedefi')
    }
    this.#clients.add(target)
    return () => this.#clients.delete(target)
  }

  subscribe(listener) {
    if (this.#closed) throw new Error('Alıcı kapalı')
    if (typeof listener !== 'function') throw new TypeError('Geçersiz bildirim dinleyicisi')
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }

  async #loadKeys(force = false) {
    if (!force && this.#keys.length > 0) return this.#keys
    const fetchFn = this.#fetch ?? globalThis.fetch
    if (typeof fetchFn !== 'function') throw new Error('Kimlik doğrulama anahtarları alınamadı')
    let body
    try {
      const response = await fetchFn(`${this.#issuer}/protocol/openid-connect/certs`, {
        headers: {accept: 'application/json'},
      })
      if (!response || !response.ok) throw new Error('certs')
      body = await response.json()
    } catch {
      throw new Error('Kimlik doğrulama anahtarları alınamadı')
    }
    if (!Array.isArray(body?.keys)) throw new Error('Kimlik doğrulama anahtarları alınamadı')
    const imported = []
    for (const jwk of body.keys) {
      const entries = await importSigningJwk(jwk)
      if (entries) imported.push(...entries)
    }
    if (imported.length === 0) throw new Error('Kimlik doğrulama anahtarları alınamadı')
    this.#keys = imported
    return this.#keys
  }

  async #verifySignature(header, signingInput, signature) {
    const spec = ALGORITHMS[header.alg]
    if (!spec) throw new Error('Geçersiz çıkış bildirimi')
    const match = keys => keys.filter(entry =>
      entry.alg === header.alg &&
      entry.kty === spec.kty &&
      (!spec.crv || entry.crv === spec.crv) &&
      (!header.kid || entry.kid === header.kid)
    )
    let candidates = match(await this.#loadKeys(false))
    if (candidates.length === 0) {
      candidates = match(await this.#loadKeys(true))
    }
    for (const entry of candidates) {
      try {
        const ok = await globalThis.crypto.subtle.verify(spec.verifyAlgo, entry.cryptoKey, signature, signingInput)
        if (ok) return
      } catch {}
    }
    throw new Error('Geçersiz çıkış bildirimi')
  }

  async verify(logoutToken) {
    if (this.#closed) throw new Error('Alıcı kapalı')
    if (typeof logoutToken !== 'string') throw new Error('Geçersiz çıkış bildirimi')
    const parts = logoutToken.split('.')
    if (parts.length !== 3) throw new Error('Geçersiz çıkış bildirimi')
    const [rawHeader, rawPayload, rawSignature] = parts
    const header = decodeJsonPart(rawHeader)
    const payload = decodeJsonPart(rawPayload)
    const signature = decodeBase64Url(rawSignature)

    if (typeof header.alg !== 'string' || !Object.hasOwn(ALGORITHMS, header.alg)) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if (header.kid !== undefined && (typeof header.kid !== 'string' || header.kid === '')) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if (header.typ !== undefined) {
      if (typeof header.typ !== 'string' ||
          !['logout+jwt', 'jwt', 'application/logout+jwt'].includes(header.typ.toLowerCase())) {
        throw new Error('Geçersiz çıkış bildirimi')
      }
    }

    const signingBytes = new TextEncoder().encode(`${rawHeader}.${rawPayload}`)
    await this.#verifySignature(header, signingBytes, signature)

    if (payload.iss !== this.#issuer) throw new Error('Geçersiz çıkış bildirimi')
    const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud]
    if (audience.length === 0 || audience.some(item => typeof item !== 'string' || item === '') ||
        !audience.includes(this.#clientId)) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if ('nonce' in payload) throw new Error('Geçersiz çıkış bildirimi')
    if (!isPlainObject(payload.events) || !isPlainObject(payload.events[BACKCHANNEL_LOGOUT_EVENT])) {
      throw new Error('Geçersiz çıkış bildirimi')
    }

    const now = Math.floor(this.#now() / 1000)
    if (!Number.isFinite(payload.iat) || payload.iat > now + 60) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if (payload.exp !== undefined) {
      if (!Number.isFinite(payload.exp) || payload.exp <= now) {
        throw new Error('Geçersiz çıkış bildirimi')
      }
    } else if (now - payload.iat > 300) {
      throw new Error('Geçersiz çıkış bildirimi')
    }

    const hasSid = typeof payload.sid === 'string' && payload.sid !== ''
    const hasSub = typeof payload.sub === 'string' && payload.sub !== ''
    if ((payload.sid !== undefined && !hasSid) || (payload.sub !== undefined && !hasSub)) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if (!hasSid && !hasSub) throw new Error('Geçersiz çıkış bildirimi')
    if (this.#sessionRequired && !hasSid) throw new Error('Geçersiz çıkış bildirimi')

    for (const [jti, expiresAt] of this.#seenJti) {
      if (expiresAt <= now) this.#seenJti.delete(jti)
    }
    if (payload.jti !== undefined) {
      if (typeof payload.jti !== 'string' || payload.jti === '' || this.#seenJti.has(payload.jti)) {
        throw new Error('Geçersiz çıkış bildirimi')
      }
      this.#seenJti.set(payload.jti, payload.exp ?? (now + 300))
    }

    return Object.freeze({
      issuer: this.#issuer,
      clientId: this.#clientId,
      subject: hasSub ? payload.sub : null,
      sessionId: hasSid ? payload.sid : null,
    })
  }

  async notify(logoutToken) {
    const signal = await this.verify(logoutToken)
    if (this.#closed) throw new Error('Alıcı kapalı')
    let closed = 0
    for (const client of [...this.#clients]) {
      if (client.receiveLogout(signal)) closed++
    }
    const notification = Object.freeze({...signal, closed})
    this.#received++
    for (const listener of [...this.#listeners]) listener(notification)
    return notification
  }

  async handle(request) {
    if (this.#closed) return Object.freeze({status: 503, ok: false, headers: NO_STORE_HEADERS})
    if (!request || typeof request !== 'object') {
      return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    }
    const method = typeof request.method === 'string' ? request.method.toUpperCase() : 'POST'
    if (method !== 'POST') {
      return Object.freeze({status: 405, ok: false, headers: NO_STORE_HEADERS})
    }
    if (this.#logoutUrl !== undefined && request.url !== undefined) {
      let target
      try {
        target = new URL(request.url, this.#logoutUrl).href
      } catch {
        return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
      }
      if (target !== this.#logoutUrl) {
        return Object.freeze({status: 404, ok: false, headers: NO_STORE_HEADERS})
      }
    }
    if (request.headers !== undefined) {
      const contentType = readHeader(request.headers, 'content-type')
      if (typeof contentType !== 'string' ||
          !contentType.toLowerCase().split(';')[0].trim().startsWith('application/x-www-form-urlencoded')) {
        return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
      }
    }
    let rawBody
    try {
      if (typeof request.text === 'function') rawBody = await request.text()
      else if (typeof request.body === 'string') rawBody = request.body
      else if (request.body instanceof URLSearchParams) rawBody = request.body.toString()
      else return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    } catch {
      return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    }
    const params = new URLSearchParams(rawBody)
    const tokens = params.getAll('logout_token')
    if (tokens.length !== 1 || !tokens[0]) {
      return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    }
    try {
      const notification = await this.notify(tokens[0])
      return Object.freeze({status: 200, ok: true, headers: NO_STORE_HEADERS, notification})
    } catch {
      return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    }
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#keys = []
    this.#seenJti.clear()
    this.#clients.clear()
    this.#listeners.clear()
  }
}

// Receives Keycloak back-channel logout notices and tells only the matching client.
// It never writes to a connected application's own session store.
const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
const INVALID = 'Geçersiz çıkış bildirimi'

const NOT_ALLOWED = 'Yeniden gönderme yetkisi yok'
const NOTHING_PENDING = 'Bekleyen çıkış bildirimi yok'
const NOT_DELIVERED = 'Çıkış bildirimi iletilemedi'

// Keeps one record per notice and application: {id, clientId, subject, session, status, attempts, until}.
// The notice number (jti) is the id. Status is pending until the application answers, then confirmed.
// A record never holds the logout token. A pending record stays until it is confirmed.
// Another store may be passed to LogoutRelay with the same three methods. They may return promises.
export class MemoryLogoutStore {
  #records = new Map()

  #prune() {
    const now = Date.now()
    for (const [key, record] of this.#records) {
      if (record.until <= now) this.#records.delete(key)
    }
  }

  get(id, clientId) {
    this.#prune()
    return this.#records.get(JSON.stringify([id, clientId]))
  }

  save(record) {
    this.#records.set(JSON.stringify([record.id, record.clientId]), Object.freeze({...record}))
  }

  list() {
    this.#prune()
    return [...this.#records.values()]
  }
}

export class LogoutRelay {
  #issuer
  #verify
  #maxTokenAge
  #answerTimeout
  #store
  #authorize
  #clients = new Map()
  #seen = new Map()

  // verify(token, {issuer, audience, maxTokenAge}) comes from the provider library.
  // It must check the signature, the issuer and the audience and return {payload}.
  // answerTimeout is how long, in milliseconds, receive waits for each application to answer.
  // store keeps the delivery records. authorize(request) allows a resend only when it returns true.
  constructor({issuer, verify, maxTokenAge = 120, answerTimeout = 10000, store = new MemoryLogoutStore(), authorize}) {
    const url = new URL(issuer)
    if (url.username || url.password || url.hash || url.search ||
        !/\/realms\/[^/]+$/.test(url.pathname) ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1')))) {
      throw new TypeError('Geçersiz sağlayıcı adresi')
    }
    if (typeof verify !== 'function') throw new TypeError('Geçersiz doğrulayıcı')
    if (!Number.isFinite(maxTokenAge) || maxTokenAge <= 0) throw new TypeError('Geçersiz bildirim süresi')
    if (!Number.isFinite(answerTimeout) || answerTimeout <= 0) throw new TypeError('Geçersiz yanıt süresi')
    if (!store || ['get', 'save', 'list'].some(name => typeof store[name] !== 'function')) {
      throw new TypeError('Geçersiz bildirim kaydı deposu')
    }
    if (authorize !== undefined && typeof authorize !== 'function') throw new TypeError('Geçersiz yetki denetimi')
    this.#issuer = url.href
    this.#verify = verify
    this.#maxTokenAge = maxTokenAge
    this.#answerTimeout = answerTimeout
    this.#store = store
    this.#authorize = authorize
  }

  // One listener per Keycloak client. The listener gets {type, issuer, subject, session}
  // and a second value {id, attempt}. The id is the notice number and stays the same on a resend.
  register(clientId, listener) {
    if (typeof clientId !== 'string' || clientId === '' || typeof listener !== 'function') {
      throw new TypeError('Geçersiz istemci')
    }
    if (this.#clients.has(clientId)) throw new Error('İstemci zaten kayıtlı')
    this.#clients.set(clientId, listener)
    return () => { if (this.#clients.get(clientId) === listener) this.#clients.delete(clientId) }
  }

  async receive(token) {
    const audience = [...this.#clients.keys()]
    if (typeof token !== 'string' || token === '' || audience.length === 0) throw new Error(INVALID)
    let claims
    try {
      claims = (await this.#verify(token, {issuer: this.#issuer, audience, maxTokenAge: this.#maxTokenAge}))?.payload
    } catch {
      throw new Error(INVALID)
    }
    // The library already checked these. Check again so a loose adapter cannot widen the target.
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) throw new Error(INVALID)
    const events = claims.events
    if (!events || typeof events !== 'object' || !Object.hasOwn(events, LOGOUT_EVENT) ||
        Object.hasOwn(claims, 'nonce') || typeof claims.jti !== 'string' || claims.jti === '') {
      throw new Error(INVALID)
    }
    const subject = typeof claims.sub === 'string' && claims.sub !== '' ? claims.sub : undefined
    const session = typeof claims.sid === 'string' && claims.sid !== '' ? claims.sid : undefined
    if (!subject && !session) throw new Error(INVALID)
    const targets = (Array.isArray(claims.aud) ? claims.aud : [claims.aud])
      .filter(aud => typeof aud === 'string' && this.#clients.has(aud))
    if (targets.length === 0) throw new Error(INVALID)

    const results = await Promise.allSettled([...new Set(targets)].map(clientId =>
      this.#deliver({id: claims.jti, clientId, subject: subject ?? null, session: session ?? null})))
    if (results.some(result => result.status === 'rejected')) throw new Error(NOT_DELIVERED)
    // Without an answer the logout is not reported as done.
    if (results.some(result => result.value === 'pending')) throw new Error('Çıkış bildirimine yanıt bekleniyor')
    return true
  }

  // Sends a pending notice again with the same notice number. Confirmed applications get nothing.
  // request: {id, clientId?} plus whatever authorize needs, for example a verified admin token.
  // Returns {id, sent, pending}. sent lists the applications that answered this time.
  async resend(request) {
    let allowed = false
    try {
      allowed = this.#authorize !== undefined && await this.#authorize(request) === true
    } catch {}
    if (!allowed) throw new Error(NOT_ALLOWED)
    const id = request?.id
    const clientId = request?.clientId
    if (typeof id !== 'string' || id === '' ||
        (clientId !== undefined && (typeof clientId !== 'string' || clientId === ''))) {
      throw new TypeError('Geçersiz yeniden gönderme isteği')
    }
    const waiting = (await this.#store.list()).filter(record =>
      record.id === id && record.status === 'pending' && (clientId === undefined || record.clientId === clientId))
    if (waiting.length === 0) throw new Error(NOTHING_PENDING)
    const results = await Promise.allSettled(waiting.map(record => this.#deliver(record)))
    const sent = waiting
      .filter((_, index) => results[index].status === 'fulfilled' && results[index].value === 'completed')
      .map(record => record.clientId)
    if (sent.length < waiting.length) throw new Error(NOT_DELIVERED)
    const pending = (await this.#store.list())
      .filter(record => record.id === id && record.status === 'pending')
      .map(record => record.clientId)
    return {id, sent, pending}
  }

  // Keycloak may retry a notice and an admin may resend it. Each notice ends a session once.
  // Each delivery is kept with its application and session, so a silent application stays visible.
  #deliver({id, clientId, subject, session}) {
    const now = Date.now()
    for (const [key, delivery] of this.#seen) {
      if (delivery.until <= now) this.#seen.delete(key)
    }
    const key = JSON.stringify([id, clientId])
    const prior = this.#seen.get(key)
    if (prior && prior.status !== 'failed') return this.#answer(prior.pending)
    const base = {id, clientId, subject: subject ?? null, session: session ?? null}
    const delivery = {clientId, subject: base.subject, session: base.session, status: 'pending', until: Infinity}
    const ended = Object.freeze({
      type: 'session-ended',
      issuer: this.#issuer,
      subject: base.subject ?? undefined,
      session: base.session ?? undefined,
    })
    delivery.pending = (async () => {
      const stored = await this.#store.get(id, clientId)
      if (stored?.status === 'confirmed') {
        delivery.status = 'completed'
        delivery.until = stored.until ?? (Date.now() + this.#maxTokenAge * 1000)
        return
      }
      const attempts = (stored?.attempts ?? 0) + 1
      await this.#store.save({...base, status: 'pending', attempts, until: Infinity})
      const listener = this.#clients.get(clientId)
      if (!listener) throw new Error(NOT_DELIVERED)
      await listener(ended, Object.freeze({id, attempt: attempts}))
      const until = Date.now() + this.#maxTokenAge * 1000
      delivery.status = 'completed'
      delivery.until = until
      await this.#store.save({...base, status: 'confirmed', attempts, until})
    })().catch(error => {
      // A failed delivery may be sent again. Until then it is shown as failed, never as completed.
      delivery.status = 'failed'
      delivery.until = Date.now() + this.#maxTokenAge * 1000
      throw error
    })
    this.#seen.set(key, delivery)
    return this.#answer(delivery.pending)
  }

  // Waits for one application's answer, at most answerTimeout milliseconds.
  #answer(pending) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => resolve('pending'), this.#answerTimeout)
      pending.then(() => { clearTimeout(timer); resolve('completed') }, error => { clearTimeout(timer); reject(error) })
    })
  }

  // Every kept delivery: {clientId, subject, session, status}. Status is pending, completed or failed.
  deliveries() {
    const now = Date.now()
    const list = []
    for (const [key, delivery] of this.#seen) {
      if (delivery.until <= now) { this.#seen.delete(key); continue }
      const {clientId, subject, session, status} = delivery
      list.push(Object.freeze({clientId, subject, session, status}))
    }
    return list
  }

  // Applications that got the notice but have not answered yet.
  pending() {
    const format = records => records
      .filter(record => record.status === 'pending')
      .map(({clientId, subject, session}) => Object.freeze({clientId, subject, session, status: 'pending'}))
    const records = this.#store.list()
    return typeof records?.then === 'function' ? records.then(format) : format(records)
  }

  // Applications that answered. A silent application never appears here.
  completed() { return this.deliveries().filter(item => item.status === 'completed') }
}
