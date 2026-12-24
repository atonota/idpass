// Verifies Keycloak identity responses and follows signing key rotation.
// The provider library (jose) checks signatures. This class fetches the current keys,
// shares one refresh between concurrent requests and never skips a check for an unknown key.
const INVALID = 'Geçersiz kimlik yanıtı'
const KEYS_UNAVAILABLE = 'Kimlik doğrulama anahtarları alınamadı'
const NO_MATCHING_KEY = 'ERR_JWKS_NO_MATCHING_KEY'

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function realmIssuer(rawUrl) {
  let url
  try {
    url = new URL(rawUrl)
  } catch {
    throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
  }
  const trusted = url.protocol === 'https:' ||
    (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))
  if (!trusted || url.username || url.password || url.hash || url.search ||
      !/^\/realms\/[^/]+\/?$/.test(url.pathname)) {
    throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
  }
  return url.origin + url.pathname.replace(/\/+$/, '')
}

function keyIds(jwks) {
  return new Set(jwks.keys.map(key => key?.kid).filter(kid => typeof kid === 'string' && kid !== ''))
}

export class IdentityTokenVerifier {
  #issuer
  #clientId
  #algorithms
  #jwtVerify
  #createLocalJWKSet
  #fetch
  #now
  #cooldownMs
  #keySet = null
  #kids = new Set()
  #pending = null
  #lastRefresh = -Infinity
  #validUntil = -Infinity
  #listeners = new Set()

  // library: {jwtVerify, createLocalJWKSet} from the jose package.
  constructor({issuer, clientId, library, fetch: fetchImpl, now = () => Date.now(), cooldownMs = 30_000,
    algorithms = ['RS256']} = {}) {
    this.#issuer = realmIssuer(issuer)
    if (typeof clientId !== 'string' || clientId.trim() === '') throw new TypeError('Geçersiz istemci kimliği')
    if (typeof library?.jwtVerify !== 'function' || typeof library?.createLocalJWKSet !== 'function') {
      throw new TypeError('Geçersiz doğrulama kitaplığı')
    }
    if (fetchImpl !== undefined && typeof fetchImpl !== 'function') throw new TypeError('Geçersiz ağ istemcisi')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    if (!Number.isFinite(cooldownMs) || cooldownMs < 0) throw new TypeError('Geçersiz yenileme aralığı')
    if (!Array.isArray(algorithms) || algorithms.length === 0 ||
        algorithms.some(alg => typeof alg !== 'string' || alg === '' || alg.toLowerCase() === 'none')) {
      throw new TypeError('Geçersiz imza türü')
    }
    this.#clientId = clientId
    this.#algorithms = Object.freeze([...algorithms])
    this.#jwtVerify = library.jwtVerify
    this.#createLocalJWKSet = library.createLocalJWKSet
    this.#fetch = fetchImpl
    this.#now = now
    this.#cooldownMs = cooldownMs
  }

  static forClient(realmConfig, clientId, {authServerUrl = 'http://localhost:8080', ...options} = {}) {
    if (!isPlainObject(realmConfig) || typeof realmConfig.realm !== 'string' || realmConfig.realm.trim() === '') {
      throw new TypeError('Geçersiz kimlik alanı yapılandırması')
    }
    const client = Array.isArray(realmConfig.clients)
      ? realmConfig.clients.find(entry => entry?.clientId === clientId)
      : undefined
    if (!client || client.enabled === false) throw new TypeError('İstemci kimlik alanında kayıtlı değil')
    const base = typeof authServerUrl === 'string' ? authServerUrl.replace(/\/+$/, '') : ''
    const issuer = `${base}/realms/${encodeURIComponent(realmConfig.realm)}`
    const signing = client.attributes?.['id.token.signed.response.alg']
    const algorithms = typeof signing === 'string' && signing !== '' ? [signing] : undefined
    return new IdentityTokenVerifier({...options, issuer, clientId, ...(algorithms ? {algorithms} : {})})
  }

  get issuer() { return this.#issuer }
  get clientId() { return this.#clientId }
  get certsUrl() { return `${this.#issuer}/protocol/openid-connect/certs` }
  // Key ids only. Key material never leaves this object.
  get keyIds() { return Object.freeze([...this.#kids]) }

  // listener gets {type: 'keys-changed', added, removed} with key ids only.
  subscribe(listener) {
    if (typeof listener !== 'function') throw new TypeError('Geçersiz bildirim dinleyicisi')
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }

  // Concurrent callers share one request to the provider.
  refresh() {
    if (this.#pending) return this.#pending
    this.#pending = this.#download().finally(() => { this.#pending = null })
    return this.#pending
  }

  async #download() {
    const fetchFn = this.#fetch ?? globalThis.fetch
    if (typeof fetchFn !== 'function') throw new Error(KEYS_UNAVAILABLE)
    this.#lastRefresh = this.#now()
    let jwks, keySet
    try {
      const response = await fetchFn(this.certsUrl, {redirect: 'error', headers: {accept: 'application/json'}})
      if (!response?.ok) throw new Error('certs')
      jwks = await response.json()
      if (!isPlainObject(jwks) || !Array.isArray(jwks.keys) || jwks.keys.length === 0) throw new Error('certs')
      keySet = this.#createLocalJWKSet(jwks)
    } catch {
      // The previous keys stay in use. A failed refresh never widens what is accepted.
      throw new Error(KEYS_UNAVAILABLE)
    }
    const next = keyIds(jwks)
    const added = [...next].filter(kid => !this.#kids.has(kid))
    const removed = [...this.#kids].filter(kid => !next.has(kid))
    const first = this.#keySet === null
    this.#validUntil = this.#now() + 60_000
    this.#keySet = keySet
    this.#kids = next
    if (!first && (added.length > 0 || removed.length > 0)) {
      const event = Object.freeze({type: 'keys-changed', added: Object.freeze(added), removed: Object.freeze(removed)})
      for (const listener of [...this.#listeners]) {
        try { listener(event) } catch {}
      }
    }
    return this.keyIds
  }

  async #resolveKey(header, token) {
    if (this.#keySet === null || this.#now() >= this.#validUntil) {
      if (!this.#pending && this.#now() - this.#lastRefresh < this.#cooldownMs) throw new Error(KEYS_UNAVAILABLE)
      await this.refresh()
    }
    const keySet = this.#keySet
    try {
      return await keySet(header, token)
    } catch (error) {
      if (error?.code !== NO_MATCHING_KEY) throw error
    }
    // An unknown key may be a newly published one. Fetch once, then decide.
    if (this.#pending) {
      await this.#pending
    } else if (this.#keySet === keySet && this.#now() - this.#lastRefresh >= this.#cooldownMs) {
      await this.refresh()
    }
    return this.#keySet(header, token)
  }

  // Returns the provider address and the persistent user id. Throws when any check fails.
  async verify(idToken, {nonce} = {}) {
    if (typeof idToken !== 'string' || idToken.split('.').length !== 3) throw new Error(INVALID)
    let payload
    try {
      const result = await this.#jwtVerify(idToken, (header, token) => this.#resolveKey(header, token), {
        issuer: this.#issuer,
        audience: this.#clientId,
        algorithms: [...this.#algorithms],
      })
      payload = result?.payload
    } catch (error) {
      if (error?.message === KEYS_UNAVAILABLE) throw new Error(KEYS_UNAVAILABLE)
      throw new Error(INVALID)
    }
    // The library checked these. Check again so a loose adapter cannot accept another realm or client.
    if (!isPlainObject(payload) || payload.iss !== this.#issuer) throw new Error(INVALID)
    const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud]
    if (!audience.includes(this.#clientId)) throw new Error(INVALID)
    if ((audience.length > 1 || payload.azp !== undefined) && payload.azp !== this.#clientId) throw new Error(INVALID)
    if (typeof payload.sub !== 'string' || payload.sub === '') throw new Error(INVALID)
    if (nonce !== undefined && payload.nonce !== nonce) throw new Error(INVALID)
    const now = Math.floor(this.#now() / 1000)
    if (payload.typ !== 'ID' || !Number.isFinite(payload.iat) || payload.iat > now) throw new Error(INVALID)
    if (!Number.isFinite(payload.exp) || payload.exp <= now) throw new Error(INVALID)
    return Object.freeze({issuer: this.#issuer, subject: payload.sub})
  }

  // Checks the Bearer access token of a protected request to the application's own server.
  // Keycloak names the client that asked for the token in azp. The same application must be an intended audience.
  // An ID token or a token of another client is refused. Returns the provider address and the persistent user id.
  async verifyAccessToken(token) {
    if (typeof token !== 'string' || token.split('.').length !== 3) throw new Error(INVALID)
    let payload
    try {
      const result = await this.#jwtVerify(token, (header, part) => this.#resolveKey(header, part), {
        issuer: this.#issuer,
        audience: this.#clientId,
        algorithms: [...this.#algorithms],
      })
      payload = result?.payload
    } catch (error) {
      if (error?.message === KEYS_UNAVAILABLE) throw new Error(KEYS_UNAVAILABLE)
      throw new Error(INVALID)
    }
    if (!isPlainObject(payload) || payload.iss !== this.#issuer || payload.typ !== 'Bearer') throw new Error(INVALID)
    const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud]
    if (payload.azp !== this.#clientId || !audience.includes(this.#clientId)) throw new Error(INVALID)
    if (typeof payload.sub !== 'string' || payload.sub === '') throw new Error(INVALID)
    const now = Math.floor(this.#now() / 1000)
    if (!Number.isFinite(payload.iat) || payload.iat > now) throw new Error(INVALID)
    if (!Number.isFinite(payload.exp) || payload.exp <= now) throw new Error(INVALID)
    return Object.freeze({issuer: this.#issuer, subject: payload.sub})
  }
}
