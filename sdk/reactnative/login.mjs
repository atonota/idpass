// A React Native app signs in with idpass through the system browser (RFC 8252).
// The app runs the code flow with S256 PKCE and opens the sign-in page with React Native Linking.
// The app accepts the answer only for its own state, nonce and provider.
// The ID token signature is checked by the provider library (jose jwtVerify with the realm keys).

const ALGORITHMS = ['RS256', 'PS256', 'ES256']
const MAX_TOKEN_AGE = 300
// A sign-in saved for a closed app may finish within 10 minutes of its start.
const PENDING_LIFETIME = 600
const encoder = new TextEncoder()

function base64url(bytes) {
  let text = ''
  for (const byte of bytes) text += String.fromCharCode(byte)
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function withoutQuery(value) {
  return value.split(/[?#]/)[0]
}

function checkIssuer(value) {
  let url
  try { url = new URL(value) } catch { return false }
  return url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash &&
    url.href === value && /^\/realms\/[^/]+$/.test(url.pathname)
}

// An https app link, or a private-use scheme in reverse domain form (RFC 8252 section 7.1).
function checkRedirect(value) {
  if (typeof value !== 'string') return false
  let url
  try { url = new URL(value) } catch { return false }
  if (url.username || url.password || url.search || url.hash || url.href !== value) return false
  if (url.protocol === 'https:') return true
  return /^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+:$/.test(url.protocol) && !url.host && url.pathname.startsWith('/')
}

// Opens the system browser with React Native Linking and waits for the return address.
// Resolves the callback address, or null when no answer arrives in time.
export function reactNativeLinking({Linking, timeoutMs = 5 * 60 * 1000} = {}) {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new TypeError('Geçersiz React Native girişi')
  return async ({url, redirectUri}) => {
    const linking = Linking ?? (await import('react-native')).Linking
    let subscription
    let timer
    try {
      const callback = new Promise(resolve => {
        subscription = linking.addEventListener('url', event => {
          if (typeof event?.url === 'string' && withoutQuery(event.url) === redirectUri) resolve(event.url)
        })
        timer = setTimeout(() => resolve(null), timeoutMs)
      })
      await linking.openURL(url)
      return await callback
    } finally {
      clearTimeout(timer)
      subscription?.remove()
    }
  }
}

export class ReactNativeLogin {
  #issuer
  #clientId
  #redirectUri
  #authorize
  #fetch
  #verify
  #crypto
  #now
  #store
  #running = false
  #session = null

  // verify(token, {issuer, audience, algorithms, maxTokenAge}) comes from jose:
  // (token, options) => jwtVerify(token, createRemoteJWKSet(certsUrl), options)
  // React Native needs a WebCrypto provider for crypto, for example react-native-quick-crypto.
  // store keeps the started sign-in while the phone closes the app. It needs the async
  // getItem, setItem and removeItem methods, for example a secure store such as react-native-keychain.
  constructor({issuer, clientId, redirectUri, verify, authorize = reactNativeLinking(),
    fetch = globalThis.fetch?.bind(globalThis), crypto = globalThis.crypto, now = Date.now, store} = {}) {
    if (!checkIssuer(issuer) || typeof clientId !== 'string' || !clientId || !checkRedirect(redirectUri) ||
        typeof verify !== 'function' || typeof authorize !== 'function' || typeof fetch !== 'function' ||
        typeof crypto?.getRandomValues !== 'function' || typeof crypto?.subtle?.digest !== 'function' ||
        typeof now !== 'function' || (store !== undefined &&
          ['getItem', 'setItem', 'removeItem'].some(name => typeof store?.[name] !== 'function'))) {
      throw new TypeError('Geçersiz React Native girişi')
    }
    this.#issuer = issuer
    this.#clientId = clientId
    this.#redirectUri = redirectUri
    this.#verify = verify
    this.#authorize = authorize
    this.#fetch = fetch
    this.#crypto = crypto
    this.#now = now
    this.#store = store
  }

  get #key() { return `idpass:reactnative:${this.#clientId}` }

  get account() { return this.#current()?.account ?? null }

  get accessToken() { return this.#current()?.accessToken ?? null }

  // Drops the session when either token expires. An expired session never returns.
  #current() {
    if (this.#session && Math.floor(this.#now() / 1000) >= this.#session.expiresAt) this.#session = null
    return this.#session
  }

  // Resolves the signed-in account, or null when the person cancels.
  async signIn() {
    if (this.#running) throw new Error('Başka bir giriş sürüyor')
    this.#running = true
    try {
      const state = this.#random()
      const nonce = this.#random()
      const verifier = this.#random()
      const digest = await this.#crypto.subtle.digest('SHA-256', encoder.encode(verifier))
      const url = new URL(`${this.#issuer}/protocol/openid-connect/auth`)
      url.search = new URLSearchParams({
        client_id: this.#clientId,
        redirect_uri: this.#redirectUri,
        response_type: 'code',
        response_mode: 'query',
        scope: 'openid',
        state,
        nonce,
        code_challenge: base64url(new Uint8Array(digest)),
        code_challenge_method: 'S256',
      }).toString()
      // The phone may close the app while the browser is open. The new app process finishes with resume().
      await this.#store?.setItem(this.#key, JSON.stringify({state, nonce, verifier,
        startedAt: Math.floor(this.#now() / 1000)}))
      let callback
      try {
        callback = await this.#authorize({url: url.href, redirectUri: this.#redirectUri})
      } finally {
        await this.#store?.removeItem(this.#key)
      }
      if (callback == null) return null
      const code = this.#readCallback(callback, state)
      if (code === null) return null
      return await this.#finish(code, verifier, nonce)
    } finally {
      this.#running = false
    }
  }

  // Finishes a sign-in after the phone closed the app and opened it again with the return address.
  // Pass the address from Linking.getInitialURL() or a Linking url event.
  // Resolves the account, or null when the address is not this app's return or no sign-in is waiting.
  // A return that comes after the sign-in expired opens no session.
  async resume(callback) {
    if (!this.#store) throw new TypeError('Kapalı uygulamadan dönüş için kayıt yeri gerekir')
    if (typeof callback !== 'string' || withoutQuery(callback) !== this.#redirectUri) return null
    if (this.#running) throw new Error('Başka bir giriş sürüyor')
    this.#running = true
    try {
      const saved = await this.#store.getItem(this.#key)
      // A saved sign-in is used once, also when it fails.
      await this.#store.removeItem(this.#key)
      let pending
      try { pending = JSON.parse(saved) } catch { return null }
      if (!pending || typeof pending.state !== 'string' || typeof pending.nonce !== 'string' ||
          typeof pending.verifier !== 'string' || !Number.isFinite(pending.startedAt)) return null
      const age = Math.floor(this.#now() / 1000) - pending.startedAt
      if (age < 0 || age > PENDING_LIFETIME) throw new Error('Giriş isteğinin süresi doldu')
      const code = this.#readCallback(callback, pending.state)
      if (code === null) return null
      return await this.#finish(code, pending.verifier, pending.nonce)
    } finally {
      this.#running = false
    }
  }

  async #finish(code, verifier, nonce) {
    const requestedAt = Math.floor(this.#now() / 1000)
    const tokens = await this.#exchange(code, verifier)
    const {account, expiresAt} = await this.#check(tokens.id_token, nonce)
    const end = Math.min(expiresAt, requestedAt + tokens.expires_in)
    if (end <= this.#now() / 1000) throw new Error('Erişim süresi doldu')
    this.#session = {account, accessToken: tokens.access_token, expiresAt: end}
    return account
  }

  #random() {
    return base64url(this.#crypto.getRandomValues(new Uint8Array(32)))
  }

  // Returns the code, or null when Keycloak reports that the person stopped.
  #readCallback(callback, state) {
    const wrong = () => { throw new Error('Bu giriş yanıtı bu girişe ait değil') }
    if (typeof callback !== 'string') wrong()
    let url
    try { url = new URL(callback) } catch { wrong() }
    if (url.hash || withoutQuery(callback) !== this.#redirectUri) wrong()
    const params = url.searchParams
    if (params.getAll('state').length !== 1 || params.get('state') !== state) wrong()
    const iss = params.getAll('iss')
    if (iss.length > 1 || (iss.length === 1 && iss[0] !== this.#issuer)) wrong()
    if (params.has('error')) {
      if (params.has('code') || params.getAll('error').length !== 1) wrong()
      if (params.get('error') === 'access_denied') return null
      throw new Error('Kimlik sağlayıcı giriş işlemini tamamlayamadı')
    }
    if (params.getAll('code').length !== 1 || !params.get('code')) wrong()
    return params.get('code')
  }

  async #exchange(code, verifier) {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.#redirectUri,
      client_id: this.#clientId,
      code_verifier: verifier,
    }).toString()
    const response = await this.#fetch(`${this.#issuer}/protocol/openid-connect/token`, {
      method: 'POST',
      headers: {'content-type': 'application/x-www-form-urlencoded', accept: 'application/json'},
      body,
      cache: 'no-store',
      redirect: 'error',
    })
    if (!response?.ok) throw new Error('Kimlik sağlayıcı girişi onaylamadı')
    const tokens = await response.json()
    if (typeof tokens?.id_token !== 'string' || typeof tokens.access_token !== 'string' || !tokens.access_token ||
        !Number.isSafeInteger(tokens.expires_in) || tokens.expires_in <= 0 ||
        String(tokens.token_type).toLowerCase() !== 'bearer') {
      throw new Error('Kimlik sağlayıcı girişi onaylamadı')
    }
    return tokens
  }

  async #check(idToken, nonce) {
    const invalid = () => { throw new Error('Geçersiz kimlik yanıtı') }
    let claims
    try {
      claims = (await this.#verify(idToken, {issuer: this.#issuer, audience: this.#clientId,
        algorithms: ALGORITHMS, maxTokenAge: MAX_TOKEN_AGE}))?.payload
    } catch {
      invalid()
    }
    const seconds = Math.floor(this.#now() / 1000)
    const audience = Array.isArray(claims?.aud) ? claims.aud : [claims?.aud]
    const needsAzp = audience.length > 1 || claims?.azp !== undefined
    if (!claims || claims.iss !== this.#issuer || !audience.includes(this.#clientId) ||
        (needsAzp && claims.azp !== this.#clientId) || claims.nonce !== nonce ||
        typeof claims.sub !== 'string' || !claims.sub ||
        !Number.isFinite(claims.exp) || claims.exp <= seconds ||
        !Number.isFinite(claims.iat) || claims.iat > seconds + 60) {
      invalid()
    }
    const account = Object.freeze({
      subject: claims.sub,
      username: typeof claims.preferred_username === 'string' ? claims.preferred_username : null,
      email: typeof claims.email === 'string' ? claims.email : null,
    })
    return {account, expiresAt: claims.exp}
  }
}
