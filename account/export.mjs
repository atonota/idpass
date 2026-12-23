// Gives the account owner a JSON file with their own profile and the application permissions they gave.
// The owner comes only from a verified Keycloak access token. A subject named by the caller must be the same one.
// The token must come from a recent sign-in (auth_time). An old session gets no file and must sign in again.
// Only approved fields are copied. Passwords, keys, credentials and other accounts' data never enter the file.

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const TEXT = /^[^\u0000-\u001f\u007f]{1,255}$/

// The only profile fields that may leave. Everything else Keycloak returns is dropped.
const PROFILE_FIELDS = Object.freeze(['username', 'email', 'firstName', 'lastName'])

export const DEFAULT_MAX_AUTH_AGE_SECONDS = 300

function segment(value) {
  return typeof value === 'string' && SEGMENT.test(value) && value !== '.' && value !== '..'
}

function text(value) {
  return typeof value === 'string' && TEXT.test(value) && value.trim() !== ''
}

function bad() {
  return new Error('Geçersiz hesap verisi')
}

function reauth() {
  return Object.assign(new Error('Yeniden giriş gerekli'), {code: 'REAUTH_REQUIRED'})
}

function readProfile(answer, subject) {
  if (!answer || typeof answer !== 'object' || Array.isArray(answer)) throw bad()
  // Keycloak answers for the token owner. A different id means a broken or mixed answer.
  if (answer.id !== subject) throw bad()
  const profile = {id: subject}
  for (const field of PROFILE_FIELDS) {
    const value = answer[field]
    if (value === undefined || value === null || value === '') continue
    if (!text(value)) throw bad()
    profile[field] = value
  }
  if (answer.emailVerified !== undefined) {
    if (typeof answer.emailVerified !== 'boolean') throw bad()
    if (profile.email !== undefined) profile.emailVerified = answer.emailVerified
  }
  return profile
}

function readConsents(answer) {
  if (!Array.isArray(answer)) throw bad()
  const seen = new Set()
  const consents = []
  for (const app of answer) {
    if (!app || typeof app !== 'object' || !text(app.clientId)) throw bad()
    if (app.clientName !== undefined && app.clientName !== null && app.clientName !== '' && !text(app.clientName)) throw bad()
    const consent = app.consent
    if (consent === undefined || consent === null) continue
    if (typeof consent !== 'object' || !Array.isArray(consent.grantedScopes)) throw bad()
    const scopes = []
    for (const scope of consent.grantedScopes) {
      if (!scope || typeof scope !== 'object' || !text(scope.name)) throw bad()
      if (scope.displayText !== undefined && scope.displayText !== null && scope.displayText !== '' && !text(scope.displayText)) throw bad()
      const label = scope.displayText || scope.name
      if (!scopes.includes(label)) scopes.push(label)
    }
    if (scopes.length === 0) continue
    if (seen.has(app.clientId)) throw bad()
    seen.add(app.clientId)
    consents.push({clientId: app.clientId, name: app.clientName || app.clientId, scopes})
  }
  return consents.sort((a, b) => (a.clientId < b.clientId ? -1 : a.clientId > b.clientId ? 1 : 0))
}

// source.profile({issuer, subject, token, signal}) resolves to the Keycloak Account API profile.
// source.applications({issuer, subject, token, signal}) resolves to the Keycloak Account API application list.
// Both are trusted server connections that ask Keycloak with the owner's own token.
export class AccountExport {
  #verify
  #source
  #issuer
  #audience
  #maxAge
  #now

  constructor({verifyAccessToken, source, audience, maxAuthAgeSeconds = DEFAULT_MAX_AUTH_AGE_SECONDS, now = () => Date.now()} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (!source || typeof source.profile !== 'function' || typeof source.applications !== 'function' ||
        typeof source.issuer !== 'string' || source.issuer === '') {
      throw new TypeError('Geçersiz hesap bağlantısı')
    }
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    if (!Number.isSafeInteger(maxAuthAgeSeconds) || maxAuthAgeSeconds < 1) throw new TypeError('Geçersiz doğrulama süresi')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    this.#verify = verifyAccessToken
    this.#source = source
    this.#issuer = source.issuer
    this.#audience = audience
    this.#maxAge = maxAuthAgeSeconds
    this.#now = now
  }

  async #caller(input) {
    if (!input || typeof input !== 'object' || typeof input.token !== 'string' || input.token === '') {
      throw new TypeError('Geçersiz oturum')
    }
    let claims
    try {
      claims = await this.#verify(input.token)
    } catch {
      throw new Error('Oturum doğrulanamadı')
    }
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) throw new Error('Oturum doğrulanamadı')
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (claims.azp !== this.#audience || !audiences.includes(this.#audience)) throw new Error('Oturum doğrulanamadı')
    if (!segment(claims.sub)) throw new Error('Oturum doğrulanamadı')
    if (input.subject !== undefined && input.subject !== claims.sub) throw new Error('Başka hesap için işlem yapılamaz')
    // auth_time is when the person last proved who they are. A missing, future or old value needs a new sign-in.
    const now = this.#now() / 1000
    if (!Number.isFinite(now) || !Number.isFinite(claims.auth_time) || claims.auth_time > now + 30 || now - claims.auth_time > this.#maxAge) {
      throw reauth()
    }
    return claims.sub
  }

  // input is {token, subject?, signal?}. Resolves to {filename, mediaType, body}. body is a JSON string.
  async export(input) {
    if (input && typeof input === 'object') input = {token: input.token, subject: input.subject, signal: input.signal}
    const subject = await this.#caller(input)
    const issuer = this.#issuer
    const request = Object.freeze({issuer, subject, token: input.token, signal: input.signal})
    let profileAnswer
    let applicationAnswer
    try {
      profileAnswer = await this.#source.profile(request)
      applicationAnswer = await this.#source.applications(request)
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
    const profile = readProfile(profileAnswer, subject)
    const consents = readConsents(applicationAnswer)
    const createdAt = new Date(this.#now()).toISOString()
    const body = JSON.stringify({format: 'idpass-account-export', version: 1, createdAt, issuer, profile, consents}, null, 2)
    return Object.freeze({
      filename: 'idpass-hesap-' + createdAt.slice(0, 10) + '.json',
      mediaType: 'application/json',
      body,
    })
  }
}

// Production source. Keycloak 26 Account REST API with the owner's own token:
//   GET /realms/{realm}/account
//   GET /realms/{realm}/account/applications
// Keycloak answers only for the account that owns the token. The token is never stored.
export class KeycloakAccountExportSource {
  #base
  #realm
  #fetch

  constructor({baseUrl, realm, fetch = globalThis.fetch} = {}) {
    if (typeof baseUrl !== 'string') throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
    const url = new URL(baseUrl)
    if (url.username || url.password || url.search || url.hash ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
      throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
    }
    if (!segment(realm)) throw new TypeError('Geçersiz alan adı')
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#base = url.origin + url.pathname.replace(/\/+$/, '')
    this.#realm = realm
    this.#fetch = fetch
  }

  get issuer() { return this.#base + '/realms/' + encodeURIComponent(this.#realm) }

  async #get(path, token, signal) {
    if (typeof token !== 'string' || token === '') throw new Error('Giriş gerekli')
    const response = await this.#fetch(this.issuer + '/account' + path, {
      method: 'GET', redirect: 'error', cache: 'no-store', credentials: 'omit', signal,
      headers: {Authorization: 'Bearer ' + token, Accept: 'application/json'},
    })
    if (!response.ok) throw new Error('Kimlik sağlayıcı isteği tamamlamadı')
    return response.json()
  }

  profile({token, signal} = {}) { return this.#get('', token, signal) }

  applications({token, signal} = {}) { return this.#get('/applications', token, signal) }
}
