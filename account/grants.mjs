// Lists the applications the account owner has allowed, in one place.
// The owner comes only from a verified Keycloak access token. A subject named by the caller must be the same one.
// Keycloak removes a consent when it is revoked, so only applications with a live consent are listed.
// Only the application name and the allowed scope names are returned. No profile data is shared.

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const TEXT = /^[^\u0000-\u001f\u007f]{1,255}$/

function segment(value) {
  return typeof value === 'string' && SEGMENT.test(value) && value !== '.' && value !== '..'
}

function text(value) {
  return typeof value === 'string' && TEXT.test(value) && value.trim() !== ''
}

function bad() {
  return new Error('Geçersiz izin verisi')
}

// provider.applications({issuer, subject, token, signal}) is the server's trusted Keycloak connection.
// It asks Keycloak with the owner's own token. It resolves to the Keycloak Account API list:
//   [{clientId, clientName?, consent: null | {grantedScopes: [{name, displayText?}]}}]
export class ConnectedApplications {
  #verify
  #provider
  #issuer
  #audience

  constructor({verifyAccessToken, provider, audience} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (!provider || typeof provider !== 'object' || typeof provider.issuer !== 'string' || provider.issuer === '' ||
        typeof provider.applications !== 'function') {
      throw new TypeError('Geçersiz izin bağlantısı')
    }
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    this.#verify = verifyAccessToken
    this.#provider = provider
    this.#issuer = provider.issuer
    this.#audience = audience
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
    return claims.sub
  }

  // input is {token, subject?, signal?}. Resolves to {issuer, subject, applications}.
  // applications: [{clientId, name, scopes: [string]}]
  async list(input) {
    if (input && typeof input === "object") input = {token: input.token, subject: input.subject, signal: input.signal}
    const subject = await this.#caller(input)
    const issuer = this.#issuer
    let answer
    try {
      answer = await this.#provider.applications(Object.freeze({issuer, subject, token: input.token, signal: input.signal}))
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
    if (!Array.isArray(answer)) throw bad()

    const seen = new Set()
    const applications = []
    for (const app of answer) {
      if (!app || typeof app !== 'object' || !text(app.clientId)) throw bad()
      if (app.clientName !== undefined && app.clientName !== null && !text(app.clientName)) throw bad()
      const consent = app.consent
      // An application without a consent is not connected. A revoked consent has been removed by Keycloak.
      if (consent === undefined || consent === null) continue
      if (typeof consent !== 'object' || !Array.isArray(consent.grantedScopes)) throw bad()
      const scopes = []
      for (const scope of consent.grantedScopes) {
        if (!scope || typeof scope !== 'object' || !text(scope.name)) throw bad()
        if (scope.displayText !== undefined && scope.displayText !== null && scope.displayText !== '' && !text(scope.displayText)) throw bad()
        const label = scope.displayText || scope.name
        if (!scopes.includes(label)) scopes.push(label)
      }
      // A consent that allows nothing gives the application no access.
      if (scopes.length === 0) continue
      if (seen.has(app.clientId)) throw bad()
      seen.add(app.clientId)
      applications.push(Object.freeze({
        clientId: app.clientId,
        name: app.clientName || app.clientId,
        scopes: Object.freeze(scopes),
      }))
    }
    applications.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    return Object.freeze({issuer, subject, applications: Object.freeze(applications)})
  }
}

// Production provider. It reads the Keycloak 26 Account REST API with the owner's own token:
//   GET /realms/{realm}/account/applications
// Keycloak answers only for the account that owns the token. The token is used once and never stored.
export class KeycloakAccountApplications {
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

  async applications({token, signal} = {}) {
    if (typeof token !== 'string' || token === '') throw new Error('Giriş gerekli')
    const response = await this.#fetch(this.issuer + '/account/applications', {
      method: 'GET', redirect: 'error', cache: 'no-store', credentials: 'omit', signal,
      headers: {Authorization: 'Bearer ' + token, Accept: 'application/json'},
    })
    if (!response.ok) throw new Error('Kimlik sağlayıcı isteği tamamlamadı')
    return response.json()
  }
}
