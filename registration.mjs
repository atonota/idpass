import {Idpass} from './headless.mjs'

const clientIdPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}$/
const realmPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/

function secureUrl(value, label, {path = true} = {}) {
  if (typeof value !== 'string' || value === '') throw new TypeError(label + ' zorunlu')
  let url
  try { url = new URL(value) } catch { throw new TypeError('Geçersiz ' + label.toLocaleLowerCase('tr')) }
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1'
  if (url.username || url.password || url.hash || url.search || (!path && url.pathname !== '/') ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && local))) {
    throw new TypeError('Geçersiz ' + label.toLocaleLowerCase('tr'))
  }
  return url
}

function checkPublicDefinition(definition) {
  if (!definition || typeof definition !== 'object' || Array.isArray(definition)) {
    throw new TypeError('Uygulama tanımı zorunlu')
  }
  // A browser app is a public client. A secret here would leak to every visitor.
  if ('clientSecret' in definition || 'secret' in definition || 'credentials' in definition) {
    throw new TypeError('Web uygulaması gizli anahtar taşıyamaz')
  }
}

// A public web application's registration. Read and checked before any Keycloak object exists.
export class AppRegistration {
  #config

  constructor(definition) {
    checkPublicDefinition(definition)
    const {clientId, realm} = definition
    if (typeof clientId !== 'string' || clientId === '') throw new TypeError('Uygulama kimliği zorunlu')
    if (!clientIdPattern.test(clientId)) throw new TypeError('Geçersiz uygulama kimliği')
    if (typeof realm !== 'string' || !realmPattern.test(realm)) throw new TypeError('Geçersiz kimlik alanı')
    const server = secureUrl(definition.url, 'Kimlik sunucusu adresi')
    const returnTo = secureUrl(definition.redirectUri, 'Dönüş adresi')
    this.#config = Object.freeze({
      url: server.href.replace(/\/+$/, ''),
      realm,
      clientId,
      redirectUri: returnTo.href,
    })
  }

  static read(definition) { return new AppRegistration(definition).config }

  get config() { return this.#config }

  // Only the fields keycloak-js needs. The return address stays with Idpass.
  get adapterConfig() {
    const {url, realm, clientId} = this.#config
    return {url, realm, clientId}
  }
}

// Validates the registration, then creates the Keycloak adapter and the headless client.
// An invalid registration throws before the adapter exists, so no network request starts.
export function connect(definition, Keycloak, options = {}) {
  if (typeof Keycloak !== 'function') throw new TypeError('Keycloak bağdaştırıcısı zorunlu')
  const registration = new AppRegistration(definition)
  const adapter = new Keycloak(registration.adapterConfig)
  const auth = new Idpass(adapter, {...options, returnTo: registration.config.redirectUri})
  const page = globalThis.window
  if (page?.addEventListener && typeof adapter.login === 'function') {
    const login = adapter.login.bind(adapter)
    adapter.login = async (...args) => {
      if (auth.state.status !== 'login') return login(...args)
      // Back can revive the original document with the redirect promise still pending.
      // Send that attempt through the same cancellation path as the provider.
      let onShow
      const back = new Promise((_, reject) => {
        onShow = event => {
          if (event.persisted) reject({error: 'access_denied'})
        }
      })
      page.addEventListener('pageshow', onShow)
      // A timeout or close can end the client operation before the adapter settles.
      const stop = auth.subscribe(state => {
        if (state.status !== 'login') cleanup()
      })
      function cleanup() {
        page.removeEventListener('pageshow', onShow)
        stop()
      }
      try {
        return await Promise.race([login(...args), back])
      } finally {
        cleanup()
      }
    }
  }
  return auth
}

// Public browser apps only. Pin issuer in the app's deployment configuration.
// Never take it from a login response, a query parameter or a user-supplied URL.
export async function connectFromIssuer(definition, Keycloak, options = {}) {
  checkPublicDefinition(definition)
  const issuer = definition.issuer
  if (typeof issuer !== 'string') throw new TypeError('Sağlayıcı adresi zorunlu')
  const url = secureUrl(issuer, 'Sağlayıcı adresi')
  const match = /^(.*)\/realms\/([A-Za-z0-9._-]+)$/.exec(url.pathname)
  if (url.href !== issuer || !match || typeof Keycloak !== 'function') {
    throw new TypeError('Geçersiz Keycloak tanımı')
  }
  const config = AppRegistration.read({...definition, url: url.origin + match[1], realm: match[2]})
  if (config.url + '/realms/' + config.realm !== issuer) throw new TypeError('Geçersiz kimlik alanı')
  const response = await fetch(issuer + '/.well-known/openid-configuration', {
    redirect: 'error', credentials: 'omit', signal: AbortSignal.timeout(10000),
  })
  if (!response.ok) throw new TypeError('Sağlayıcı ayarları alınamadı')
  const data = await response.json()
  // keycloak-js derives these endpoints itself. Reject incompatible discovery results.
  const base = issuer + '/protocol/openid-connect/'
  if (data?.issuer !== issuer || data.authorization_endpoint !== base + 'auth' ||
      data.token_endpoint !== base + 'token' || data.jwks_uri !== base + 'certs' ||
      !Array.isArray(data.code_challenge_methods_supported) ||
      !data.code_challenge_methods_supported.includes('S256')) {
    throw new TypeError('OpenID Connect ayarları kayıtlı alanla uyuşmuyor')
  }
  return connect(config, Keycloak, options)
}
