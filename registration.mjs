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

// A public web application's registration. Read and checked before any Keycloak object exists.
export class AppRegistration {
  #config

  constructor(definition) {
    if (!definition || typeof definition !== 'object' || Array.isArray(definition)) {
      throw new TypeError('Uygulama tanımı zorunlu')
    }
    // A browser app is a public client. A secret here would leak to every visitor.
    if ('clientSecret' in definition || 'secret' in definition || 'credentials' in definition) {
      throw new TypeError('Web uygulaması gizli anahtar taşıyamaz')
    }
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
  return new Idpass(adapter, {...options, returnTo: registration.config.redirectUri})
}
