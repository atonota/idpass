// Sends a customer's sign-in traffic only to the dedicated server registered for that customer.
// The customer comes from the verified token only. Keycloak writes idp_tenant from a fixed mapper.
// No registration means no routing. There is no quiet fall back to the shared server.

const CUSTOMER_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const SUBJECT = /^[A-Za-z0-9._~-]+$/

function address(value) {
  if (typeof value !== 'string' || /[?#]/.test(value)) throw new TypeError('Geçersiz sunucu adresi')
  let url
  try {
    url = new URL(value)
  } catch {
    throw new TypeError('Geçersiz sunucu adresi')
  }
  if (url.hostname.endsWith('.')) throw new TypeError('Geçersiz sunucu adresi')
  const local = url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)
  if (url.username || url.password || url.hash || url.search || !(url.protocol === 'https:' || local)) {
    throw new TypeError('Geçersiz sunucu adresi')
  }
  return url.href.replace(/\/+$/, '')
}

// verifyAccessToken(token) is the server's trusted check of a Keycloak access token:
// signature, expiry and token type. It resolves to the verified claims {iss, aud, sub, idp_tenant}.
// servers is the fixed record {'<customer id>': '<dedicated server address>'}. It is copied once.
export class DedicatedServers {
  #verify
  #issuer
  #audience
  #servers = new Map()

  constructor({verifyAccessToken, issuer, audience, servers} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Geçersiz kimlik sağlayıcı')
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    if (!servers || typeof servers !== 'object' || Array.isArray(servers)) throw new TypeError('Geçersiz müşteri kaydı')
    const owners = new Map()
    for (const [customer, value] of Object.entries(servers)) {
      if (!CUSTOMER_ID.test(customer)) throw new TypeError('Geçersiz müşteri kaydı')
      const server = address(value)
      // One server holds the data of one customer only.
      if (owners.has(new URL(server).origin)) throw new TypeError('Sunucu birden çok müşteriye kayıtlı')
      owners.set(new URL(server).origin, customer)
      this.#servers.set(customer, server)
    }
    this.#verify = verifyAccessToken
    this.#issuer = issuer
    this.#audience = audience
    Object.freeze(this)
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
    if (!audiences.includes(this.#audience)) throw new Error('Oturum doğrulanamadı')
    if (typeof claims.sub !== 'string' || !SUBJECT.test(claims.sub)) throw new Error('Oturum doğrulanamadı')
    if (typeof claims.idp_tenant !== 'string' || !CUSTOMER_ID.test(claims.idp_tenant)) throw new Error('Oturum doğrulanamadı')
    return {customer: claims.idp_tenant, subject: claims.sub}
  }

  // input is {token, customer?, server?}. A named customer or server must be the caller's own.
  // Resolves to {customer, subject, server}. Every other case throws and routes nowhere.
  async route(input) {
    const {customer, subject} = await this.#caller(input)
    if (input.customer !== undefined && input.customer !== customer) throw new Error('Başka müşteri için işlem yapılamaz')
    const server = this.#servers.get(customer)
    if (server === undefined) throw new Error('Özel sunucu kaydı yok')
    if (input.server !== undefined && address(input.server) !== server) {
      throw new Error('Başka müşterinin sunucusuna yönlendirme yapılamaz')
    }
    return Object.freeze({customer, subject, server})
  }
}
