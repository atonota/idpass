// Receives Keycloak back-channel logout notices and tells only the matching client.
// It never writes to a connected application's own session store.
const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
const INVALID = 'Geçersiz çıkış bildirimi'

export class LogoutRelay {
  #issuer
  #verify
  #maxTokenAge
  #clients = new Map()
  #seen = new Map()

  // verify(token, {issuer, audience, maxTokenAge}) comes from the provider library.
  // It must check the signature, the issuer and the audience and return {payload}.
  constructor({issuer, verify, maxTokenAge = 120}) {
    const url = new URL(issuer)
    if (url.username || url.password || url.hash || url.search ||
        !/\/realms\/[^/]+$/.test(url.pathname) ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1')))) {
      throw new TypeError('Geçersiz sağlayıcı adresi')
    }
    if (typeof verify !== 'function') throw new TypeError('Geçersiz doğrulayıcı')
    if (!Number.isFinite(maxTokenAge) || maxTokenAge <= 0) throw new TypeError('Geçersiz bildirim süresi')
    this.#issuer = url.href
    this.#verify = verify
    this.#maxTokenAge = maxTokenAge
  }

  // One listener per Keycloak client. The listener gets {type, issuer, subject, session}.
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

    // Keycloak may retry a notice. Each notice ends a session once.
    const now = Date.now()
    for (const [key, delivery] of this.#seen) {
      if (delivery.until <= now) this.#seen.delete(key)
    }
    const ended = Object.freeze({type: 'session-ended', issuer: this.#issuer, subject, session})
    const results = await Promise.allSettled([...new Set(targets)].map(clientId => {
      const key = JSON.stringify([claims.jti, clientId])
      const prior = this.#seen.get(key)
      if (prior) return prior.pending
      const listener = this.#clients.get(clientId)
      const delivery = {until: Infinity}
      delivery.pending = Promise.resolve().then(() => listener(ended)).then(() => {
        delivery.until = Date.now() + this.#maxTokenAge * 1000
      }, error => {
        this.#seen.delete(key)
        throw error
      })
      this.#seen.set(key, delivery)
      return delivery.pending
    }))
    if (results.some(result => result.status === 'rejected')) throw new Error('Çıkış bildirimi iletilemedi')
    return true
  }
}
