// Receives Keycloak back-channel logout notices and tells only the matching client.
// It never writes to a connected application's own session store.
const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
const INVALID = 'Geçersiz çıkış bildirimi'

const NOT_ALLOWED = 'Yeniden gönderme yetkisi yok'
const NOTHING_PENDING = 'Bekleyen çıkış bildirimi yok'
const NOT_DELIVERED = 'Çıkış bildirimi iletilemedi'

// Keeps one record per notice and application: {issuer, id, clientId, subject, session, status, attempts, until}.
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

  get(issuer, id, clientId) {
    this.#prune()
    return this.#records.get(JSON.stringify([issuer, id, clientId]))
  }

  save(record) {
    this.#records.set(JSON.stringify([record.issuer, record.id, record.clientId]), Object.freeze({...record}))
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
  #store
  #authorize
  #answerTimeout
  #clients = new Map()
  #seen = new Map()

  // verify(token, {issuer, audience, maxTokenAge}) comes from the provider library.
  // It must check the signature, the issuer and the audience and return {payload}.
  // answerTimeout is how long, in milliseconds, receive waits for each application to answer.
  // store keeps the delivery records. authorize(request) allows a resend only when it returns true.
  constructor({issuer, verify, maxTokenAge = 120, store = new MemoryLogoutStore(), authorize, answerTimeout = 10000}) {
    const url = new URL(issuer)
    if (url.username || url.password || url.hash || url.search ||
        !/\/realms\/[^/]+$/.test(url.pathname) ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1')))) {
      throw new TypeError('Geçersiz sağlayıcı adresi')
    }
    if (typeof verify !== 'function') throw new TypeError('Geçersiz doğrulayıcı')
    if (!Number.isFinite(maxTokenAge) || maxTokenAge <= 0) throw new TypeError('Geçersiz bildirim süresi')
    if (!store || ['get', 'save', 'list'].some(name => typeof store[name] !== 'function')) {
      throw new TypeError('Geçersiz bildirim kaydı deposu')
    }
    if (authorize !== undefined && typeof authorize !== 'function') throw new TypeError('Geçersiz yetki denetimi')
    if (!Number.isFinite(answerTimeout) || answerTimeout <= 0) throw new TypeError('Geçersiz yanıt süresi')
    this.#answerTimeout = answerTimeout
    this.#issuer = url.href
    this.#verify = verify
    this.#maxTokenAge = maxTokenAge
    this.#store = store
    this.#authorize = authorize
  }

  // One listener per Keycloak client. The listener gets {type, issuer, subject, session}
  // and a second value {id, attempt}. The id is the notice number and stays the same on a resend.
  // The returned function marks the client unreachable. Its notices stay pending until it registers again.
  register(clientId, listener) {
    if (typeof clientId !== 'string' || clientId === '' || typeof listener !== 'function') {
      throw new TypeError('Geçersiz istemci')
    }
    if (this.#clients.get(clientId)) throw new Error('İstemci zaten kayıtlı')
    this.#clients.set(clientId, listener)
    return () => { if (this.#clients.get(clientId) === listener) this.#clients.set(clientId, null) }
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
    if (results.some(result => result.value === 'pending')) throw new Error('Çıkış bildirimine yanıt bekleniyor')
    return true
  }

  // Sends a pending notice again with the same notice number. Confirmed applications get nothing.
  // request: {id, clientId?} plus whatever authorize needs, for example a verified admin token.
  // Returns {id, sent, pending}. sent lists the applications that answered this time.
  async resend(request) {
    const target = Object.freeze({...request})
    const {id, clientId} = target
    let allowed = false
    try {
      allowed = this.#authorize !== undefined && await this.#authorize(target) === true
    } catch {}
    if (!allowed) throw new Error(NOT_ALLOWED)
    if (typeof id !== 'string' || id === '' ||
        (clientId !== undefined && (typeof clientId !== 'string' || clientId === ''))) {
      throw new TypeError('Geçersiz yeniden gönderme isteği')
    }
    const waiting = (await this.pendingResends()).filter(record =>
      record.id === id && (clientId === undefined || record.clientId === clientId))
    if (waiting.length === 0) throw new Error(NOTHING_PENDING)
    const results = await Promise.allSettled(waiting.map(record => this.#deliver(record)))
    const sent = waiting.filter((_, index) => results[index].status === 'fulfilled' && results[index].value === 'completed').map(record => record.clientId)
    if (sent.length < waiting.length) throw new Error(NOT_DELIVERED)
    const pending = (await this.pendingResends()).filter(record => record.id === id).map(record => record.clientId)
    return {id, sent, pending}
  }

  // Applications that got a notice but have not answered yet: {id, clientId, subject, session, attempts}.
  async pendingResends() {
    return (await this.#store.list())
      .filter(record => record.issuer === this.#issuer && record.status === 'pending' &&
        this.#seen.get(JSON.stringify([record.id, record.clientId]))?.status !== 'pending')
      .map(({id, clientId, subject, session, attempts}) => Object.freeze({id, clientId, subject, session, attempts}))
  }

  // Keycloak may retry a notice and an admin may resend it. Each notice ends a session once.
  #deliver({id, clientId, subject, session}) {
    const now = Date.now()
    for (const [key, delivery] of this.#seen) {
      if (delivery.until <= now) this.#seen.delete(key)
    }
    const key = JSON.stringify([id, clientId])
    const prior = this.#seen.get(key)
    if (prior && prior.status !== 'failed') return this.#answer(prior.pending)
    const delivery = {clientId, subject, session, status: 'pending', until: Infinity}
    const ended = Object.freeze({type: 'session-ended', issuer: this.#issuer, subject: subject ?? undefined, session: session ?? undefined})
    const base = {issuer: this.#issuer, id, clientId, subject, session}
    delivery.pending = (async () => {
      const stored = await this.#store.get(this.#issuer, id, clientId)
      if (stored && (stored.issuer !== this.#issuer || stored.id !== id || stored.clientId !== clientId)) {
        throw new Error(NOT_DELIVERED)
      }
      if (stored?.status === 'confirmed') return
      const attempts = (stored?.attempts ?? 0) + 1
      await this.#store.save({...base, status: 'pending', attempts, until: Infinity})
      const listener = this.#clients.get(clientId)
      if (!listener) throw new Error(NOT_DELIVERED)
      await listener(ended, Object.freeze({id, attempt: attempts}))
      await this.#store.save({...base, status: 'confirmed', attempts, until: Date.now() + this.#maxTokenAge * 1000})
    })().then(() => {
      delivery.status = 'completed'
      delivery.until = Date.now() + this.#maxTokenAge * 1000
    }, error => {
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
      timer.unref?.()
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
  pending() { return this.deliveries().filter(item => item.status === 'pending') }

  // Applications that answered. A silent application never appears here.
  completed() { return this.deliveries().filter(item => item.status === 'completed') }
}
