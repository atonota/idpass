// Server-side job. Removes sign-ups that never verified their e-mail within the allowed time.
// The directory port hides the Keycloak connection: list(page), get(id), remove(id).
export class PendingAccountCleanup {
  #directory
  #maxAge
  #now
  #pageSize

  constructor(directory, {maxAge, now = () => Date.now(), pageSize = 100}) {
    for (const name of ['list', 'get', 'remove']) {
      if (typeof directory?.[name] !== 'function') throw new TypeError('Geçersiz hesap dizini')
    }
    if (!Number.isFinite(maxAge) || maxAge <= 0) throw new TypeError('Geçersiz bekleme süresi')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    if (!Number.isInteger(pageSize) || pageSize <= 0) throw new TypeError('Geçersiz sayfa boyu')
    this.#directory = directory
    this.#maxAge = maxAge
    this.#now = now
    this.#pageSize = pageSize
  }

  #expired(user, now) {
    return user !== null && typeof user === 'object' && typeof user.id === 'string' && user.id !== '' &&
      user.emailVerified !== true && !user.federationLink &&
      Number.isFinite(user.createdTimestamp) && user.createdTimestamp + this.#maxAge <= now
  }

  async run() {
    const now = this.#now()
    // Collect first. Removing while paging would shift the offsets.
    const candidates = []
    for (let first = 0; ; first += this.#pageSize) {
      const page = await this.#directory.list({emailVerified: false, first, max: this.#pageSize})
      if (!Array.isArray(page)) throw new Error('Hesap listesi okunamadı')
      for (const user of page) if (this.#expired(user, now)) candidates.push(user.id)
      if (page.length < this.#pageSize) break
    }
    const removed = [], kept = []
    for (const id of new Set(candidates)) {
      // Read again right before removal. The person may have verified in the meantime.
      const current = await this.#directory.get(id)
      if (current === null || current === undefined) continue
      if (current.id !== id || !this.#expired(current, this.#now())) {
        kept.push(id)
        continue
      }
      await this.#directory.remove(id)
      removed.push(id)
    }
    return Object.freeze({removed: Object.freeze(removed), kept: Object.freeze(kept)})
  }
}

// Keycloak Admin REST adapter. token() returns a service-account access token. It is never stored or logged.
export class KeycloakUserDirectory {
  #base
  #token
  #fetch

  constructor({url, realm, token, fetch = globalThis.fetch}) {
    const base = new URL(url)
    if (base.username || base.password || base.hash || base.search ||
        !(base.protocol === 'https:' || (base.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(base.hostname)))) {
      throw new TypeError('Geçersiz sunucu adresi')
    }
    if (typeof realm !== 'string' || realm === '') throw new TypeError('Geçersiz alan adı')
    if (typeof token !== 'function' || typeof fetch !== 'function') throw new TypeError('Geçersiz bağlantı')
    this.#base = base.href.replace(/\/+$/, '') + '/admin/realms/' + encodeURIComponent(realm) + '/users'
    this.#token = token
    this.#fetch = fetch
  }

  async #call(path, method = 'GET') {
    const response = await this.#fetch(this.#base + path, {
      method, headers: {authorization: 'Bearer ' + await this.#token(), accept: 'application/json'},
    })
    if (method === 'GET' && response.status === 404 && path.startsWith('/')) return null
    if (method === 'DELETE' && response.status === 404) return null
    if (!response.ok) throw new Error('Kimlik hizmeti isteği başarısız: ' + response.status)
    return method === 'GET' ? response.json() : null
  }

  list({emailVerified, first, max}) {
    const query = new URLSearchParams({emailVerified: String(emailVerified), first: String(first), max: String(max), briefRepresentation: 'true'})
    return this.#call('?' + query)
  }
  get(id) { return this.#call('/' + encodeURIComponent(id)) }
  remove(id) { return this.#call('/' + encodeURIComponent(id), 'DELETE') }
}
