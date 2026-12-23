// Spreads Keycloak login requests over the nodes whose readiness check says UP.
// Keycloak 26 serves the check at /health/ready on its management port, for example 9000.
// A starting or stopped node answers 503 or DOWN and gets no login request.

export class NoReadyServer extends Error {
  constructor() {
    super('Hazır giriş sunucusu yok')
    this.name = 'NoReadyServer'
  }
}

function address(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz sunucu adresi')
  const url = new URL(value)
  const local = url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)
  if (url.username || url.password || url.hash || url.search || !(url.protocol === 'https:' || local)) {
    throw new TypeError('Geçersiz sunucu adresi')
  }
  return url.href.replace(/\/+$/, '')
}

export class ReadyServers {
  #servers
  #fetch
  #timeout
  #next = 0

  constructor(servers, {fetch, timeout = 2000} = {}) {
    if (!Array.isArray(servers) || servers.length === 0) throw new TypeError('Sunucu listesi boş')
    this.#servers = Object.freeze(servers.map(server => Object.freeze({
      url: address(server?.url),
      health: address(server?.health),
    })))
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
    if (!this.#fetch) throw new TypeError('İstek işlevi bulunamadı')
    if (!Number.isInteger(timeout) || timeout < 1) throw new TypeError('Geçersiz bekleme süresi')
    this.#timeout = timeout
  }

  // Only a 2xx answer with status UP counts. Errors, timeouts and other bodies mean "not ready".
  async #ready(server) {
    try {
      const signal = typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(this.#timeout) : undefined
      const response = await this.#fetch(server.health, {method: 'GET', redirect: 'error', cache: 'no-store', headers: {Accept: 'application/json'}, signal})
      if (!response?.ok) return false
      const body = await response.json()
      return body?.status === 'UP'
    } catch {
      return false
    }
  }

  // Ready node addresses in configured order, checked now.
  async ready() {
    const results = await Promise.all(this.#servers.map(server => this.#ready(server)))
    return this.#servers.filter((_, index) => results[index]).map(server => server.url)
  }

  // Next ready node in turn. Throws NoReadyServer when none is ready.
  async pick() {
    const results = await Promise.all(this.#servers.map(server => this.#ready(server)))
    const count = this.#servers.length
    for (let step = 0; step < count; step++) {
      const index = (this.#next + step) % count
      if (!results[index]) continue
      this.#next = (index + 1) % count
      return this.#servers[index].url
    }
    throw new NoReadyServer()
  }
}
