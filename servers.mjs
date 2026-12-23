// Spreads Keycloak login requests over the nodes whose readiness check says UP.
// Keycloak 26 serves the check at /health/ready on its management port, for example 9000.
// A starting, stopped or draining node answers 503/DOWN or is held out and gets no login request.

export class NoReadyServer extends Error {
  constructor() {
    super('Hazır giriş sunucusu yok')
    this.name = 'NoReadyServer'
  }
}

const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/i

function address(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz sunucu adresi')
  const url = new URL(value)
  const local = url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)
  if (url.username || url.password || url.hash || url.search || !(url.protocol === 'https:' || local)) {
    throw new TypeError('Geçersiz sunucu adresi')
  }
  return url.href.replace(/\/+$/, '')
}

function serverName(value) {
  if (value === undefined) return undefined
  if (typeof value !== 'string' || !NAME.test(value)) throw new TypeError('Geçersiz sunucu adı')
  return value
}

export class ReadyServers {
  #servers
  #fetch
  #timeout
  #next = 0
  #draining = new Set()

  constructor(servers, {fetch, timeout = 2000} = {}) {
    if (!Array.isArray(servers) || servers.length === 0) throw new TypeError('Sunucu listesi boş')
    const names = new Set()
    this.#servers = Object.freeze(servers.map(server => {
      const name = serverName(server?.name)
      if (name !== undefined) {
        if (names.has(name)) throw new TypeError('Sunucu adları ayrı olmalıdır')
        names.add(name)
      }
      return Object.freeze({
        ...(name !== undefined ? {name} : {}),
        url: address(server?.url),
        health: address(server?.health),
      })
    }))
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
    if (!this.#fetch) throw new TypeError('İstek işlevi bulunamadı')
    if (!Number.isInteger(timeout) || timeout < 1) throw new TypeError('Geçersiz bekleme süresi')
    this.#timeout = timeout
  }

  #select(target) {
    if (typeof target !== 'string' || target.trim() === '') throw new TypeError('Geçersiz sunucu seçimi')
    let normalized = null
    try { normalized = address(target) } catch { normalized = null }
    const matched = this.#servers.filter(server => server.name === target || (normalized !== null && server.url === normalized))
    if (matched.length === 0) throw new Error('Bilinmeyen sunucu')
    return matched
  }

  // Holds a node out of live traffic while it upgrades or until its compatibility probe passes.
  drain(target) {
    for (const server of this.#select(target)) this.#draining.add(server)
  }

  // Returns an upgraded node to live traffic after its compatibility probe passes.
  release(target) {
    for (const server of this.#select(target)) this.#draining.delete(server)
  }

  isDraining(target) {
    return this.#select(target).every(server => this.#draining.has(server))
  }

  draining() {
    return Object.freeze(this.#servers.filter(server => this.#draining.has(server)).map(server => server.url))
  }

  // Only a 2xx answer with status UP counts. Draining nodes, errors, timeouts and other bodies mean "not ready".
  async #ready(server) {
    if (this.#draining.has(server)) return false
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
