import {ATTACH, CLEAR, RUN_FLOW, START_EXT} from './headless-idpass-state.mjs'

// Selects a registered extension return path and delivers the sign-in result only to the initiator.
export class BrowserExtension {
  #id
  #returnTo
  #redirects
  #launchWebAuthFlow
  #openAuth
  #resume
  #auth = null
  #flow = null
  #activeRequest = null
  #results = new Map()
  #closed = false

  constructor({id, redirects, launchWebAuthFlow, openAuth, resume} = {}) {
    if (!BrowserExtension.#validId(id)) throw new TypeError('Geçersiz eklenti kimliği')
    if (typeof resume !== 'function' ||
        (launchWebAuthFlow !== undefined && typeof launchWebAuthFlow !== 'function') ||
        (openAuth !== undefined && typeof openAuth !== 'function') ||
        (launchWebAuthFlow === undefined && openAuth === undefined)) {
      throw new TypeError('Geçersiz tarayıcı eklentisi')
    }
    const registry = BrowserExtension.#parseRedirects(redirects)
    if (!registry.has(id)) throw new TypeError('İzinsiz eklenti kimliği')
    this.#id = id
    this.#redirects = registry
    this.#returnTo = registry.get(id)
    this.#launchWebAuthFlow = launchWebAuthFlow
    this.#openAuth = openAuth
    this.#resume = resume
  }

  get id() { return this.#id }
  get returnTo() { return this.#returnTo }

  static #validId(id) {
    return typeof id === 'string' && id.length > 0 && !/[\s/?#:\\]/.test(id)
  }

  static #baseHref(url) {
    const clean = new URL(url.href)
    clean.search = ''
    clean.hash = ''
    return clean.href
  }

  static #parseRedirect(extId, rawUrl) {
    const fail = () => { throw new TypeError('Geçersiz eklenti dönüş adresi') }
    if (!BrowserExtension.#validId(extId) || typeof rawUrl !== 'string') fail()
    let url
    try { url = new URL(rawUrl) } catch { fail() }
    if (url.username || url.password || url.search || url.hash ||
        url.pathname.split('/').includes('..')) fail()
    if (url.protocol === 'https:') {
      if (!url.hostname) fail()
      const host = url.hostname.toLowerCase()
      if (host === 'chromiumapp.org' || host.endsWith('.chromiumapp.org')) {
        const sub = host.slice(0, -'.chromiumapp.org'.length)
        if (!sub || sub.includes('.') || sub !== extId.toLowerCase()) fail()
      }
    } else if (url.protocol === 'chrome-extension:') {
      if (!url.hostname || url.port || !url.pathname.startsWith('/') ||
          url.hostname.toLowerCase() !== extId.toLowerCase()) fail()
    } else if (url.protocol === 'moz-extension:' || url.protocol === 'safari-web-extension:') {
      if (!url.hostname || url.port || !url.pathname.startsWith('/')) fail()
    } else {
      fail()
    }
    return url.href
  }

  static #parseRedirects(redirects) {
    if (!redirects || typeof redirects !== 'object' || Array.isArray(redirects)) {
      throw new TypeError('Geçersiz eklenti dönüş adresi')
    }
    const entries = redirects instanceof Map ? [...redirects.entries()] : Object.entries(redirects)
    if (entries.length === 0) throw new TypeError('Geçersiz eklenti dönüş adresi')
    const map = new Map()
    const seen = new Set()
    for (const [extId, rawUrl] of entries) {
      if (map.has(extId)) throw new TypeError('Geçersiz eklenti dönüş adresi')
      const href = BrowserExtension.#parseRedirect(extId, rawUrl)
      if (seen.has(href)) throw new TypeError('Geçersiz eklenti dönüş adresi')
      seen.add(href)
      map.set(extId, href)
    }
    return map
  }

  static selectReturnTo(id, redirects) {
    if (!BrowserExtension.#validId(id)) throw new TypeError('Geçersiz eklenti kimliği')
    const registry = BrowserExtension.#parseRedirects(redirects)
    const selected = registry.get(id)
    if (!selected) throw new Error('İzinsiz eklenti kimliği')
    return selected
  }

  static #checkAuthUrl(rawUrl, redirectUri) {
    const fail = () => { throw new Error('Geçersiz giriş adresi') }
    if (typeof rawUrl !== 'string') fail()
    let url
    try { url = new URL(rawUrl) } catch { fail() }
    const params = url.searchParams
    if (url.username || url.password || url.hash ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))) ||
        !/\/realms\/[^/]+\/protocol\/openid-connect\/(auth|registrations)\/?$/.test(url.pathname) ||
        params.get('redirect_uri') !== redirectUri || params.get('response_type') !== 'code' ||
        params.get('code_challenge_method') !== 'S256' || !params.get('code_challenge') || !params.get('state')) {
      fail()
    }
    return url
  }

  static #checkCallbackUrl(rawUrl, redirectUri, expectedState) {
    const fail = () => { throw new Error('Geçersiz eklenti dönüşü') }
    if (typeof rawUrl !== 'string') fail()
    let url
    try { url = new URL(rawUrl) } catch { fail() }
    if (url.username || url.password || (url.search && url.hash) ||
        BrowserExtension.#baseHref(url) !== redirectUri) fail()
    const rawParams = url.hash ? url.hash.slice(1) : url.search.slice(1)
    const params = new URLSearchParams(rawParams)
    if (params.getAll('state').length !== 1 || params.get('state') !== expectedState) fail()
    const hasCode = params.has('code')
    const hasError = params.has('error')
    if (hasCode === hasError) fail()
    if (hasCode && (params.getAll('code').length !== 1 || !params.get('code'))) fail()
    if (hasError && (params.getAll('error').length !== 1 || !params.get('error'))) fail()
    return {href: url.href, hasCode}
  }

  [ATTACH](auth) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (this.#auth && this.#auth !== auth) throw new TypeError('Eklenti başka istemciye bağlı')
    this.#auth = auth
  }

  [CLEAR]({closed = false, abortActive = false} = {}) {
    if (abortActive || closed) {
      this.cancel()
      this.#results.clear()
      this.#activeRequest = null
    } else {
      for (const [key, entry] of this.#results) {
        if (!entry.pending) this.#results.delete(key)
      }
    }
    if (closed) {
      this.#closed = true
      this.#launchWebAuthFlow = undefined
      this.#openAuth = undefined
      this.#resume = undefined
    }
  }

  async [RUN_FLOW](createUrl) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (this.#flow) throw new Error('Başka işlem sürüyor')
    const flow = {done: false, state: undefined, resolve: undefined}
    const cancelled = new Promise(resolve => { flow.cancel = resolve })
    this.#flow = flow
    try {
      const authUrl = BrowserExtension.#checkAuthUrl(await createUrl(), this.#returnTo)
      if (this.#closed || flow.done) return false
      flow.state = authUrl.searchParams.get('state')
      const context = Object.freeze({extensionId: this.#id, redirectUri: this.#returnTo})
      let verified
      if (this.#launchWebAuthFlow) {
        const callbackUrl = await Promise.race([this.#launchWebAuthFlow(authUrl.href, context), cancelled])
        if (this.#closed || flow.done) return false
        verified = BrowserExtension.#checkCallbackUrl(callbackUrl, this.#returnTo, flow.state)
      } else {
        const wait = new Promise(resolve => { flow.resolve = resolve })
        await Promise.race([this.#openAuth(authUrl.href, context), cancelled])
        if (this.#closed) return false
        verified = await wait
        if (this.#closed || verified?.cancelled) return false
      }
      flow.done = true
      if (!verified.hasCode) return false
      await this.#resume(verified.href)
      return true
    } finally {
      flow.done = true
      if (this.#flow === flow) this.#flow = null
    }
  }

  static #sameInitiator(expected, actual) {
    if (expected === actual) return true
    if (!expected || !actual || expected.id !== actual.id) return false
    const keys = ['origin', 'url', 'frameId', 'documentId', 'contextId']
    const hasContext = keys.some(key => expected[key] !== undefined || actual[key] !== undefined) ||
      expected.tab?.id !== undefined || actual.tab?.id !== undefined
    if (!hasContext) return false
    for (const key of keys) {
      if (expected[key] !== actual[key]) return false
    }
    return expected.tab?.id === actual.tab?.id
  }

  isAllowedSender(sender) {
    if (!sender || typeof sender !== 'object') return false
    const senderId = sender.id
    return typeof senderId === 'string' && senderId === this.#id && this.#redirects.has(senderId)
  }

  assertSender(sender) {
    if (!this.isAllowedSender(sender)) throw new Error('İzinsiz eklenti kimliği')
  }

  #ensureReady(sender) {
    if (this.#closed) throw new Error('İstemci kapalı')
    this.assertSender(sender)
    if (!this.#auth) throw new Error('Eklenti istemciye bağlı değil')
  }

  #snapshot() {
    return Object.freeze({
      extensionId: this.#id,
      redirectUri: this.#returnTo,
      status: this.#auth.state.status,
      authenticated: this.#auth.state.authenticated,
      identity: this.#auth.identity,
    })
  }

  async signIn(sender, {deliver} = {}) {
    this.#ensureReady(sender)
    if (deliver !== undefined && typeof deliver !== 'function') {
      throw new TypeError('Geçersiz sonuç alıcısı')
    }
    await this.#auth[START_EXT]('login', sender)
    if (this.#closed) throw new Error('İstemci kapalı')
    const result = this.#snapshot()
    if (deliver) await deliver(result)
    return result
  }

  async register(sender, {deliver} = {}) {
    this.#ensureReady(sender)
    if (deliver !== undefined && typeof deliver !== 'function') {
      throw new TypeError('Geçersiz sonuç alıcısı')
    }
    await this.#auth[START_EXT]('register', sender)
    if (this.#closed) throw new Error('İstemci kapalı')
    const result = this.#snapshot()
    if (deliver) await deliver(result)
    return result
  }

  async beginSignIn(sender) {
    this.#ensureReady(sender)
    if (this.#flow || this.#activeRequest) throw new Error('Başka işlem sürüyor')
    const requestId = globalThis.crypto.randomUUID()
    this.#activeRequest = requestId
    const entry = {initiator: sender, pending: true, ticket: undefined, outcome: undefined}
    entry.outcome = this.signIn(sender).then(
      value => {
        entry.pending = false
        entry.ticket = this.#auth?.ticket()
        return {ok: true, value}
      },
      error => {
        entry.pending = false
        return {ok: false, error}
      },
    ).finally(() => {
      if (this.#activeRequest === requestId) this.#activeRequest = null
    })
    this.#results.set(requestId, entry)
    return Object.freeze({requestId})
  }

  async takeResult(requestId, sender) {
    this.#ensureReady(sender)
    if (typeof requestId !== 'string' || !requestId) {
      throw new Error('Sonuç yalnız isteği başlatana verilir')
    }
    const entry = this.#results.get(requestId)
    if (!entry || !BrowserExtension.#sameInitiator(entry.initiator, sender)) {
      throw new Error('Sonuç yalnız isteği başlatana verilir')
    }
    const settled = await entry.outcome
    if (this.#closed) throw new Error('İstemci kapalı')
    if (this.#results.get(requestId) !== entry) throw new Error('Oturum değişti')
    this.#results.delete(requestId)
    if (!settled.ok) throw settled.error
    if (settled.value.authenticated && !this.#auth.isCurrent(entry.ticket)) {
      throw new Error('Oturum değişti')
    }
    return settled.value
  }

  async complete(callbackUrl, sender) {
    this.#ensureReady(sender)
    const flow = this.#flow
    if (!flow || flow.done || !flow.resolve) {
      throw new Error('Bekleyen eklenti girişi yok')
    }
    const verified = BrowserExtension.#checkCallbackUrl(callbackUrl, this.#returnTo, flow.state)
    flow.done = true
    if (this.#flow === flow) this.#flow = null
    flow.resolve(verified)
    return Object.freeze({accepted: true})
  }

  cancel(sender) {
    if (sender !== undefined) this.assertSender(sender)
    const flow = this.#flow
    if (!flow || flow.done) return false
    flow.done = true
    if (this.#flow === flow) this.#flow = null
    flow.cancel()
    flow.resolve?.({cancelled: true})
    return true
  }

  async session(sender) {
    this.#ensureReady(sender)
    await this.#auth.start()
    return this.#snapshot()
  }

  async handleMessage(message, sender) {
    this.#ensureReady(sender)
    if (!message || typeof message !== 'object') throw new TypeError('Geçersiz eklenti isteği')
    const kind = message.type ?? message.action
    switch (kind) {
      case 'login': return this.signIn(sender)
      case 'register': return this.register(sender)
      case 'beginLogin': return this.beginSignIn(sender)
      case 'takeResult': return this.takeResult(message.requestId, sender)
      case 'callback': return this.complete(message.url, sender)
      case 'cancel': return Object.freeze({cancelled: this.cancel(sender)})
      case 'session': return this.session(sender)
      case 'logout':
        await this.#auth.logout()
        return this.#snapshot()
      default:
        throw new TypeError('Geçersiz eklenti isteği')
    }
  }
}

