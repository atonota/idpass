// OIDC Back-Channel Logout 1.0 for idpass. Keycloak issues and verifies the notices.
// This file is the only public entry. It keeps SingleAppLogout and re-exports the other parts:
//   logout-tokens.mjs   shared token helpers (internal)
//   logout-receiver.mjs LogoutReceiver closes matching application sessions
//   logout-relay.mjs    MemoryLogoutStore and LogoutRelay route notices to applications
//   logout-closure.mjs  KeycloakClosedAccountSessions and AccountClosureNotifier for closed accounts
import {isPlainObject, validateEndpoint, decodeJsonPart, encodeBase64Url, cleanClientId} from './logout-tokens.mjs'

export {LogoutReceiver} from './logout-receiver.mjs'
export {LogoutRelay, MemoryLogoutStore} from './logout-relay.mjs'
export {AccountClosureNotifier, KeycloakClosedAccountSessions} from './logout-closure.mjs'

function defaultAppStorage() {
  try { return globalThis.sessionStorage ?? null } catch { return null }
}

function issuerFromClient(client) {
  const base = typeof client?.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
  const realm = typeof client?.realm === 'string' ? client.realm.trim() : ''
  if (!base || !realm) return null
  try {
    return validateEndpoint(`${base}/realms/${encodeURIComponent(realm)}`, 'Geçersiz kimlik sağlayıcı adresi', true)
  } catch {
    return null
  }
}

// Closes only one application's local session without terminating the shared Keycloak SSO session.
// Enforces prompt=login on subsequent sign-in for that application and revokes its prior access tokens.
export class SingleAppLogout {
  static #MARKER_TTL_MS = 24 * 60 * 60 * 1000

  #issuer
  #clientId
  #returnTo
  #logoutTargets
  #navigate
  #storage
  #location
  #tabs
  #onLogout
  #now
  #client = null
  #auth = null
  #restoreClient = null
  #issued = new Map()
  #revoked = new Map()
  #generation = 0
  #reloginRequired = false
  #closed = false

  constructor({
    issuer,
    clientId,
    returnTo,
    logoutTargets = [],
    navigate,
    storage,
    location,
    tabs,
    onLogout,
    now = () => Date.now(),
  } = {}) {
    if (issuer !== undefined) {
      this.#issuer = validateEndpoint(issuer, 'Geçersiz kimlik sağlayıcı adresi', true)
    }
    if (clientId !== undefined) {
      this.#clientId = cleanClientId(clientId, 'Geçersiz istemci kimliği')
    }
    const home = validateEndpoint(returnTo, 'Geçersiz dönüş adresi', false)
    if (!Array.isArray(logoutTargets)) throw new TypeError('Geçersiz çıkış adresleri')
    const extraTargets = logoutTargets.map(target => validateEndpoint(target, 'Geçersiz dönüş adresi', false))
    this.#returnTo = home
    this.#logoutTargets = Object.freeze([...new Set([home, ...extraTargets])])

    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    if (storage !== undefined && storage !== null &&
        !['getItem', 'setItem', 'removeItem'].every(name => typeof storage?.[name] === 'function')) {
      throw new TypeError('Geçersiz saklama alanı')
    }
    if (location !== undefined && (typeof location !== 'object' || location === null)) {
      throw new TypeError('Geçersiz adres kaynağı')
    }
    if (tabs !== undefined && tabs !== false && typeof tabs !== 'function') {
      throw new TypeError('Geçersiz sekme kanalı')
    }
    if (onLogout !== undefined && typeof onLogout !== 'function') {
      throw new TypeError('Geçersiz çıkış dinleyicisi')
    }
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')

    this.#navigate = navigate
    this.#storage = storage === undefined ? defaultAppStorage() : storage
    this.#location = location
    this.#tabs = tabs ?? (typeof Window === 'function' && globalThis instanceof Window &&
      typeof globalThis.BroadcastChannel === 'function' ? name => new globalThis.BroadcastChannel(name) : false)
    this.#onLogout = onLogout
    this.#now = now
  }

  static forClient(realmConfig, clientId, {
    authServerUrl = 'http://localhost:8080',
    returnTo,
    logoutTargets,
    ...options
  } = {}) {
    if (!isPlainObject(realmConfig) || typeof realmConfig.realm !== 'string' || realmConfig.realm.trim() === '') {
      throw new TypeError('Geçersiz kimlik alanı yapılandırması')
    }
    const targetId = cleanClientId(clientId, 'Geçersiz istemci kimliği')
    const client = Array.isArray(realmConfig.clients)
      ? realmConfig.clients.find(entry => entry?.clientId === targetId)
      : undefined
    if (!client || client.enabled === false) {
      throw new TypeError('İstemci kimlik alanında kayıtlı değil')
    }
    const home = returnTo ?? (Array.isArray(client.redirectUris) ? client.redirectUris[0] : undefined)
    const rawPostLogout = client.attributes?.['post.logout.redirect.uris']
    const resolvedTargets = logoutTargets ?? (typeof rawPostLogout === 'string' && rawPostLogout.trim() !== ''
      ? rawPostLogout.split('##').map(item => item.trim()).filter(item => item && item !== home)
      : [])
    const base = typeof authServerUrl === 'string' ? authServerUrl.replace(/\/+$/, '') : ''
    const issuer = `${base}/realms/${encodeURIComponent(realmConfig.realm)}`
    return new SingleAppLogout({
      ...options,
      issuer,
      clientId: targetId,
      returnTo: home,
      logoutTargets: resolvedTargets,
    })
  }

  get issuer() { return this.#resolvedIssuer() }
  get clientId() { return this.#resolvedClientId() }
  get returnTo() { return this.#returnTo }
  get logoutTargets() { return this.#logoutTargets }
  get reloginRequired() { return this.#reloginRequired || Boolean(this.#readMarker()?.relogin) }

  #resolvedIssuer() {
    return this.#issuer ?? issuerFromClient(this.#client)
  }

  #resolvedClientId() {
    if (this.#clientId !== undefined) return this.#clientId
    return typeof this.#client?.clientId === 'string' && this.#client.clientId.trim() !== ''
      ? this.#client.clientId.trim()
      : null
  }

  #storageKey() {
    const issuer = this.#resolvedIssuer()
    const clientId = this.#resolvedClientId()
    if (!issuer || !clientId) return null
    return `idpass:single-logout:${JSON.stringify([issuer, clientId, this.#returnTo])}`
  }

  #readMarker() {
    const key = this.#storageKey()
    if (!key || !this.#storage) return null
    try {
      const raw = this.#storage.getItem(key)
      if (!raw) return null
      const parsed = JSON.parse(raw)
      const now = this.#now()
      if (!isPlainObject(parsed) || parsed.relogin !== true ||
          !Number.isFinite(parsed.at) || parsed.at > now + 60_000 ||
          now - parsed.at > SingleAppLogout.#MARKER_TTL_MS) {
        this.#storage.removeItem(key)
        return null
      }
      return {relogin: true, pending: parsed.pending === true, at: parsed.at}
    } catch {
      return null
    }
  }

  #writeMarker(pending) {
    const key = this.#storageKey()
    if (!key || !this.#storage) return
    try {
      this.#storage.setItem(key, JSON.stringify({
        relogin: true,
        pending: Boolean(pending),
        at: this.#now(),
      }))
    } catch {}
  }

  #clearMarker() {
    const key = this.#storageKey()
    if (!key || !this.#storage) return
    try { this.#storage.removeItem(key) } catch {}
  }

  #isLoginReturn() {
    const href = (this.#location ?? globalThis.location)?.href
    if (typeof href !== 'string' || !href) return false
    try {
      const url = new URL(href)
      const target = new URL(this.#returnTo)
      if (url.origin !== target.origin || url.pathname !== target.pathname) return false
      return [url.searchParams, new URLSearchParams(url.hash.slice(1))]
        .some(params => Boolean(params.get('state') && params.get('code')))
    } catch {
      return false
    }
  }

  #resolveLogoutTarget(requested) {
    if (typeof requested !== 'string') return this.#returnTo
    try {
      const href = validateEndpoint(requested, 'Geçersiz dönüş adresi', false)
      return this.#logoutTargets.includes(href) ? href : this.#returnTo
    } catch {
      return this.#returnTo
    }
  }

  #pruneRevoked() {
    const now = this.#now()
    for (const [digest, expiresAt] of this.#revoked) {
      if (expiresAt <= now) this.#revoked.delete(digest)
    }
    for (const [digest, expiresAt] of this.#issued) {
      if (expiresAt <= now) this.#issued.delete(digest)
    }
  }

  async #digestOf(kind, value) {
    const bytes = new TextEncoder().encode(`${kind}\0${value}`)
    const hash = await globalThis.crypto.subtle.digest('SHA-256', bytes)
    return encodeBase64Url(new Uint8Array(hash))
  }

  async #collectTokenDigests(targetMap, rawToken, parsedClaims) {
    this.#pruneRevoked()
    const now = this.#now()
    const expSeconds = parsedClaims?.exp
    const until = Number.isFinite(expSeconds) && expSeconds * 1000 > now
      ? expSeconds * 1000 + 60_000
      : now + 3_600_000
    if (typeof rawToken === 'string' && rawToken !== '') {
      targetMap.set(await this.#digestOf('tok', rawToken), until)
      const parts = rawToken.split('.')
      if (parts.length === 3) {
        try {
          const payload = decodeJsonPart(parts[1])
          if (typeof payload.jti === 'string' && payload.jti !== '') {
            targetMap.set(await this.#digestOf('jti', payload.jti), until)
          }
        } catch {}
      }
    }
    if (typeof parsedClaims?.jti === 'string' && parsedClaims.jti !== '') {
      targetMap.set(await this.#digestOf('jti', parsedClaims.jti), until)
    }
  }

  async #trackClientTokens(client) {
    if (!client || typeof client !== 'object') return
    await this.#collectTokenDigests(this.#issued, client.token, client.tokenParsed)
    await this.#collectTokenDigests(this.#issued, client.idToken, client.idTokenParsed)
    await this.#collectTokenDigests(this.#issued, client.refreshToken, client.refreshTokenParsed)
  }

  async #revokeClientTokens(client) {
    this.#pruneRevoked()
    for (const [digest, until] of this.#issued) {
      this.#revoked.set(digest, until)
    }
    this.#issued.clear()
    if (!client || typeof client !== 'object') return
    await this.#collectTokenDigests(this.#revoked, client.token, client.tokenParsed)
    await this.#collectTokenDigests(this.#revoked, client.idToken, client.idTokenParsed)
    await this.#collectTokenDigests(this.#revoked, client.refreshToken, client.refreshTokenParsed)
  }

  #wipeClientTokens(client, {silent = false} = {}) {
    if (!client || typeof client !== 'object') return
    if (!silent) {
      try { client.clearToken?.() } catch {}
    }
    for (const [field, empty] of [
      ['authenticated', false],
      ['token', undefined],
      ['idToken', undefined],
      ['refreshToken', undefined],
      ['tokenParsed', undefined],
      ['idTokenParsed', undefined],
      ['refreshTokenParsed', undefined],
      ['sessionId', undefined],
    ]) {
      try {
        if (client[field] !== empty) client[field] = empty
      } catch {}
    }
  }

  async #announceTabs(issuer, clientId, organization) {
    if (!this.#tabs) return
    const channelName = `idpass:${issuer}#${clientId}`
    const message = organization !== null
      ? {type: 'idpass:state', status: 'guest', organization}
      : {type: 'idpass:state', status: 'guest'}
    let sender
    let probe
    try {
      sender = this.#tabs(channelName)
      probe = this.#tabs(channelName)
      const delivered = new Promise(resolve => {
        const timer = setTimeout(resolve, 25)
        timer.unref?.()
        const done = () => {
          clearTimeout(timer)
          resolve()
        }
        if (probe && typeof probe === 'object') {
          probe.onmessage = done
        } else {
          done()
        }
      })
      sender.postMessage(message)
      await delivered
    } catch {
    } finally {
      if (probe && typeof probe === 'object') probe.onmessage = null
      try { probe?.close?.() } catch {}
      try { sender?.close?.() } catch {}
    }
  }

  bind(client, auth) {
    if (this.#closed) throw new Error('Çıkış denetleyicisi kapalı')
    if (!client || typeof client !== 'object') throw new TypeError('Geçersiz kimlik bağdaştırıcısı')
    if (auth !== undefined && (!auth || typeof auth.start !== 'function' || typeof auth.receive !== 'function')) {
      throw new TypeError('Geçersiz kimlik istemcisi')
    }
    const clientIssuer = issuerFromClient(client)
    if (this.#issuer !== undefined && clientIssuer !== null && clientIssuer !== this.#issuer) {
      throw new Error('Sağlayıcı adresi eşleşmedi')
    }
    const adapterClientId = typeof client.clientId === 'string' && client.clientId.trim() !== ''
      ? client.clientId.trim()
      : null
    if (this.#clientId !== undefined && adapterClientId !== null && adapterClientId !== this.#clientId) {
      throw new Error('İstemci kimliği eşleşmedi')
    }

    this.#restoreClient?.()
    this.#client = client
    this.#auth = auth ?? null
    if (this.#readMarker()?.relogin) this.#reloginRequired = true
    else if (client.authenticated) {
      this.#trackClientTokens(client).catch(() => {})
    }

    const saved = new Map()
    for (const method of ['init', 'login', 'updateToken']) {
      saved.set(method, {
        own: Object.hasOwn(client, method),
        descriptor: Object.getOwnPropertyDescriptor(client, method),
        fn: typeof client[method] === 'function' ? client[method].bind(client) : null,
      })
    }

    const origInit = saved.get('init').fn
    const origLogin = saved.get('login').fn
    const origUpdateToken = saved.get('updateToken').fn

    client.init = async (options = {}) => {
      const marker = this.#readMarker()
      const mustRelogin = this.#reloginRequired || Boolean(marker?.relogin)
      if (!mustRelogin) {
        const initialized = origInit ? await origInit(options) : false
        if (client.authenticated) await this.#trackClientTokens(client)
        return initialized
      }
      this.#reloginRequired = true
      const cleanOptions = {...options}
      delete cleanOptions.onLoad
      delete cleanOptions.silentCheckSsoRedirectUri
      const allowCallback = marker?.pending === true && this.#isLoginReturn()
      const result = origInit ? await origInit(cleanOptions) : false
      if (allowCallback && client.authenticated === true) {
        this.#reloginRequired = false
        this.#clearMarker()
        await this.#trackClientTokens(client)
        return result
      }
      this.#writeMarker(false)
      this.#wipeClientTokens(client, {silent: true})
      return false
    }

    client.login = async (options = {}) => {
      const marker = this.#readMarker()
      const mustRelogin = this.#reloginRequired || Boolean(marker?.relogin)
      const nextOptions = mustRelogin ? {...options, prompt: 'login'} : options
      if (mustRelogin) {
        this.#reloginRequired = true
        this.#writeMarker(true)
      }
      if (!origLogin) return undefined
      const generation = this.#generation
      try {
        const result = await origLogin(nextOptions)
        if (generation !== this.#generation) {
          await this.#revokeClientTokens(client)
          this.#wipeClientTokens(client, {silent: true})
          throw new Error('Oturum kapatıldı')
        }
        if (client.authenticated === true) {
          this.#reloginRequired = false
          this.#clearMarker()
          await this.#trackClientTokens(client)
        } else if (mustRelogin) {
          this.#writeMarker(false)
        }
        return result
      } catch (error) {
        if (mustRelogin) this.#writeMarker(false)
        throw error
      }
    }

    client.updateToken = async minValidity => {
      if (this.#reloginRequired || this.#readMarker()?.relogin) {
        this.#wipeClientTokens(client, {silent: true})
        throw new Error('invalid_grant')
      }
      if (!origUpdateToken) return false
      const generation = this.#generation
      const result = await origUpdateToken(minValidity)
      if (generation !== this.#generation || this.#reloginRequired) {
        await this.#revokeClientTokens(client)
        this.#wipeClientTokens(client, {silent: true})
        throw new Error('invalid_grant')
      }
      if (client.authenticated) await this.#trackClientTokens(client)
      return result
    }

    this.#restoreClient = () => {
      for (const [method, entry] of saved) {
        if (entry.own && entry.descriptor) {
          Object.defineProperty(client, method, entry.descriptor)
        } else {
          delete client[method]
        }
      }
      this.#restoreClient = null
    }
    return this
  }

  async isTokenRevoked(token) {
    if (typeof token !== 'string' || token.trim() === '') return true
    this.#pruneRevoked()
    if (this.#revoked.has(await this.#digestOf('tok', token))) return true
    const parts = token.split('.')
    if (parts.length === 3) {
      try {
        const payload = decodeJsonPart(parts[1])
        if (typeof payload.jti === 'string' && payload.jti !== '' &&
            this.#revoked.has(await this.#digestOf('jti', payload.jti))) {
          return true
        }
      } catch {}
    }
    return false
  }

  async authorizeToken(token, verifySignature) {
    if (this.#closed) throw new Error('Çıkış denetleyicisi kapalı')
    if (typeof verifySignature !== 'function') {
      throw new TypeError('Geçersiz belirteç doğrulayıcı')
    }
    if (typeof token !== 'string' || token.trim() === '' || await this.isTokenRevoked(token)) {
      throw new Error('Oturum kapatıldı')
    }
    let verified
    try {
      verified = await verifySignature(token)
    } catch {
      throw new Error('Geçersiz erişim belirteci')
    }
    const payload = isPlainObject(verified?.payload) ? verified.payload : verified
    const expectedIssuer = this.#resolvedIssuer()
    const expectedClientId = this.#resolvedClientId()
    if (!isPlainObject(payload) || !expectedIssuer || !expectedClientId ||
        payload.iss !== expectedIssuer || payload.azp !== expectedClientId ||
        (payload.typ !== undefined && payload.typ !== 'Bearer') ||
        typeof payload.sub !== 'string' || payload.sub === '') {
      throw new Error('Geçersiz erişim belirteci')
    }
    const nowSeconds = Math.floor(this.#now() / 1000)
    if (!Number.isFinite(payload.exp) || payload.exp <= nowSeconds) {
      throw new Error('Geçersiz erişim belirteci')
    }
    if (typeof payload.jti === 'string' && payload.jti !== '' &&
        this.#revoked.has(await this.#digestOf('jti', payload.jti))) {
      throw new Error('Oturum kapatıldı')
    }
    if (this.#reloginRequired || this.#readMarker()?.relogin) {
      throw new Error('Oturum kapatıldı')
    }
    return Object.freeze({
      issuer: expectedIssuer,
      clientId: expectedClientId,
      subject: payload.sub,
    })
  }

  async logout(requested) {
    if (this.#closed) throw new Error('Çıkış denetleyicisi kapalı')
    const redirectUri = this.#resolveLogoutTarget(requested)
    this.#generation++
    this.#reloginRequired = true

    const client = this.#client
    const auth = this.#auth
    const issuer = this.#resolvedIssuer()
    const clientId = this.#resolvedClientId()
    const identity = auth?.identity
    const subject = identity?.subject ??
      (typeof client?.tokenParsed?.sub === 'string' && client.tokenParsed.sub ? client.tokenParsed.sub : undefined) ??
      (typeof client?.idTokenParsed?.sub === 'string' && client.idTokenParsed.sub ? client.idTokenParsed.sub : undefined)
    const session = (typeof client?.tokenParsed?.sid === 'string' && client.tokenParsed.sid ? client.tokenParsed.sid : undefined) ??
      (typeof client?.idTokenParsed?.sid === 'string' && client.idTokenParsed.sid ? client.idTokenParsed.sid : undefined) ??
      (typeof client?.tokenParsed?.session_state === 'string' && client.tokenParsed.session_state ? client.tokenParsed.session_state : undefined) ??
      (typeof client?.sessionId === 'string' && client.sessionId ? client.sessionId : undefined)
    const rawTenant = identity?.organization ?? client?.tokenParsed?.idp_tenant ?? client?.idTokenParsed?.idp_tenant
    const organization = typeof rawTenant === 'string' && rawTenant.trim() && rawTenant.trim() !== 'default'
      ? rawTenant.trim()
      : null

    const hadSession = Boolean(
      auth?.state?.authenticated ||
      identity ||
      client?.authenticated ||
      client?.token ||
      client?.idToken ||
      client?.refreshToken
    )

    if (issuer && clientId) this.#writeMarker(false)
    await this.#revokeClientTokens(client)

    let notifiedAuth = false
    if (auth && typeof auth.receive === 'function' && issuer && subject) {
      notifiedAuth = auth.receive({
        type: 'session-ended',
        issuer,
        subject,
        ...(session ? {session} : {}),
      }) === true
    }
    if (client) {
      this.#wipeClientTokens(client, {silent: notifiedAuth})
    }
    if (hadSession && issuer && clientId) {
      await this.#announceTabs(issuer, clientId, organization)
    }
    if (this.#onLogout) {
      await this.#onLogout(Object.freeze({
        issuer: issuer ?? null,
        clientId: clientId ?? null,
        redirectUri,
      }))
    }
    if (this.#navigate) {
      await this.#navigate(redirectUri)
    }
    return Object.freeze({
      status: 'guest',
      authenticated: false,
      reason: 'signed-out',
      relogin: true,
      redirectUri,
    })
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#restoreClient?.()
    this.#client = null
    this.#auth = null
    this.#issued.clear()
    this.#revoked.clear()
  }
}
