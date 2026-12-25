// Keeps sign-in working for registered applications while the management panel is down.
// The panel decides which application of which organization may sign in. Its last verified
// answer is cached for a short, bounded time. Keycloak still checks every session, also
// during the outage. A removed application is remembered, so an old setting or a lagging
// panel copy cannot bring the permission back. The cache keeps no tokens, codes or secrets.
import {PersistentSettingsStore} from './control-outage-store.mjs'
export {PersistentSettingsStore}

const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const TOKEN = /^[\x21-\x7e]{1,16384}$/

export class PanelUnavailable extends Error {}
export class KeycloakUnavailable extends Error {}

function checkedBase(url, label) {
  const base = new URL(url)
  if (base.username || base.password || base.search || base.hash ||
      !(base.protocol === 'https:' || (base.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(base.hostname)))) {
    throw new TypeError('Geçersiz ' + label + ' adresi')
  }
  return base.href.replace(/\/+$/, '')
}

function checkedTimeout(timeout) {
  if (!Number.isFinite(timeout) || timeout <= 0) throw new TypeError('Geçersiz bekleme süresi')
  return timeout
}

// Reads one application setting from the management panel API with a service token.
// Explicit refusals must not be handled as transient network outages.
export class HttpControlPanel {
  #base
  #token
  #fetch
  #timeout

  constructor({url, token, fetch = globalThis.fetch, timeout = 3000}) {
    if (typeof token !== 'function' || typeof fetch !== 'function') throw new TypeError('Eksik panel bağlantısı')
    this.#base = checkedBase(url, 'panel')
    this.#token = token
    this.#fetch = fetch
    this.#timeout = checkedTimeout(timeout)
  }

  async application({organization, clientId}) {
    const url = this.#base + '/api/organizations/' + encodeURIComponent(organization) +
      '/applications/' + encodeURIComponent(clientId)
    let response, body
    try {
      response = await this.#fetch(url, {
        redirect: 'error',
        headers: {authorization: 'Bearer ' + await this.#token(), accept: 'application/json'},
        signal: AbortSignal.timeout(this.#timeout),
      })
      if (response.status === 404 || response.status === 410) return {status: 'removed'}
      if (response.status === 401 || response.status === 403) return {status: 'refused'}
      if (!response.ok) throw new Error()
      body = await response.json()
    } catch {
      throw new PanelUnavailable('Yönetim paneline ulaşılamadı')
    }
    // The answer must name the same organization and application that were asked for.
    if (!body || typeof body !== 'object' || body.organization !== organization || body.clientId !== clientId ||
        !Number.isSafeInteger(body.version) || body.version < 1 || typeof body.enabled !== 'boolean') {
      throw new PanelUnavailable('Yönetim paneli geçersiz yanıt verdi')
    }
    if (!body.enabled) return {status: 'removed', version: body.version}
    const cacheSeconds = Number.isInteger(body.cacheSeconds) && body.cacheSeconds > 0 ? body.cacheSeconds : undefined
    return {status: 'active', version: body.version, cacheSeconds}
  }
}

// Asks Keycloak to check an access token through the token introspection endpoint.
// clientAuth gives the Authorization header of a confidential client. Its value is never stored here.
export class KeycloakIntrospection {
  #base
  #realm
  #clientAuth
  #fetch
  #timeout

  constructor({url, realm, clientAuth, fetch = globalThis.fetch, timeout = 3000}) {
    if (typeof realm !== 'string' || !NAME.test(realm)) throw new TypeError('Geçersiz kimlik alanı')
    if (typeof clientAuth !== 'function' || typeof fetch !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    this.#base = checkedBase(url, 'Keycloak')
    this.#realm = realm
    this.#clientAuth = clientAuth
    this.#fetch = fetch
    this.#timeout = checkedTimeout(timeout)
  }

  get issuer() { return this.#base + '/realms/' + encodeURIComponent(this.#realm) }

  async inspect(accessToken) {
    try {
      const response = await this.#fetch(this.issuer + '/protocol/openid-connect/token/introspect', {
        method: 'POST',
        redirect: 'error',
        headers: {
          authorization: await this.#clientAuth(),
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
        },
        body: new URLSearchParams({token: accessToken}).toString(),
        signal: AbortSignal.timeout(this.#timeout),
      })
      if (!response.ok) throw new Error()
      return await response.json()
    } catch {
      throw new KeycloakUnavailable('Keycloak oturumu doğrulayamadı')
    }
  }
}

// Shared stores must compare the revision and write atomically, incrementing the
// revision even on a same-version change. Null means insert only if absent.
// Never evict a removal or refusal when an active grant's cache lifetime ends.
export class MemorySettingsStore {
  #items = new Map()
  async get(key) { return structuredClone(this.#items.get(key)) }
  async compareAndSet(key, expectedRevision, value) {
    const revision = this.#items.get(key)?.revision ?? null
    if (revision !== expectedRevision) return false
    this.#items.set(key, {...structuredClone(value), revision: (revision ?? 0) + 1})
    return true
  }
}

function savedEntry(value) {
  if (value == null) return null
  if (!Number.isSafeInteger(value.revision) || value.revision < 1 ||
      !Number.isSafeInteger(value.version) || value.version < 0 ||
      !(value.removed === true || value.refused === true ||
        (value.removed === false && value.version > 0 && Number.isFinite(value.expiresAt)))) {
    throw new TypeError('Geçersiz ayar kaydı')
  }
  return value
}

function cachedGrant(saved, now) {
  if (saved?.removed) return deny('application-removed')
  if (saved?.refused) return deny('control-refused')
  if (!saved || !Number.isFinite(now) || saved.expiresAt <= now) return deny('control-unavailable')
  return {ok: true, source: 'cache'}
}

// Keycloak 26 sends organizations as a list of aliases or as an object keyed by alias.
function organizationsOf(claim) {
  if (Array.isArray(claim)) return claim.filter(item => typeof item === 'string')
  if (claim && typeof claim === 'object') return Object.keys(claim)
  return []
}

const deny = reason => Object.freeze({ok: false, reason})

export class ControlOutageLogin {
  #panel
  #keycloak
  #store
  #ownedStore = null
  #now
  #maxAge
  #audience
  #pending = new Map()

  // maxAge: the longest time in milliseconds a verified panel answer may be used.
  constructor({panel, keycloak, audience, store, storePath, now = () => Date.now(), maxAge = 15 * 60_000}) {
    if (typeof panel?.application !== 'function') throw new TypeError('Eksik panel bağlantısı')
    if (typeof keycloak?.inspect !== 'function' || typeof keycloak?.issuer !== 'string') throw new TypeError('Eksik Keycloak bağlantısı')
    if (typeof audience !== 'string' || !audience.trim()) throw new TypeError('Eksik hizmet kimliği')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    if (!Number.isFinite(maxAge) || maxAge <= 0) throw new TypeError('Geçersiz önbellek süresi')
    if (store !== undefined && storePath !== undefined) throw new TypeError('Geçersiz saklama alanı')
    const owned = storePath !== undefined ? new PersistentSettingsStore(storePath) : null
    const backing = owned ?? (store === undefined ? new MemorySettingsStore() : store)
    if (!['get', 'compareAndSet'].every(key => typeof backing?.[key] === 'function')) throw new TypeError('Geçersiz saklama alanı')
    this.#panel = panel
    this.#keycloak = keycloak
    this.#store = backing
    this.#ownedStore = owned
    this.#now = now
    this.#maxAge = maxAge
    this.#audience = audience
  }

  close() {
    this.#ownedStore?.close()
    this.#ownedStore = null
  }

  [Symbol.dispose]() {
    this.close()
  }

  async login({organization, clientId, accessToken} = {}) {
    if (typeof organization !== 'string' || !NAME.test(organization) ||
        typeof clientId !== 'string' || !NAME.test(clientId)) return deny('invalid-request')
    if (typeof accessToken !== 'string' || !TOKEN.test(accessToken)) return deny('session-invalid')

    let settings
    try {
      settings = await this.#settings(organization, clientId)
    } catch {
      return deny('control-unavailable')
    }
    if (!settings.ok) return deny(settings.reason)

    let claims
    try {
      claims = await this.#keycloak.inspect(accessToken)
    } catch {
      return deny('keycloak-unavailable')
    }
    // Another instance may have revoked access while Keycloak was checking the token.
    let latest
    try {
      latest = savedEntry(await this.#store.get(organization + '\n' + clientId))
    } catch {
      return deny('control-unavailable')
    }
    const now = this.#now()
    const grant = cachedGrant(latest, now)
    if (!grant.ok) return grant
    if (!claims || typeof claims !== 'object' || claims.active !== true || claims.iss !== this.#keycloak.issuer ||
        typeof claims.sub !== 'string' || !claims.sub || !Number.isFinite(claims.exp) || claims.exp * 1000 <= now ||
        !Number.isFinite(now) || claims.typ !== 'Bearer') {
      return deny('session-invalid')
    }
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (!audiences.every(value => typeof value === 'string' && value) || !audiences.includes(this.#audience) ||
        (claims.azp === undefined && claims.client_id === undefined) ||
        (claims.azp !== undefined && claims.azp !== clientId) ||
        (claims.client_id !== undefined && claims.client_id !== clientId)) return deny('application-mismatch')
    if (!organizationsOf(claims.organization).includes(organization)) return deny('organization-mismatch')
    return Object.freeze({ok: true, subject: claims.sub, organization, clientId, source: settings.source})
  }

  // Sign-ins that arrive together share one panel request and one store update.
  #settings(organization, clientId) {
    const key = organization + '\n' + clientId
    let work = this.#pending.get(key)
    if (!work) {
      work = this.#refresh(key, organization, clientId).finally(() => this.#pending.delete(key))
      this.#pending.set(key, work)
    }
    return work
  }

  async #refresh(key, organization, clientId) {
    let saved = savedEntry(await this.#store.get(key))
    let answer
    try {
      answer = await this.#panel.application({organization, clientId})
    } catch (error) {
      if (!(error instanceof PanelUnavailable)) throw error
      return cachedGrant(savedEntry(await this.#store.get(key)), this.#now())
    }

    const now = this.#now()
    for (let attempt = 0; attempt < 4; attempt++) {
      const version = saved?.version ?? 0
      let next
      if (answer?.status === 'removed') {
        if (answer.version !== undefined && (!Number.isSafeInteger(answer.version) || answer.version < version)) {
          return deny('application-removed')
        }
        next = {removed: true, version: answer.version ?? version}
      } else if (answer?.status === 'refused') {
        if (saved?.removed || saved?.refused) return deny('control-refused')
        next = {refused: true, version}
      } else if (answer?.status === 'active' && Number.isSafeInteger(answer.version) && answer.version > 0) {
        if (answer.version < version || (saved?.removed && answer.version === version) ||
            (attempt > 0 && (saved?.removed || saved?.refused))) return cachedGrant(saved, this.#now())
        const limit = answer.cacheSeconds ? answer.cacheSeconds * 1000 : Infinity
        next = {removed: false, version: answer.version, expiresAt: now + Math.min(this.#maxAge, limit)}
      } else {
        return deny('control-unavailable')
      }
      const written = await this.#store.compareAndSet(key, saved?.revision ?? null, next)
      if (written === true) {
        if (next.removed) return deny('application-removed')
        if (next.refused) return deny('control-refused')
        return {ok: true, source: 'panel'}
      }
      if (written !== false) return deny('control-unavailable')
      saved = savedEntry(await this.#store.get(key))
    }
    return deny('control-unavailable')
  }
}
