// Server side: verifies the administrator, applies changes to Keycloak and serves the HTTP endpoint.
import {ADMIN_ROLE, ALIAS, CONTROL, IDENTIFIER, SAFE_PROVIDER_CONFIG_RULES, SAFE_PROVIDER_TOP_RULES, SAFE_REALM_RULES, SECRET_PROVIDER_CONFIG_KEYS, WRITABLE_REALM_RULES, isPlainObject, parseSecretValue, realmIssuer, realmNameFromIssuer, validActor} from './config-audit-rules.mjs'
import {ConfigChangeSummary, MemoryConfigChangeLog} from './config-audit-summary.mjs'
import {SecondFactorPolicy} from './second-factor.mjs'

export function makeFormatter(timeZone) {
  return new Intl.DateTimeFormat('tr-TR', {
    day: 'numeric', month: 'long', year: 'numeric', weekday: 'long',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone,
  })
}

export function formatInstant(ms, formatter) {
  if (!Number.isFinite(ms)) throw new TypeError('Geçersiz saat')
  const date = new Date(ms)
  if (!Number.isFinite(date.getTime())) throw new TypeError('Geçersiz saat')
  const parts = Object.fromEntries(formatter.formatToParts(date).map(part => [part.type, part.value]))
  return {
    time: date.toISOString(),
    when: `${parts.day} ${parts.month} ${parts.year} ${parts.weekday} ${parts.hour}:${parts.minute}`,
  }
}

export function parseRealmPatch(body) {
  if (!isPlainObject(body)) throw new TypeError('Geçersiz kimlik alanı ayarı')
  const patch = {}
  for (const [key, value] of Object.entries(body)) {
    const rule = WRITABLE_REALM_RULES.get(key)
    if (!rule) throw new TypeError('Bu ayar değiştirilemez: ' + key)
    patch[key] = rule.parse(value)
  }
  if (Object.keys(patch).length === 0) throw new TypeError('Değişiklik yok')
  return patch
}

export function parseProviderPatch(body) {
  if (!isPlainObject(body)) throw new TypeError('Geçersiz sağlayıcı ayarı')
  const changes = {}
  const config = {}
  const assignConfig = (key, value) => {
    if (SECRET_PROVIDER_CONFIG_KEYS.has(key)) {
      config[key] = parseSecretValue(value)
      return
    }
    const rule = SAFE_PROVIDER_CONFIG_RULES.get(key)
    if (!rule) throw new TypeError('Bu ayar değiştirilemez: ' + key)
    config[key] = rule.parse(value)
  }
  for (const [key, value] of Object.entries(body)) {
    if (key === 'config') {
      if (!isPlainObject(value)) throw new TypeError('Geçersiz sağlayıcı ayarı')
      for (const [cfgKey, cfgVal] of Object.entries(value)) assignConfig(cfgKey, cfgVal)
    } else if (SAFE_PROVIDER_TOP_RULES.has(key)) {
      changes[key] = SAFE_PROVIDER_TOP_RULES.get(key).parse(value)
    } else if (SECRET_PROVIDER_CONFIG_KEYS.has(key) || SAFE_PROVIDER_CONFIG_RULES.has(key)) {
      assignConfig(key, value)
    } else {
      throw new TypeError('Bu ayar değiştirilemez: ' + key)
    }
  }
  if (Object.keys(changes).length === 0 && Object.keys(config).length === 0) {
    throw new TypeError('Değişiklik yok')
  }
  return {changes, config}
}

export function safeRealmView(realm) {
  const view = {realm: realm.realm}
  for (const [key, rule] of SAFE_REALM_RULES) {
    if (Object.hasOwn(realm, key)) {
      const safe = rule.safe(realm[key])
      if (safe !== undefined) view[key] = safe
    }
  }
  return Object.freeze(view)
}

export function safeProviderView(provider) {
  const view = {
    alias: provider.alias,
    providerId: provider.providerId,
    enabled: provider.enabled === true,
    hideOnLogin: provider.hideOnLogin === true,
  }
  if (typeof provider.displayName === 'string' && !CONTROL.test(provider.displayName)) {
    view.displayName = provider.displayName
  }
  const safeConfig = {}
  const rawConfig = isPlainObject(provider.config) ? provider.config : {}
  for (const [key, rule] of SAFE_PROVIDER_CONFIG_RULES) {
    if (Object.hasOwn(rawConfig, key)) {
      const safe = rule.safe(rawConfig[key])
      if (safe !== undefined) safeConfig[key] = safe
    }
  }
  view.config = Object.freeze(safeConfig)
  return Object.freeze(view)
}

// Records a verified provider change into an audit store (also used by OrganizationConnections).
export async function recordProviderConfigChange({
  store,
  actor,
  realm,
  alias,
  organization,
  before,
  after,
  id,
  now = Date.now,
  timeZone = 'Europe/Istanbul',
}) {
  if (typeof store?.append !== 'function') throw new TypeError('Eksik değişiklik kaydı deposu')
  const changes = ConfigChangeSummary.forProvider(before, after)
  if (changes.length === 0) return null
  const verifiedActor = validActor(actor)
  const targetRealm = realm ?? realmNameFromIssuer(verifiedActor.issuer)
  const {time, when} = formatInstant(typeof now === 'function' ? now() : now, makeFormatter(timeZone))
  const entryId = id ?? `cfg-${globalThis.crypto.randomUUID()}`
  return store.append({
    id: entryId,
    time,
    when,
    actor: verifiedActor,
    target: {
      kind: 'identity-provider',
      realm: targetRealm,
      alias,
      ...(organization !== undefined ? {organization} : {}),
    },
    changes,
  })
}

// Server-side configuration manager: authenticates the administrator via Keycloak ({issuer, subject}),
// checks role and application authorization separately, applies changes to Keycloak, and records
// safe before/after summaries in the audit store.
export class IdentityConfigManager {
  #keycloak
  #store
  #role
  #authorize
  #now
  #format
  #issuer
  #realm
  #counter = 0
  #idPrefix
  #customPrefix
  #queue = Promise.resolve()

  constructor({
    keycloak,
    store = new MemoryConfigChangeLog(),
    role = ADMIN_ROLE,
    authorize,
    now = Date.now,
    timeZone = 'Europe/Istanbul',
    idPrefix,
  } = {}) {
    for (const method of ['accountOf', 'signInMethods', 'realmRoles', 'user', 'realm', 'updateRealm', 'identityProvider', 'updateIdentityProvider']) {
      if (typeof keycloak?.[method] !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    }
    this.#issuer = realmIssuer(keycloak?.issuer)
    this.#realm = realmNameFromIssuer(this.#issuer)
    if (typeof store?.append !== 'function' || typeof store?.list !== 'function') {
      throw new TypeError('Eksik değişiklik kaydı deposu')
    }
    if (typeof role !== 'string' || !role) throw new TypeError('Geçersiz yönetici rolü')
    if (authorize !== undefined && typeof authorize !== 'function') {
      throw new TypeError('Geçersiz uygulama yetki denetimi')
    }
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    if (idPrefix !== undefined && (typeof idPrefix !== 'string' || !IDENTIFIER.test(idPrefix))) {
      throw new TypeError('Geçersiz kayıt öneki')
    }
    this.#keycloak = keycloak
    this.#store = store
    this.#role = role
    this.#authorize = authorize
    this.#now = now
    this.#format = makeFormatter(timeZone)
    this.#customPrefix = idPrefix !== undefined
    this.#idPrefix = idPrefix ?? 'cfg'
  }

  get issuer() { return this.#issuer }
  get realm() { return this.#realm }

  #nextId() {
    if (!this.#customPrefix) return `${this.#idPrefix}-${globalThis.crypto.randomUUID()}`
    let candidate
    do {
      this.#counter += 1
      candidate = `${this.#idPrefix}-${this.#counter}`
    } while (typeof this.#store.has === 'function' && this.#store.has(candidate))
    return candidate
  }

  #exclusive(work) {
    const run = this.#queue.then(work)
    this.#queue = run.catch(() => {})
    return run
  }

  // Separates sign-in verification (401) from realm role and application authorization (403).
  async #authorizeAdmin(accessToken, operation) {
    const subject = await this.#keycloak.accountOf(accessToken)
    if (typeof subject !== 'string' || !IDENTIFIER.test(subject)) return {status: 401}
    const user = await this.#keycloak.user(subject)
    if (!user || user.id !== subject || user.enabled === false) return {status: 403}
    const roles = await this.#keycloak.realmRoles(subject)
    if (!Array.isArray(roles) || !roles.includes(this.#role)) return {status: 403}
    // The admin must have proved the second step at sign-in. A password-only session never changes settings.
    const amr = await this.#keycloak.signInMethods(accessToken, subject)
    const proof = {realm_access: {roles}, amr: Array.isArray(amr) ? amr : []}
    if (!new SecondFactorPolicy({adminRole: this.#role}).met(proof)) return {status: 403}
    const actor = Object.freeze({issuer: this.#issuer, subject})
    if (this.#authorize) {
      const allowed = await this.#authorize(actor, operation)
      if (allowed !== true) return {status: 403}
    }
    return {status: 200, actor}
  }

  async updateRealm(accessToken, body) {
    return this.#exclusive(async () => {
      const auth = await this.#authorizeAdmin(accessToken, Object.freeze({action: 'update-realm', realm: this.#realm}))
      if (auth.status !== 200) return auth
      let patch
      try { patch = parseRealmPatch(body) } catch (error) { return {status: 400, error: error.message} }

      const current = await this.#keycloak.realm()
      if (!isPlainObject(current) || current.realm !== this.#realm) {
        throw new Error('Kimlik alanı okunamadı')
      }
      if (patch.ssoSessionIdleTimeout !== undefined || patch.ssoSessionMaxLifespan !== undefined) {
        const idle = patch.ssoSessionIdleTimeout ?? current.ssoSessionIdleTimeout
        const max = patch.ssoSessionMaxLifespan ?? current.ssoSessionMaxLifespan
        if (Number.isInteger(idle) && Number.isInteger(max) && idle > max) {
          return {status: 400, error: 'Boşta kalma süresi toplam oturum süresini aşamaz'}
        }
      }
      const next = {...current, ...patch}
      const changes = ConfigChangeSummary.forRealm(current, next)
      if (changes.length === 0) return {status: 400, error: 'Değişiklik yok'}

      await this.#keycloak.updateRealm(next)
      const {time, when} = formatInstant(this.#now(), this.#format)
      const entry = await this.#store.append({
        id: this.#nextId(),
        time,
        when,
        actor: auth.actor,
        target: {kind: 'realm', realm: this.#realm},
        changes,
      })
      return {status: 200, entry, realm: safeRealmView(next)}
    })
  }

  async updateProvider(accessToken, alias, body) {
    return this.#exclusive(async () => {
      const auth = await this.#authorizeAdmin(accessToken, Object.freeze({
        action: 'update-provider',
        realm: this.#realm,
        alias: typeof alias === 'string' ? alias : '',
      }))
      if (auth.status !== 200) return auth
      if (typeof alias !== 'string' || !ALIAS.test(alias)) return {status: 404}
      let parsed
      try { parsed = parseProviderPatch(body) } catch (error) { return {status: 400, error: error.message} }

      let current
      try {
        current = await this.#keycloak.identityProvider(alias)
      } catch (error) {
        if (/404/.test(String(error?.message))) return {status: 404}
        throw error
      }
      if (!isPlainObject(current) || current.alias !== alias) return {status: 404}
      const next = {
        ...current,
        ...parsed.changes,
        config: {...(isPlainObject(current.config) ? current.config : {}), ...parsed.config},
      }
      const changes = ConfigChangeSummary.forProvider(current, next)
      if (changes.length === 0) return {status: 400, error: 'Değişiklik yok'}

      await this.#keycloak.updateIdentityProvider(alias, next)
      const {time, when} = formatInstant(this.#now(), this.#format)
      const entry = await this.#store.append({
        id: this.#nextId(),
        time,
        when,
        actor: auth.actor,
        target: {kind: 'identity-provider', realm: this.#realm, alias},
        changes,
      })
      return {status: 200, entry, provider: safeProviderView(next)}
    })
  }

  async history(accessToken, query = {}) {
    const auth = await this.#authorizeAdmin(accessToken, Object.freeze({action: 'view-history', realm: this.#realm}))
    if (auth.status !== 200) return auth
    if (!isPlainObject(query)) return {status: 400, error: 'Geçersiz sorgu'}
    let entries
    try {
      entries = await this.#store.list({
        ...(query.limit !== undefined ? {limit: query.limit} : {}),
        ...(query.kind !== undefined ? {kind: query.kind} : {}),
        ...(query.alias !== undefined ? {alias: query.alias} : {}),
        ...(query.setting !== undefined ? {setting: query.setting} : {}),
      })
    } catch (error) {
      return {status: 400, error: error.message}
    }
    return {status: 200, entries: Object.freeze([...entries])}
  }
}

export const json = (status, body) => new Response(body === undefined ? null : JSON.stringify(body), {
  status,
  headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
})

export const ERRORS = {
  401: 'Giriş gerekli',
  403: 'Bu işlem için yönetici yetkisi gerekli',
  404: 'Yapılandırma bulunamadı',
}

// Web standard request handler:
// GET /admin/identity-config/history -> lists safe configuration change records
// PUT /admin/identity-config/realm -> updates realm settings (such as session durations)
// PUT /admin/identity-config/providers/<alias> -> updates an identity provider (such as secret rotation)
export function identityConfigHandler(manager, {base = '/admin/identity-config'} = {}) {
  for (const method of ['history', 'updateRealm', 'updateProvider']) {
    if (typeof manager?.[method] !== 'function') throw new TypeError('Eksik kimlik yapılandırması yöneticisi')
  }
  const prefix = base.replace(/\/+$/, '')
  return async request => {
    const url = new URL(request.url)
    const path = url.pathname.replace(/\/+$/, '')
    const match = /^Bearer ([^\s]+)$/.exec(request.headers.get('authorization') ?? '')

    if (path === `${prefix}/history`) {
      if (request.method !== 'GET') return json(405, {error: 'Yöntem desteklenmiyor'})
      if (!match) return json(401, {error: ERRORS[401]})
      const query = {}
      if (url.searchParams.has('limit')) {
        const rawLimit = url.searchParams.get('limit')
        if (!/^\d+$/.test(rawLimit)) return json(400, {error: 'Geçersiz kayıt sınırı'})
        query.limit = Number(rawLimit)
      }
      for (const field of ['kind', 'alias', 'setting']) {
        if (url.searchParams.has(field)) query[field] = url.searchParams.get(field)
      }
      try {
        const answer = await manager.history(match[1], query)
        if (answer.status === 400) return json(400, {error: answer.error})
        if (answer.status !== 200) return json(answer.status, {error: ERRORS[answer.status]})
        return json(200, {entries: answer.entries})
      } catch {
        return json(502, {error: 'Yapılandırma geçmişi şu anda okunamıyor'})
      }
    }

    if (path === `${prefix}/realm`) {
      if (request.method !== 'PUT') return json(405, {error: 'Yöntem desteklenmiyor'})
      if (!match) return json(401, {error: ERRORS[401]})
      let body
      try { body = await request.json() } catch { return json(400, {error: 'Geçersiz kimlik alanı ayarı'}) }
      try {
        const answer = await manager.updateRealm(match[1], body)
        if (answer.status === 400) return json(400, {error: answer.error})
        if (answer.status !== 200) return json(answer.status, {error: ERRORS[answer.status]})
        return json(200, {entry: answer.entry, realm: answer.realm})
      } catch {
        return json(502, {error: 'Kimlik yapılandırması şu anda güncellenemiyor'})
      }
    }

    if (path.startsWith(`${prefix}/providers/`)) {
      const rest = path.slice(`${prefix}/providers/`.length)
      if (!rest || rest.includes('/')) return json(404, {error: ERRORS[404]})
      if (request.method !== 'PUT') return json(405, {error: 'Yöntem desteklenmiyor'})
      if (!match) return json(401, {error: ERRORS[401]})
      let alias
      try { alias = decodeURIComponent(rest) } catch { return json(404, {error: ERRORS[404]}) }
      let body
      try { body = await request.json() } catch { return json(400, {error: 'Geçersiz sağlayıcı ayarı'}) }
      try {
        const answer = await manager.updateProvider(match[1], alias, body)
        if (answer.status === 400) return json(400, {error: answer.error})
        if (answer.status !== 200) return json(answer.status, {error: ERRORS[answer.status]})
        return json(200, {entry: answer.entry, provider: answer.provider})
      } catch {
        return json(502, {error: 'Kimlik yapılandırması şu anda güncellenemiyor'})
      }
    }

    return json(404, {error: ERRORS[404]})
  }
}
