import {isPlainObject} from './headless-theme.mjs'

export const OPERATION_NAME = /^[a-z][a-z0-9-]{0,63}$/
export const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
export const MAX_AUTH_AGE_SECONDS = 604_800
export const ACR_VALUE = /^[A-Za-z0-9._:/-]{1,128}$/
export const AMR_VALUE = /^[A-Za-z0-9._:-]{1,64}$/
export const CREDENTIAL_FIELD = /^(?:password|passcode|secret|clientsecret|token|accesstoken|idtoken|refreshtoken|code|otp|username|email)$/i

export function hasCredentialField(value) {
  if (!value || typeof value !== 'object') return false
  return Object.keys(value).some(key => CREDENTIAL_FIELD.test(key.replace(/[_-\s]/g, '')))
}

export function hasThemeField(value) {
  return Boolean(value && typeof value === 'object' && (Object.hasOwn(value, 'theme') || Object.hasOwn(value, 'tokens')))
}

export function parseOrganizationKey(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz kurum anahtarı')
  const key = value.trim()
  if (!key || key === 'default' || !ORGANIZATION_ID.test(key)) {
    throw new TypeError('Geçersiz kurum anahtarı')
  }
  return key
}

export function validateMaxAgeSeconds(value, message = 'Geçersiz doğrulama tazelik süresi') {
  if (!Number.isInteger(value) || value < 1 || value > MAX_AUTH_AGE_SECONDS) {
    throw new TypeError(message)
  }
  return value
}

// Immutable verification requirement for a sensitive operation (fresh auth_time, ACR/LoA and/or AMR).
export class VerificationLevel {
  constructor({maxAge, acr, amr} = {}) {
    if (hasCredentialField(arguments[0])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    let resolvedMaxAge
    if (maxAge !== undefined) {
      resolvedMaxAge = validateMaxAgeSeconds(maxAge)
    }

    let resolvedAcr = []
    if (acr !== undefined) {
      const list = typeof acr === 'string' ? [acr] : (Array.isArray(acr) ? acr : null)
      if (!list || list.length === 0) throw new TypeError('Geçersiz doğrulama düzeyi')
      const seen = new Set()
      for (const item of list) {
        if (typeof item !== 'string' || !ACR_VALUE.test(item.trim())) {
          throw new TypeError('Geçersiz doğrulama düzeyi')
        }
        seen.add(item.trim())
      }
      resolvedAcr = [...seen]
    }

    let resolvedAmr = []
    if (amr !== undefined) {
      if (!Array.isArray(amr) || amr.length === 0) throw new TypeError('Geçersiz doğrulama yöntemi')
      const seen = new Set()
      for (const item of amr) {
        if (typeof item !== 'string' || !AMR_VALUE.test(item.trim())) {
          throw new TypeError('Geçersiz doğrulama yöntemi')
        }
        seen.add(item.trim())
      }
      resolvedAmr = [...seen]
    }

    if (resolvedMaxAge === undefined && resolvedAcr.length === 0 && resolvedAmr.length === 0) {
      throw new TypeError('En az bir doğrulama koşulu gerekli')
    }

    this.maxAge = resolvedMaxAge
    this.acr = Object.freeze(resolvedAcr)
    this.amr = Object.freeze(resolvedAmr)
    Object.freeze(this)
  }

  static from(input) {
    if (input instanceof VerificationLevel) return input
    if (isPlainObject(input)) return new VerificationLevel(input)
    throw new TypeError('Geçersiz doğrulama düzeyi')
  }

  satisfies(claims, nowSeconds = Date.now() / 1000) {
    if (!claims || typeof claims !== 'object' || !Number.isFinite(nowSeconds)) return false
    if (this.maxAge !== undefined) {
      const authTime = claims.auth_time
      if (!Number.isFinite(authTime) || authTime < 0 || authTime > nowSeconds + 1 || (nowSeconds - authTime) > this.maxAge) {
        return false
      }
    }
    if (this.acr.length > 0) {
      const actual = typeof claims.acr === 'string' ? claims.acr.trim() : ''
      if (!actual) return false
      const numericActual = /^\d+$/.test(actual) ? Number(actual) : null
      const matched = this.acr.some(required =>
        actual === required ||
        (numericActual !== null && /^\d+$/.test(required) && numericActual >= Number(required)),
      )
      if (!matched) return false
    }
    if (this.amr.length > 0) {
      const methods = Array.isArray(claims.amr) ? claims.amr : []
      if (!this.amr.every(required => methods.includes(required))) return false
    }
    return true
  }

  loginOptions(baseOptions = {}) {
    const options = {...baseOptions, prompt: 'login'}
    if (this.maxAge !== undefined) options.maxAge = this.maxAge
    if (this.acr.length > 0) {
      options.acr = {values: [...this.acr], essential: true}
      options.acrValues = this.acr.join(' ')
    }
    return options
  }
}

// Catalog mapping sensitive operations to their required VerificationLevel.
export class VerificationPolicy {
  #levels = new Map()
  #names

  constructor(definitions) {
    if (!isPlainObject(definitions)) throw new TypeError('Geçersiz doğrulama politikası')
    const entries = Object.entries(definitions)
    if (entries.length === 0) throw new TypeError('Doğrulama politikası boş olamaz')
    for (const [rawName, definition] of entries) {
      const name = rawName.trim()
      if (!OPERATION_NAME.test(name)) throw new TypeError('Geçersiz işlem adı')
      this.#levels.set(name, VerificationLevel.from(definition))
    }
    this.#names = Object.freeze([...this.#levels.keys()])
    Object.freeze(this)
  }

  static DEFAULT = new VerificationPolicy({
    'remove-device': new VerificationLevel({maxAge: 300, acr: '1'}),
    'unlink-account': new VerificationLevel({maxAge: 300, acr: '1'}),
    'revoke-consent': new VerificationLevel({maxAge: 300, acr: '1'}),
  })

  has(operation) {
    return typeof operation === 'string' && this.#levels.has(operation.trim())
  }

  levelFor(operation) {
    if (typeof operation !== 'string' || !OPERATION_NAME.test(operation.trim())) {
      throw new TypeError('Geçersiz işlem adı')
    }
    const level = this.#levels.get(operation.trim())
    if (!level) throw new RangeError('İşlem doğrulama düzeyi tanımlı değil')
    return level
  }

  operations() {
    return this.#names
  }
}

// Client-side policy for organization mandatory re-authentication age (OIDC max_age) and second-factor requirement.
// Keeps organization sign-in policy decoupled from the Keycloak adapter and visual theme state.
export class OrganizationPolicy {
  static MAX_AGE_LIMIT = MAX_AUTH_AGE_SECONDS

  #defaultMaxAge
  #rules = new Map()
  #names

  constructor(config = {}) {
    if (hasCredentialField(config)) throw new TypeError('Doğrudan parola girişi kapalı')
    if (hasThemeField(config)) throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
    if (!isPlainObject(config)) throw new TypeError('Geçersiz kurum politikası')

    let defaultMaxAge
    let rawOrganizations = config
    const keys = Object.keys(config)
    const isStructuredMaxAge = Object.hasOwn(config, 'maxAge') && !isPlainObject(config.maxAge)
    const isStructuredOrgs = !isStructuredMaxAge &&
      Object.hasOwn(config, 'organizations') &&
      keys.every(key => key === 'organizations' || key === 'maxAge') &&
      (!isPlainObject(config.organizations) ||
        Object.keys(config.organizations).length === 0 ||
        Object.values(config.organizations).every(entry => isPlainObject(entry)))

    if (isStructuredMaxAge || isStructuredOrgs) {
      if (keys.some(key => key !== 'maxAge' && key !== 'organizations')) {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (config.maxAge !== undefined) {
        defaultMaxAge = validateMaxAgeSeconds(config.maxAge, 'Geçersiz kurum politikası')
      }
      rawOrganizations = config.organizations === undefined ? {} : config.organizations
      if (hasCredentialField(rawOrganizations)) throw new TypeError('Doğrudan parola girişi kapalı')
      if (hasThemeField(rawOrganizations)) throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
      if (!isPlainObject(rawOrganizations)) throw new TypeError('Geçersiz kurum politikası')
    }

    for (const [rawId, rule] of Object.entries(rawOrganizations)) {
      if (hasCredentialField(rule)) throw new TypeError('Doğrudan parola girişi kapalı')
      if (hasThemeField(rule)) throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
      const id = rawId.trim()
      if (!id || id === 'default' || !ORGANIZATION_ID.test(id) || !isPlainObject(rule)) {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (Object.keys(rule).some(key => key !== 'maxAge' && key !== 'secondFactor')) {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (Object.hasOwn(rule, 'secondFactor') && typeof rule.secondFactor !== 'boolean') {
        throw new TypeError('Geçersiz kurum politikası')
      }
      let ruleMaxAge
      if (Object.hasOwn(rule, 'maxAge') && rule.maxAge !== undefined) {
        ruleMaxAge = validateMaxAgeSeconds(rule.maxAge, 'Geçersiz kurum politikası')
      }
      this.#rules.set(id, Object.freeze({
        maxAge: ruleMaxAge,
        secondFactor: rule.secondFactor === true,
      }))
    }

    this.#defaultMaxAge = defaultMaxAge
    this.#names = Object.freeze([...this.#rules.keys()])
    Object.freeze(this)
  }

  static EMPTY = new OrganizationPolicy({})

  static from(input = {}, {maxAge} = {}) {
    if (hasCredentialField(input) || hasCredentialField(arguments[1])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    if (hasThemeField(input) || hasThemeField(arguments[1])) {
      throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
    }
    const resolvedDefault = maxAge === undefined
      ? undefined
      : validateMaxAgeSeconds(maxAge, 'Geçersiz kurum politikası')

    const base = input instanceof OrganizationPolicy ? input : new OrganizationPolicy(input)
    if (resolvedDefault === undefined) return base
    const combinedDefault = base.#defaultMaxAge === undefined
      ? resolvedDefault
      : Math.min(base.#defaultMaxAge, resolvedDefault)
    if (combinedDefault === base.#defaultMaxAge) return base

    const organizations = {}
    for (const [id, rule] of base.#rules.entries()) {
      organizations[id] = {
        secondFactor: rule.secondFactor,
        ...(rule.maxAge !== undefined ? {maxAge: rule.maxAge} : {}),
      }
    }
    return new OrganizationPolicy({maxAge: combinedDefault, organizations})
  }

  get defaultMaxAge() { return this.#defaultMaxAge }

  organizations() { return this.#names }

  has(organization) {
    return typeof organization === 'string' && this.#rules.has(organization.trim())
  }

  ruleFor(organization) {
    if (hasCredentialField(organization)) throw new TypeError('Doğrudan parola girişi kapalı')
    if (typeof organization !== 'string') return null
    return this.#rules.get(organization.trim()) ?? null
  }

  secondFactorFor(organization) {
    return this.ruleFor(organization)?.secondFactor === true
  }

  maxAgeFor(organization) {
    if (hasCredentialField(organization)) throw new TypeError('Doğrudan parola girişi kapalı')
    if (organization === undefined || organization === null) return this.#defaultMaxAge
    const key = parseOrganizationKey(organization)
    const orgMaxAge = this.#rules.get(key)?.maxAge
    if (orgMaxAge !== undefined && this.#defaultMaxAge !== undefined) {
      return Math.min(orgMaxAge, this.#defaultMaxAge)
    }
    return orgMaxAge ?? this.#defaultMaxAge
  }

  maxAgeForOrganizations(candidates) {
    const list = []
    for (const item of candidates ?? []) {
      if (typeof item === 'string') {
        const trimmed = item.trim()
        if (trimmed && trimmed !== 'default' && ORGANIZATION_ID.test(trimmed)) list.push(trimmed)
      }
    }
    if (list.length === 0) return this.#defaultMaxAge
    const ages = list.map(id => this.maxAgeFor(id))
    if (ages.every(age => age !== undefined)) return Math.min(...ages)
    return this.#defaultMaxAge
  }

  levelFor(organization) {
    const maxAge = this.maxAgeFor(organization)
    return maxAge === undefined ? null : new VerificationLevel({maxAge})
  }

  isFresh(claims, {organization, nowSeconds = Date.now() / 1000} = {}) {
    if (hasCredentialField(claims) || hasCredentialField(arguments[1])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    let maxAge = this.#defaultMaxAge
    if (organization !== undefined && organization !== null) {
      if (typeof organization !== 'string') return false
      const trimmed = organization.trim()
      if (!trimmed || trimmed === 'default' || !ORGANIZATION_ID.test(trimmed)) return false
      maxAge = this.maxAgeFor(trimmed)
    }
    if (maxAge === undefined) return true
    if (!claims || typeof claims !== 'object' || !Number.isFinite(nowSeconds)) return false
    const authTime = claims.auth_time
    return Number.isFinite(authTime) && authTime >= 0 && authTime <= nowSeconds + 1 && (nowSeconds - authTime) <= maxAge
  }

  loginOptions(baseOptions = {}, {organization, forceLogin = false} = {}) {
    if (hasCredentialField(baseOptions) || hasCredentialField(arguments[1])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const maxAge = this.maxAgeFor(organization)
    const options = {...baseOptions}
    if (forceLogin) options.prompt = 'login'
    if (maxAge !== undefined) options.maxAge = maxAge
    return options
  }

  toSecondFactorMap() {
    const map = {}
    for (const [id, rule] of this.#rules.entries()) {
      map[id] = {
        secondFactor: rule.secondFactor,
        ...(rule.maxAge !== undefined ? {maxAge: rule.maxAge} : {}),
      }
    }
    return map
  }
}

// Raises the verification level of a sensitive operation when Keycloak marks the session as high risk.
// The risk comes only from the verified token claim (default "idp_risk"). Keycloak copies it from an
// admin-only user attribute. The client cannot lower it: callers pass no risk, and an unreadable,
// unknown or conflicting value counts as high risk.
export class RiskPolicy {
  static #LOW = new Set(['low'])
  static #CLAIM = /^[a-z][a-z0-9_]{0,63}$/
  #claim
  #high

  constructor({claim = 'idp_risk', high = {maxAge: 60}} = {}) {
    if (hasCredentialField(arguments[0])) throw new TypeError('Doğrudan parola girişi kapalı')
    if (typeof claim !== 'string' || !RiskPolicy.#CLAIM.test(claim)) throw new TypeError('Geçersiz risk alanı')
    const level = VerificationLevel.from(high)
    // Keycloak gets only prompt, max_age and acr from the client. An amr rule could never be requested,
    // so a high risk user could never finish. Ask for the method through an acr level instead.
    if (level.amr.length > 0) throw new TypeError('Risk düzeyi amr yerine acr kullanmalı')
    this.#claim = claim
    this.#high = level
    Object.freeze(this)
  }

  static DEFAULT = new RiskPolicy()

  get claim() { return this.#claim }
  get high() { return this.#high }

  // 'high' or 'low'. A token without the claim is low risk. Anything else unreadable is high risk.
  riskOf(access, id) {
    const read = token => (token && typeof token === 'object' && Object.hasOwn(token, this.#claim) ? token[this.#claim] : undefined)
    const values = [read(access), read(id)].filter(value => value !== undefined)
    if (values.length === 0) return 'low'
    return values.every(value => typeof value === 'string' && RiskPolicy.#LOW.has(value.trim().toLowerCase()))
      ? 'low'
      : 'high'
  }

  // The base level of the operation, made at least as strict as the high risk level when needed.
  levelFor(base, risk) {
    const level = VerificationLevel.from(base)
    if (risk === 'low') return level
    const high = this.#high
    const ages = [level.maxAge, high.maxAge].filter(age => age !== undefined)
    const numeric = list => list.length > 0 && list.every(value => /^\d+$/.test(value))
    const same = level.acr.length === high.acr.length && level.acr.every(value => high.acr.includes(value))
    let acr
    if (level.acr.length === 0 || same) acr = high.acr.length > 0 ? high.acr : level.acr
    else if (high.acr.length === 0) acr = level.acr
    else if (numeric(level.acr) && numeric(high.acr)) {
      acr = [String(Math.max(Math.min(...level.acr.map(Number)), Math.min(...high.acr.map(Number))))]
    } else {
      // Named levels have no order. Refuse rather than drop the operation's own level.
      throw Object.assign(new Error('Risk düzeyi işlem düzeyiyle birleştirilemez'), {code: 'INSUFFICIENT_VERIFICATION'})
    }
    return new VerificationLevel({
      ...(ages.length > 0 ? {maxAge: Math.min(...ages)} : {}),
      ...(acr.length > 0 ? {acr: [...acr]} : {}),
      ...(level.amr.length > 0 ? {amr: [...level.amr]} : {}),
    })
  }
}

// Session event versions this client understands. Version 1 comes from older clients.
//   v1: {version: 1, type: 'logout' | 'expired'}
//   v2: {version: 2, type: 'session', state: 'ended' | 'expired'}
export const SESSION_EVENT_VERSIONS = Object.freeze([1, 2])

export const SESSION_EVENT_DECODERS = Object.freeze({
  1: event => ({logout: 'ended', expired: 'expired'})[event.type],
  2: event => event.type === 'session' ? ({ended: 'ended', expired: 'expired'})[event.state] : undefined,
})

// Decodes an incoming session event by its version. Unknown versions or shapes return null.
// Only the version and kind are kept; other fields are never read or stored.
export function decodeSessionEvent(event) {
  if (!event || typeof event !== 'object') return null
  const {version} = event
  if (!Number.isInteger(version) || !SESSION_EVENT_VERSIONS.includes(version)) return null
  const kind = SESSION_EVENT_DECODERS[version](event)
  return typeof kind === 'string' && Object.hasOwn({ended: 1, expired: 1}, kind) ? Object.freeze({version, kind}) : null
}

// Languages the login page offers. Arabic is written right to left.
export const LOCALES = /^(tr|en|ar)(-[a-z]{2})?$/i
export const RTL = new Set(['ar'])

// Counts outgoing account messages per action type in this browser. Only timestamps are kept,
// never an address, link or token. Over the limit the caller keeps its neutral reply.
export class MessageLimit {
  static DEFAULT = Object.freeze({max: 3, windowSeconds: 900})
  static PREFIX = 'idpass.messages.'
  #max
  #window
  #storage
  #now
  #memory = new Map()

  constructor({max = MessageLimit.DEFAULT.max, windowSeconds = MessageLimit.DEFAULT.windowSeconds} = {}, {storage, now} = {}) {
    if (!Number.isInteger(max) || max < 1 || !Number.isFinite(windowSeconds) || windowSeconds <= 0) {
      throw new TypeError('Geçersiz ileti sınırı')
    }
    this.#max = max
    this.#window = windowSeconds * 1000
    this.#storage = storage
    this.#now = typeof now === 'function' ? now : () => Date.now()
  }

  #read(key) {
    let raw = null
    try { raw = this.#storage?.getItem(key) ?? null } catch {}
    let list = this.#memory.get(key) ?? []
    if (raw !== null) {
      try {
        const parsed = JSON.parse(raw)
        if (Array.isArray(parsed)) list = [...list, ...parsed.filter(Number.isFinite)]
      } catch {}
    }
    return list
  }

  // Returns true and records one message when the action is still under its limit.
  take(action) {
    if (typeof action !== 'string' || !/^[A-Za-z][A-Za-z0-9]*$/.test(action)) throw new TypeError('Geçersiz işlem türü')
    const key = MessageLimit.PREFIX + action
    const now = this.#now()
    const recent = [...new Set(this.#read(key))].filter(time => time > now - this.#window && time <= now).sort((a, b) => a - b)
    if (recent.length >= this.#max) return false
    recent.push(now)
    this.#memory.set(key, recent)
    try { this.#storage?.setItem(key, JSON.stringify(recent)) } catch {}
    return true
  }
}

