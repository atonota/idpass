// Records identity configuration changes safely and links each change to the administrator
// who performed it ({issuer, subject}). Runs next to Keycloak on the server; a separate
// headless client model talks to the server endpoint without ever holding tokens or secrets.
// Non-secret settings such as session durations keep their previous and new values so changes
// can be traced. Secret settings such as provider client secrets or certificates never enter
// the history, responses, UI state, or error messages.
import {SecondFactorPolicy} from './second-factor.mjs'

export const ADMIN_ROLE = 'idpass-admin'
export const ORG_AUDITOR_ROLE = 'idpass-org-auditor'
export const REDACTED = '[redacted]'

const MAX_ENTRIES = 100
const MAX_DURATION_SECONDS = 31_536_000
const MAX_COUNT = 1_000
const MAX_QUICK_LOGIN_MS = 600_000
// Login records are kept for 25 months (decision of 26 December 2026). 5651 sayılı kanun asks for
// the IP address and time of each login. 762 days cover the longest 25 calendar months.
export const LOGIN_EVENTS_EXPIRATION_SECONDS = 65_836_800
// Only these Keycloak accounts may read stored login events. They are service accounts of idpass jobs.
export const LOGIN_EVENT_READERS = Object.freeze(['service-account-idpass-alerts', 'service-account-idpass-config-admin'])
const EVENT_READ_ROLES = new Set(['view-events', 'manage-events', 'realm-admin'])
const CONTROL = /[\u0000-\u001f\u007f]/
const ALIAS = /^[a-z0-9][a-z0-9_-]{0,63}$/i
const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
const LOCALE_CODE = /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})?$/
const FLOW_ALIAS = /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,99}$/
const ENV_PLACEHOLDER = /\$\{(?!vault\.)([A-Za-z_][A-Za-z0-9_]*):([^}]*)\}/g
const SECRET_MARKER = /\$\{vault\.|-----BEGIN |^Bearer\s+/i
const LOGIN_CREDENTIAL_KEY = /^(?:password|passcode|otp|totp|accesstoken|idtoken|refreshtoken|sessionid|sessionkey)$/i

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return (proto === Object.prototype || proto === null) && Object.getOwnPropertySymbols(value).length === 0
}

function hasLoginCredentialField(value) {
  if (!value || typeof value !== 'object') return false
  return Object.keys(value).some(key => LOGIN_CREDENTIAL_KEY.test(key.replace(/[_-\s]/g, '')))
}

function trustedUrl(rawUrl, {allowLocalHttp = false} = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl || rawUrl !== rawUrl.trim() || CONTROL.test(rawUrl)) return null
  let url
  try { url = new URL(rawUrl) } catch { return null }
  const localHttp = allowLocalHttp && url.protocol === 'http:' &&
    (url.hostname === 'localhost' || url.hostname === '127.0.0.1')
  if (!(url.protocol === 'https:' || localHttp) || url.username || url.password || url.search || url.hash || !url.hostname) {
    return null
  }
  return url
}

export function realmIssuer(rawUrl) {
  const url = trustedUrl(rawUrl, {allowLocalHttp: true})
  if (!url || !/^\/realms\/[^/]+\/?$/.test(url.pathname)) {
    throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
  }
  return url.origin + url.pathname.replace(/\/+$/, '')
}

function realmNameFromIssuer(issuer) {
  const url = new URL(realmIssuer(issuer))
  const match = /^\/realms\/([^/]+)$/.exec(url.pathname)
  const realm = match ? decodeURIComponent(match[1]) : ''
  if (!realm || realm === '.' || realm === '..' || CONTROL.test(realm)) {
    throw new TypeError('Geçersiz kimlik alanı')
  }
  return realm
}

function validActor(actor) {
  if (!isPlainObject(actor)) throw new TypeError('Geçersiz yönetici kimliği')
  const issuer = realmIssuer(actor.issuer)
  if (typeof actor.subject !== 'string' || !IDENTIFIER.test(actor.subject)) {
    throw new TypeError('Geçersiz yönetici kimliği')
  }
  return Object.freeze({issuer, subject: actor.subject})
}

const intRange = (min, max, error) => ({
  error,
  parse(value) {
    if (!Number.isInteger(value) || value < min || value > max) throw new TypeError(error)
    return value
  },
  safe(value) {
    return Number.isInteger(value) && value >= min && value <= max ? value : undefined
  },
})

const boolRule = (error = 'Geçersiz yapılandırma ayarı') => ({
  error,
  parse(value) {
    if (typeof value !== 'boolean') throw new TypeError(error)
    return value
  },
  safe(value) {
    return typeof value === 'boolean' ? value : undefined
  },
})

const enumRule = (allowed, error = 'Geçersiz yapılandırma ayarı') => ({
  error,
  parse(value) {
    if (typeof value !== 'string' || !allowed.includes(value)) throw new TypeError(error)
    return value
  },
  safe(value) {
    return typeof value === 'string' && allowed.includes(value) ? value : undefined
  },
})

const cleanStringRule = ({max = 255, pattern, error = 'Geçersiz yapılandırma ayarı'} = {}) => ({
  error,
  parse(value) {
    if (typeof value !== 'string') throw new TypeError(error)
    const trimmed = value.trim()
    if (!trimmed || trimmed.length > max || CONTROL.test(trimmed) || SECRET_MARKER.test(trimmed)) {
      throw new TypeError(error)
    }
    if (pattern && !pattern.test(trimmed)) throw new TypeError(error)
    return trimmed
  },
  safe(value) {
    if (typeof value !== 'string') return undefined
    const trimmed = value.trim()
    if (!trimmed || trimmed.length > max || CONTROL.test(trimmed) || SECRET_MARKER.test(trimmed)) return undefined
    if (pattern && !pattern.test(trimmed)) return undefined
    return trimmed
  },
})

const urlRule = ({allowLocalEntity = false, error = 'Geçersiz bağlantı adresi'} = {}) => ({
  error,
  parse(value) {
    const url = trustedUrl(value, {allowLocalHttp: allowLocalEntity})
    if (!url) throw new TypeError(error)
    return url.href
  },
  safe(value) {
    if (typeof value !== 'string' || !value || CONTROL.test(value) || SECRET_MARKER.test(value)) return undefined
    const expanded = value.replace(ENV_PLACEHOLDER, '$2')
    const url = trustedUrl(expanded, {allowLocalHttp: true})
    return url ? url.href : undefined
  },
})

const DURATION_RULE = intRange(1, MAX_DURATION_SECONDS, 'Geçersiz oturum süresi')
const COUNT_RULE = intRange(1, MAX_COUNT, 'Geçersiz sınır değeri')
const ZEROABLE_COUNT_RULE = intRange(0, MAX_COUNT, 'Geçersiz sınır değeri')
const QUICK_LOGIN_RULE = intRange(0, MAX_QUICK_LOGIN_MS, 'Geçersiz bekleme süresi')
const BOOL_RULE = boolRule()
// History shows any earlier value, for example the old 7 days. A change may only set the 25-month value.
const EVENTS_EXPIRATION_VIEW_RULE = intRange(1, 10 * MAX_DURATION_SECONDS, 'Geçersiz giriş kaydı süresi')
const EVENTS_EXPIRATION_WRITE_RULE = intRange(LOGIN_EVENTS_EXPIRATION_SECONDS, LOGIN_EVENTS_EXPIRATION_SECONDS,
  'Giriş kayıtları 25 ay saklanmalı')

const REALM_DURATION_KEYS = [
  'ssoSessionIdleTimeout',
  'ssoSessionMaxLifespan',
  'ssoSessionIdleTimeoutRememberMe',
  'ssoSessionMaxLifespanRememberMe',
  'clientSessionIdleTimeout',
  'clientSessionMaxLifespan',
  'offlineSessionIdleTimeout',
  'offlineSessionMaxLifespan',
  'accessTokenLifespan',
  'accessTokenLifespanForImplicitFlow',
  'accessCodeLifespan',
  'accessCodeLifespanUserAction',
  'accessCodeLifespanLogin',
  'actionTokenGeneratedByUserLifespan',
  'actionTokenGeneratedByAdminLifespan',
  'waitIncrementSeconds',
  'maxFailureWaitSeconds',
  'maxDeltaTimeSeconds',
  'minimumQuickLoginWaitSeconds',
]

const REALM_BOOL_KEYS = [
  'registrationAllowed',
  'resetPasswordAllowed',
  'verifyEmail',
  'loginWithEmailAllowed',
  'registrationEmailAsUsername',
  'duplicateEmailsAllowed',
  'editUsernameAllowed',
  'bruteForceProtected',
  'permanentLockout',
  'offlineSessionMaxLifespanEnabled',
  'eventsEnabled',
  'adminEventsEnabled',
  'adminEventsDetailsEnabled',
  'internationalizationEnabled',
  'organizationsEnabled',
  'webAuthnPolicyPasswordlessPasskeysEnabled',
]

const SAFE_REALM_RULES = new Map([
  ...REALM_DURATION_KEYS.map(key => [key, DURATION_RULE]),
  ...REALM_BOOL_KEYS.map(key => [key, BOOL_RULE]),
  ['eventsExpiration', EVENTS_EXPIRATION_VIEW_RULE],
  ['failureFactor', COUNT_RULE],
  ['maxTemporaryLockouts', ZEROABLE_COUNT_RULE],
  ['quickLoginCheckMilliSeconds', QUICK_LOGIN_RULE],
  ['defaultLocale', cleanStringRule({max: 16, pattern: LOCALE_CODE, error: 'Geçersiz dil kodu'})],
  ['sslRequired', enumRule(['all', 'external', 'none'], 'Geçersiz TLS kuralı')],
  ['bruteForceStrategy', enumRule(['MULTIPLE', 'LINEAR'], 'Geçersiz koruma kuralı')],
])

// Audit event toggles and TLS downgrade ('none') cannot be weakened through runtime realm patches.
const PROTECTED_REALM_KEYS = new Set([
  'eventsEnabled',
  'adminEventsEnabled',
  'adminEventsDetailsEnabled',
])
const WRITABLE_REALM_RULES = new Map(
  [...SAFE_REALM_RULES.entries()]
    .filter(([key]) => !PROTECTED_REALM_KEYS.has(key))
    .map(([key, rule]) => key === 'sslRequired'
      ? [key, enumRule(['all', 'external'], 'Geçersiz TLS kuralı')]
      : key === 'eventsExpiration' ? [key, EVENTS_EXPIRATION_WRITE_RULE] : [key, rule]),
)

const roleNames = value => Array.isArray(value) ? value.filter(item => typeof item === 'string') : []

// Checks a Keycloak realm (the realm file or the live realm) for the login record rules.
// Login events stay 25 months with IP address and time. Admin events never stay longer.
// Event details stay out of admin events, and only the listed service accounts read events.
// Keycloak itself never writes the password, the code or a token into a login event.
export class LoginEventRetentionAudit {
  static problems(realm) {
    if (!isPlainObject(realm)) return ['Geçersiz kimlik alanı yapılandırması']
    const problems = []
    if (realm.eventsEnabled !== true) problems.push('Giriş kayıtları kapalı')
    const expiration = realm.eventsExpiration
    if (!Number.isInteger(expiration) || expiration < LOGIN_EVENTS_EXPIRATION_SECONDS) {
      problems.push('Giriş kayıtları 25 aydan kısa saklanıyor')
    } else if (expiration > LOGIN_EVENTS_EXPIRATION_SECONDS) {
      problems.push('Giriş kayıtları 25 aydan uzun saklanıyor')
    }
    const types = roleNames(realm.enabledEventTypes)
    for (const type of ['LOGIN', 'LOGIN_ERROR']) {
      if (!types.includes(type)) problems.push(`${type} olayı kaydedilmiyor`)
    }
    // Keycloak keeps admin events forever when this realm attribute is missing.
    const admin = Number(realm.attributes?.adminEventsExpiration)
    if (realm.adminEventsEnabled === true &&
        (!Number.isInteger(admin) || admin < 1 || admin > LOGIN_EVENTS_EXPIRATION_SECONDS)) {
      problems.push('Yönetim olaylarının süresi giriş kayıtlarının süresini aşıyor')
    }
    if (realm.adminEventsDetailsEnabled !== false) problems.push('Yönetim olayları ham ayrıntı saklıyor')
    problems.push(...LoginEventRetentionAudit.#readerProblems(realm))
    return problems
  }

  static #readerProblems(realm) {
    const problems = []
    const grants = roles => roleNames(roles).some(role => EVENT_READ_ROLES.has(role))
    for (const user of Array.isArray(realm.users) ? realm.users : []) {
      if (!grants(user?.clientRoles?.['realm-management'])) continue
      if (typeof user.serviceAccountClientId !== 'string' || !LOGIN_EVENT_READERS.includes(user.username)) {
        problems.push(`Yetkisiz hesap giriş kayıtlarını okuyabilir: ${String(user?.username).slice(0, 64)}`)
      }
    }
    for (const role of Array.isArray(realm.roles?.realm) ? realm.roles.realm : []) {
      if (grants(role?.composites?.client?.['realm-management'])) {
        problems.push(`Yetkisiz rol giriş kayıtlarını okuyabilir: ${String(role.name).slice(0, 64)}`)
      }
    }
    for (const group of Array.isArray(realm.groups) ? realm.groups : []) {
      if (grants(group?.clientRoles?.['realm-management'])) {
        problems.push(`Yetkisiz grup giriş kayıtlarını okuyabilir: ${String(group.name).slice(0, 64)}`)
      }
    }
    return problems
  }

  static check(realm) {
    const problems = LoginEventRetentionAudit.problems(realm)
    if (problems.length) throw new TypeError(problems.join('. '))
    return true
  }
}

const SAFE_PROVIDER_TOP_RULES = new Map([
  ['enabled', BOOL_RULE],
  ['hideOnLogin', BOOL_RULE],
  ['trustEmail', BOOL_RULE],
  ['storeToken', BOOL_RULE],
  ['linkOnly', BOOL_RULE],
  ['displayName', cleanStringRule({max: 100, error: 'Geçersiz sağlayıcı adı'})],
  ['firstBrokerLoginFlowAlias', cleanStringRule({max: 100, pattern: FLOW_ALIAS, error: 'Geçersiz giriş akışı'})],
])

const PROVIDER_URL_KEYS = [
  'authorizationUrl',
  'tokenUrl',
  'jwksUrl',
  'issuer',
  'userInfoUrl',
  'logoutUrl',
  'singleSignOnServiceUrl',
  'singleLogoutServiceUrl',
  'idpEntityId',
]

const PROVIDER_SAFE_CONFIG_STRING_KEYS = [
  'clientId',
  'clientAuthMethod',
  'defaultScope',
  'syncMode',
  'pkceEnabled',
  'pkceMethod',
  'passMaxAge',
  'validateSignature',
  'useJwksUrl',
  'wantAssertionsSigned',
  'wantAuthnRequestsSigned',
  'postBindingResponse',
  'postBindingAuthnRequest',
  'signatureAlgorithm',
  'allowedClockSkew',
  'nameIDPolicyFormat',
  'principalType',
  'allowCreate',
  'teamId',
  'keyId',
  'kc.org.domain',
  'kc.org.broker.redirect.mode.email-matches',
  'tokenExchangeAccountLinkingEnabled',
]

const SAFE_PROVIDER_CONFIG_RULES = new Map([
  ...PROVIDER_URL_KEYS.map(key => [key, urlRule()]),
  ['entityId', urlRule({allowLocalEntity: true})],
  ...PROVIDER_SAFE_CONFIG_STRING_KEYS.map(key => [key, cleanStringRule({max: 255})]),
])

// Editable provider secret settings. Their raw values are written only to Keycloak and never exposed.
const SECRET_PROVIDER_CONFIG_KEYS = new Set([
  'clientSecret',
  'signingCertificate',
  'privateKey',
  'encryptionPublicKey',
  'publicKeySignatureVerifier',
  'bindCredential',
])

const STRUCTURAL_REALM_KEYS = new Set([
  'realm',
  'id',
  'clients',
  'users',
  'roles',
  'groups',
  'organizations',
  'components',
  'requiredActions',
  'authenticationFlows',
  'authenticatorConfig',
  'identityProviderMappers',
  'supportedLocales',
  'enabledEventTypes',
  'eventsListeners',
  'browserFlow',
])

function parseSecretValue(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz sağlayıcı sırrı')
  const trimmed = value.trim()
  if (!trimmed || value.length > 16_384 || /^\*+$/.test(trimmed) || /\u0000/.test(value)) {
    throw new TypeError('Geçersiz sağlayıcı sırrı')
  }
  return value
}

function hasPresentValue(value) {
  if (value === undefined || value === null) return false
  if (typeof value === 'string') return value !== ''
  if (Array.isArray(value)) return value.length > 0
  return true
}

function deepEqual(a, b) {
  if (Object.is(a, b)) return true
  if (typeof a !== typeof b || a === null || b === null || typeof a !== 'object') return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  if (Array.isArray(a)) {
    return a.length === b.length && a.every((item, index) => deepEqual(item, b[index]))
  }
  const keysA = Object.keys(a)
  const keysB = Object.keys(b)
  if (keysA.length !== keysB.length) return false
  return keysA.every(key => Object.hasOwn(b, key) && deepEqual(a[key], b[key]))
}

function summarizeWithRule(setting, beforeValue, afterValue, rule) {
  if (!rule) {
    return Object.freeze({
      setting,
      redacted: true,
      previous: hasPresentValue(beforeValue) ? REDACTED : null,
      next: hasPresentValue(afterValue) ? REDACTED : null,
    })
  }
  const prevSafe = beforeValue === undefined || beforeValue === null ? null : rule.safe(beforeValue)
  const nextSafe = afterValue === undefined || afterValue === null ? null : rule.safe(afterValue)
  if (prevSafe === undefined || nextSafe === undefined) {
    return Object.freeze({
      setting,
      redacted: true,
      previous: hasPresentValue(beforeValue) ? REDACTED : null,
      next: hasPresentValue(afterValue) ? REDACTED : null,
    })
  }
  return Object.freeze({
    setting,
    redacted: false,
    previous: prevSafe,
    next: nextSafe,
  })
}

// Safely summarizes previous and new identity settings without ever exposing secret values.
export class ConfigChangeSummary {
  static forRealm(before, after) {
    if (!isPlainObject(before) || !isPlainObject(after)) {
      throw new TypeError('Geçersiz kimlik alanı yapılandırması')
    }
    const changes = []
    const keys = new Set([...Object.keys(before), ...Object.keys(after)])
    for (const key of [...keys].sort()) {
      if (key === 'identityProviders') {
        if (!deepEqual(before.identityProviders, after.identityProviders)) {
          changes.push(...ConfigChangeSummary.#providerListChanges(before.identityProviders, after.identityProviders))
        }
        continue
      }
      if (STRUCTURAL_REALM_KEYS.has(key)) continue
      const prevVal = before[key]
      const nextVal = after[key]
      if (deepEqual(prevVal, nextVal)) continue
      if (isPlainObject(prevVal) || isPlainObject(nextVal)) {
        const left = isPlainObject(prevVal) ? prevVal : {}
        const right = isPlainObject(nextVal) ? nextVal : {}
        const subKeys = new Set([...Object.keys(left), ...Object.keys(right)])
        for (const sub of [...subKeys].sort()) {
          if (deepEqual(left[sub], right[sub])) continue
          changes.push(summarizeWithRule(`${key}.${sub}`, left[sub], right[sub], null))
        }
        continue
      }
      changes.push(summarizeWithRule(key, prevVal, nextVal, SAFE_REALM_RULES.get(key) ?? null))
    }
    return Object.freeze(changes)
  }

  static #providerListChanges(beforeList, afterList) {
    const beforeMap = new Map((Array.isArray(beforeList) ? beforeList : [])
      .filter(item => typeof item?.alias === 'string')
      .map(item => [item.alias, item]))
    const afterMap = new Map((Array.isArray(afterList) ? afterList : [])
      .filter(item => typeof item?.alias === 'string')
      .map(item => [item.alias, item]))
    const aliases = new Set([...beforeMap.keys(), ...afterMap.keys()])
    const changes = []
    for (const alias of [...aliases].sort()) {
      const prevProvider = beforeMap.get(alias) ?? {alias, config: {}}
      const nextProvider = afterMap.get(alias) ?? {alias, config: {}}
      for (const item of ConfigChangeSummary.forProvider(prevProvider, nextProvider)) {
        changes.push(Object.freeze({
          ...item,
          setting: `identityProviders.${alias}.${item.setting}`,
        }))
      }
    }
    return changes
  }

  static forProvider(before, after) {
    if (!isPlainObject(before) || !isPlainObject(after)) {
      throw new TypeError('Geçersiz sağlayıcı yapılandırması')
    }
    const changes = []
    const topKeys = new Set([...Object.keys(before), ...Object.keys(after)])
    for (const key of [...topKeys].sort()) {
      if (key === 'alias' || key === 'providerId' || key === 'internalId') continue
      if (key === 'config') continue
      if (deepEqual(before[key], after[key])) continue
      changes.push(summarizeWithRule(key, before[key], after[key], SAFE_PROVIDER_TOP_RULES.get(key) ?? null))
    }
    const beforeConfig = isPlainObject(before.config) ? before.config : {}
    const afterConfig = isPlainObject(after.config) ? after.config : {}
    const configKeys = new Set([...Object.keys(beforeConfig), ...Object.keys(afterConfig)])
    for (const key of [...configKeys].sort()) {
      if (deepEqual(beforeConfig[key], afterConfig[key])) continue
      const rule = SECRET_PROVIDER_CONFIG_KEYS.has(key) ? null : (SAFE_PROVIDER_CONFIG_RULES.get(key) ?? null)
      changes.push(summarizeWithRule(`config.${key}`, beforeConfig[key], afterConfig[key], rule))
    }
    return Object.freeze(changes)
  }
}

function validateChangeItem(item) {
  if (!isPlainObject(item) || typeof item.setting !== 'string' || !item.setting ||
      item.setting.length > 200 || CONTROL.test(item.setting) || typeof item.redacted !== 'boolean') {
    throw new TypeError('Geçersiz yapılandırma özeti')
  }
  if (item.redacted) {
    if (!((item.previous === REDACTED || item.previous === null) &&
          (item.next === REDACTED || item.next === null))) {
      throw new TypeError('Gizli ayar özeti ham değer taşıyamaz')
    }
    return Object.freeze({
      setting: item.setting,
      redacted: true,
      previous: item.previous,
      next: item.next,
    })
  }
  for (const side of [item.previous, item.next]) {
    if (!(side === null || typeof side === 'boolean' || Number.isFinite(side) ||
          (typeof side === 'string' && !CONTROL.test(side) && !SECRET_MARKER.test(side)))) {
      throw new TypeError('Geçersiz yapılandırma özeti')
    }
  }
  return Object.freeze({
    setting: item.setting,
    redacted: false,
    previous: item.previous,
    next: item.next,
  })
}

function validateTarget(target) {
  if (!isPlainObject(target) || typeof target.realm !== 'string' || !target.realm || CONTROL.test(target.realm)) {
    throw new TypeError('Geçersiz yapılandırma hedefi')
  }
  if (target.kind === 'realm') {
    return Object.freeze({kind: 'realm', realm: target.realm})
  }
  if (target.kind === 'identity-provider') {
    if (typeof target.alias !== 'string' || !ALIAS.test(target.alias)) {
      throw new TypeError('Geçersiz sağlayıcı adı')
    }
    const normalized = {kind: 'identity-provider', realm: target.realm, alias: target.alias}
    if (target.organization !== undefined) {
      if (typeof target.organization !== 'string' || !ORGANIZATION_ID.test(target.organization)) {
        throw new TypeError('Geçersiz kurum kimliği')
      }
      normalized.organization = target.organization
    }
    return Object.freeze(normalized)
  }
  throw new TypeError('Geçersiz yapılandırma hedefi')
}

// In-memory store for configuration change audit records. Give a durable store with the same
// append(entry) and list(filter) methods in production.
export class MemoryConfigChangeLog {
  #entries = []
  #ids = new Set()

  has(id) { return this.#ids.has(id) }

  append(entry) {
    if (!isPlainObject(entry) || typeof entry.id !== 'string' || !IDENTIFIER.test(entry.id)) {
      throw new TypeError('Geçersiz değişiklik kaydı')
    }
    if (this.#ids.has(entry.id)) throw new TypeError('Tekrarlanan değişiklik kaydı')
    if (typeof entry.time !== 'string' || !Number.isFinite(Date.parse(entry.time))) {
      throw new TypeError('Geçersiz değişiklik zamanı')
    }
    if (typeof entry.when !== 'string' || !entry.when || CONTROL.test(entry.when)) {
      throw new TypeError('Geçersiz değişiklik zamanı')
    }
    const actor = validActor(entry.actor)
    const target = validateTarget(entry.target)
    if (!Array.isArray(entry.changes) || entry.changes.length === 0) {
      throw new TypeError('Boş değişiklik kaydı')
    }
    const changes = Object.freeze(entry.changes.map(validateChangeItem))
    const stored = Object.freeze({
      id: entry.id,
      time: new Date(Date.parse(entry.time)).toISOString(),
      when: entry.when,
      actor,
      target,
      changes,
    })
    this.#ids.add(stored.id)
    this.#entries.push({seq: this.#entries.length, ms: Date.parse(stored.time), record: stored})
    return stored
  }

  providerChanges({issuer, organization, from, to}) {
    return this.#entries
      .filter(({ms, record}) => ms >= from && ms < to && record.actor.issuer === issuer &&
        record.target.kind === 'identity-provider' && record.target.organization === organization)
      .sort((a, b) => (b.ms - a.ms) || (b.seq - a.seq))
      .map(({record}) => record)
  }

  list({limit = 50, kind, alias, organization, setting, subject, issuer} = {}) {
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_ENTRIES) {
      throw new TypeError('Geçersiz kayıt sınırı')
    }
    return [...this.#entries]
      .filter(({record}) => {
        if (kind !== undefined && record.target.kind !== kind) return false
        if (alias !== undefined && record.target.alias !== alias) return false
        if (organization !== undefined && record.target.organization !== organization) return false
        if (subject !== undefined && record.actor.subject !== subject) return false
        if (issuer !== undefined && record.actor.issuer !== issuer) return false
        if (setting !== undefined && !record.changes.some(change => change.setting === setting)) return false
        return true
      })
      .sort((a, b) => (b.ms - a.ms) || (b.seq - a.seq))
      .slice(0, limit)
      .map(({record}) => record)
  }
}

function makeFormatter(timeZone) {
  return new Intl.DateTimeFormat('tr-TR', {
    day: 'numeric', month: 'long', year: 'numeric', weekday: 'long',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone,
  })
}

function formatInstant(ms, formatter) {
  if (!Number.isFinite(ms)) throw new TypeError('Geçersiz saat')
  const date = new Date(ms)
  if (!Number.isFinite(date.getTime())) throw new TypeError('Geçersiz saat')
  const parts = Object.fromEntries(formatter.formatToParts(date).map(part => [part.type, part.value]))
  return {
    time: date.toISOString(),
    when: `${parts.day} ${parts.month} ${parts.year} ${parts.weekday} ${parts.hour}:${parts.minute}`,
  }
}

function parseRealmPatch(body) {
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

function parseProviderPatch(body) {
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

function safeRealmView(realm) {
  const view = {realm: realm.realm}
  for (const [key, rule] of SAFE_REALM_RULES) {
    if (Object.hasOwn(realm, key)) {
      const safe = rule.safe(realm[key])
      if (safe !== undefined) view[key] = safe
    }
  }
  return Object.freeze(view)
}

function safeProviderView(provider) {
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

const json = (status, body) => new Response(body === undefined ? null : JSON.stringify(body), {
  status,
  headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
})

const ERRORS = {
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

// Client-side HTTP gateway separated from headless UI state. Uses the Keycloak adapter's current
// access token over a trusted origin and never exposes tokens or secrets.
export class IdentityConfigGateway {
  #client
  #endpoint
  #fetch

  constructor(client, {endpoint, fetch = globalThis.fetch} = {}) {
    if (!client || typeof client !== 'object') throw new TypeError('Eksik kimlik bağdaştırıcısı')
    const url = trustedUrl(endpoint, {allowLocalHttp: true})
    if (!url) throw new TypeError('Geçersiz yönetim uç noktası')
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#endpoint = url.href.replace(/\/+$/, '')
    this.#fetch = fetch
  }

  async #request(method, path, {query, body} = {}) {
    const token = this.#client.token
    if (typeof token !== 'string' || !token || CONTROL.test(token)) {
      throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
    }
    const url = new URL(this.#endpoint + path)
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined) url.searchParams.set(key, String(value))
      }
    }
    if (this.#client.token !== token) throw new Error('Oturum değişti')
    const response = await this.#fetch(url.href, {
      method,
      redirect: 'error',
      credentials: 'omit',
      cache: 'no-store',
      headers: {
        authorization: 'Bearer ' + token,
        accept: 'application/json',
        ...(body !== undefined ? {'content-type': 'application/json'} : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })
    if (this.#client.token !== token) throw new Error('Oturum değişti')
    let payload = null
    try { payload = await response.json() } catch { payload = null }
    if (response.status === 401) throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
    if (response.status === 403) throw Object.assign(new Error('Bu işlem için yönetici yetkisi gerekli'), {code: 'FORBIDDEN'})
    if (response.status === 404) throw Object.assign(new Error('Yapılandırma bulunamadı'), {code: 'NOT_FOUND'})
    if (response.status === 400) {
      throw Object.assign(new Error(typeof payload?.error === 'string' ? payload.error : 'Geçersiz yapılandırma ayarı'), {code: 'INVALID_CONFIG'})
    }
    if (!response.ok) throw new Error('Kimlik yapılandırması hizmeti isteği tamamlamadı')
    return payload
  }

  async history(options = {}) {
    if (!isPlainObject(options) || hasLoginCredentialField(options)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const payload = await this.#request('GET', '/history', {query: options})
    return Array.isArray(payload?.entries) ? payload.entries : []
  }

  async updateRealm(patch) {
    if (!isPlainObject(patch) || hasLoginCredentialField(patch)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    return this.#request('PUT', '/realm', {body: patch})
  }

  async updateProvider(alias, patch) {
    if (typeof alias !== 'string' || !ALIAS.test(alias)) throw new TypeError('Geçersiz sağlayıcı adı')
    if (!isPlainObject(patch) || hasLoginCredentialField(patch) ||
        (isPlainObject(patch.config) && hasLoginCredentialField(patch.config))) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    return this.#request('PUT', '/providers/' + encodeURIComponent(alias), {body: patch})
  }
}

// Headless UI controller for identity configuration management and change history.
// Separated from the Keycloak adapter; never accepts passwords or keeps tokens/secrets in state.
export class IdentityConfigPanel {
  #auth
  #gateway
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', entries: Object.freeze([])})
  #pending = null

  constructor(auth, gateway) {
    if (!auth || typeof auth.authorize !== 'function' || typeof auth.subscribe !== 'function' ||
        typeof auth.ticket !== 'function' || typeof auth.isCurrent !== 'function') {
      throw new TypeError('Geçersiz kimlik istemcisi')
    }
    for (const method of ['history', 'updateRealm', 'updateProvider']) {
      if (typeof gateway?.[method] !== 'function') throw new TypeError('Eksik yapılandırma geçidi')
    }
    this.#auth = auth
    this.#gateway = gateway
    auth.subscribe(state => {
      if (!state.authenticated && (this.#state.status !== 'idle' || this.#state.entries.length > 0)) {
        this.#publish('idle', [])
      }
    })
  }

  get state() { return this.#state }

  subscribe(listener) {
    if (typeof listener !== 'function') throw new TypeError('Geçersiz dinleyici')
    this.#listeners.add(listener)
    listener(this.#state)
    return () => this.#listeners.delete(listener)
  }

  #publish(status, entries = this.#state.entries) {
    this.#state = Object.freeze({status, entries: Object.freeze([...entries])})
    for (const listener of [...this.#listeners]) listener(this.#state)
  }

  #fail() {
    if (this.#auth.state?.authenticated) this.#publish('error')
    else this.#publish('idle', [])
  }

  #exclusive(task) {
    if (this.#pending) return Promise.reject(new Error('Başka işlem sürüyor'))
    const run = task().finally(() => { this.#pending = null })
    this.#pending = run
    return run
  }

  load(options = {}) {
    if (arguments.length > 1 || !isPlainObject(options) || hasLoginCredentialField(options)) {
      return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    }
    return this.#exclusive(async () => {
      this.#publish('loading')
      try {
        await this.#auth.authorize()
        const ticket = this.#auth.ticket()
        const entries = await this.#gateway.history(options)
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', entries)
        return this.#state
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  updateRealm(patch) {
    if (arguments.length !== 1 || !isPlainObject(patch) || hasLoginCredentialField(patch)) {
      return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    }
    return this.#exclusive(async () => {
      this.#publish('updating')
      try {
        await this.#auth.authorize()
        const ticket = this.#auth.ticket()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        const result = await this.#gateway.updateRealm(patch)
        const entries = await this.#gateway.history()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', entries)
        return result.entry
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  updateProvider(alias, patch) {
    if (arguments.length !== 2 || !isPlainObject(patch) || hasLoginCredentialField(patch) ||
        (isPlainObject(patch.config) && hasLoginCredentialField(patch.config))) {
      return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    }
    return this.#exclusive(async () => {
      this.#publish('updating')
      try {
        await this.#auth.authorize()
        const ticket = this.#auth.ticket()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        const result = await this.#gateway.updateProvider(alias, patch)
        const entries = await this.#gateway.history()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', entries)
        return result.entry
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }
}

// Command line check of a realm file, for example before a release:
//   node config-audit.mjs keycloak.json
// The command prints each problem and exits with code 1 when a login record rule is broken.
// Browsers and extension workers have no process object and refuse top-level await,
// so the check uses only synchronous Node built-ins and never runs there.
const nodeProcess = globalThis.process
if (typeof nodeProcess?.argv?.[1] === 'string' && typeof nodeProcess.getBuiltinModule === 'function' &&
    typeof import.meta.filename === 'string' &&
    nodeProcess.getBuiltinModule('node:path').resolve(nodeProcess.argv[1]) === import.meta.filename) {
  const {readFileSync} = nodeProcess.getBuiltinModule('node:fs')
  const file = nodeProcess.argv[2] ?? new URL('./keycloak.json', import.meta.url)
  let problems
  try {
    problems = LoginEventRetentionAudit.problems(JSON.parse(readFileSync(file, 'utf8')))
  } catch {
    problems = ['Realm dosyası okunamadı']
  }
  for (const problem of problems) console.error(problem)
  if (problems.length) nodeProcess.exitCode = 1
  else console.log('Giriş kayıtları 25 ay saklanıyor.')
}
