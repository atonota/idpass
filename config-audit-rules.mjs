// Shared limits, patterns and setting rules for identity configuration audit.
// Decides which settings are safe to show and which are secret. Holds no state.

export const ADMIN_ROLE = 'idpass-admin'
export const ORG_AUDITOR_ROLE = 'idpass-org-auditor'
export const REDACTED = '[redacted]'

export const MAX_ENTRIES = 100
export const MAX_DURATION_SECONDS = 31_536_000
export const MAX_COUNT = 1_000
export const MAX_QUICK_LOGIN_MS = 600_000
// Login records are kept for 25 months (decision of 26 December 2026). 5651 sayılı kanun asks for
// the IP address and time of each login. 762 days cover the longest 25 calendar months.
export const LOGIN_EVENTS_EXPIRATION_SECONDS = 65_836_800
// Only these Keycloak accounts may read stored login events. They are service accounts of idpass jobs.
export const LOGIN_EVENT_READERS = Object.freeze(['service-account-idpass-alerts', 'service-account-idpass-config-admin'])
export const EVENT_READ_ROLES = new Set(['view-events', 'manage-events', 'realm-admin'])
export const CONTROL = /[\u0000-\u001f\u007f]/
export const ALIAS = /^[a-z0-9][a-z0-9_-]{0,63}$/i
export const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
export const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
export const LOCALE_CODE = /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})?$/
export const FLOW_ALIAS = /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,99}$/
export const ENV_PLACEHOLDER = /\$\{(?!vault\.)([A-Za-z_][A-Za-z0-9_]*):([^}]*)\}/g
export const SECRET_MARKER = /\$\{vault\.|-----BEGIN |^Bearer\s+/i
export const LOGIN_CREDENTIAL_KEY = /^(?:password|passcode|otp|totp|accesstoken|idtoken|refreshtoken|sessionid|sessionkey)$/i

export function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return (proto === Object.prototype || proto === null) && Object.getOwnPropertySymbols(value).length === 0
}

export function hasLoginCredentialField(value) {
  if (!value || typeof value !== 'object') return false
  return Object.keys(value).some(key => LOGIN_CREDENTIAL_KEY.test(key.replace(/[_-\s]/g, '')))
}

export function trustedUrl(rawUrl, {allowLocalHttp = false} = {}) {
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

export function realmNameFromIssuer(issuer) {
  const url = new URL(realmIssuer(issuer))
  const match = /^\/realms\/([^/]+)$/.exec(url.pathname)
  const realm = match ? decodeURIComponent(match[1]) : ''
  if (!realm || realm === '.' || realm === '..' || CONTROL.test(realm)) {
    throw new TypeError('Geçersiz kimlik alanı')
  }
  return realm
}

export function validActor(actor) {
  if (!isPlainObject(actor)) throw new TypeError('Geçersiz yönetici kimliği')
  const issuer = realmIssuer(actor.issuer)
  if (typeof actor.subject !== 'string' || !IDENTIFIER.test(actor.subject)) {
    throw new TypeError('Geçersiz yönetici kimliği')
  }
  return Object.freeze({issuer, subject: actor.subject})
}

export const intRange = (min, max, error) => ({
  error,
  parse(value) {
    if (!Number.isInteger(value) || value < min || value > max) throw new TypeError(error)
    return value
  },
  safe(value) {
    return Number.isInteger(value) && value >= min && value <= max ? value : undefined
  },
})

export const boolRule = (error = 'Geçersiz yapılandırma ayarı') => ({
  error,
  parse(value) {
    if (typeof value !== 'boolean') throw new TypeError(error)
    return value
  },
  safe(value) {
    return typeof value === 'boolean' ? value : undefined
  },
})

export const enumRule = (allowed, error = 'Geçersiz yapılandırma ayarı') => ({
  error,
  parse(value) {
    if (typeof value !== 'string' || !allowed.includes(value)) throw new TypeError(error)
    return value
  },
  safe(value) {
    return typeof value === 'string' && allowed.includes(value) ? value : undefined
  },
})

export const cleanStringRule = ({max = 255, pattern, error = 'Geçersiz yapılandırma ayarı'} = {}) => ({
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

export const urlRule = ({allowLocalEntity = false, error = 'Geçersiz bağlantı adresi'} = {}) => ({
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

export const DURATION_RULE = intRange(1, MAX_DURATION_SECONDS, 'Geçersiz oturum süresi')
export const COUNT_RULE = intRange(1, MAX_COUNT, 'Geçersiz sınır değeri')
export const ZEROABLE_COUNT_RULE = intRange(0, MAX_COUNT, 'Geçersiz sınır değeri')
export const QUICK_LOGIN_RULE = intRange(0, MAX_QUICK_LOGIN_MS, 'Geçersiz bekleme süresi')
export const BOOL_RULE = boolRule()
// History shows any earlier value, for example the old 7 days. A change may only set the 25-month value.
export const EVENTS_EXPIRATION_VIEW_RULE = intRange(1, 10 * MAX_DURATION_SECONDS, 'Geçersiz giriş kaydı süresi')
export const EVENTS_EXPIRATION_WRITE_RULE = intRange(LOGIN_EVENTS_EXPIRATION_SECONDS, LOGIN_EVENTS_EXPIRATION_SECONDS,
  'Giriş kayıtları 25 ay saklanmalı')

export const REALM_DURATION_KEYS = [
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

export const REALM_BOOL_KEYS = [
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

export const SAFE_REALM_RULES = new Map([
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
export const PROTECTED_REALM_KEYS = new Set([
  'eventsEnabled',
  'adminEventsEnabled',
  'adminEventsDetailsEnabled',
])
export const WRITABLE_REALM_RULES = new Map(
  [...SAFE_REALM_RULES.entries()]
    .filter(([key]) => !PROTECTED_REALM_KEYS.has(key))
    .map(([key, rule]) => key === 'sslRequired'
      ? [key, enumRule(['all', 'external'], 'Geçersiz TLS kuralı')]
      : key === 'eventsExpiration' ? [key, EVENTS_EXPIRATION_WRITE_RULE] : [key, rule]),
)

export const roleNames = value => Array.isArray(value) ? value.filter(item => typeof item === 'string') : []

export const SAFE_PROVIDER_TOP_RULES = new Map([
  ['enabled', BOOL_RULE],
  ['hideOnLogin', BOOL_RULE],
  ['trustEmail', BOOL_RULE],
  ['storeToken', BOOL_RULE],
  ['linkOnly', BOOL_RULE],
  ['displayName', cleanStringRule({max: 100, error: 'Geçersiz sağlayıcı adı'})],
  ['firstBrokerLoginFlowAlias', cleanStringRule({max: 100, pattern: FLOW_ALIAS, error: 'Geçersiz giriş akışı'})],
])

export const PROVIDER_URL_KEYS = [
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

export const PROVIDER_SAFE_CONFIG_STRING_KEYS = [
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

export const SAFE_PROVIDER_CONFIG_RULES = new Map([
  ...PROVIDER_URL_KEYS.map(key => [key, urlRule()]),
  ['entityId', urlRule({allowLocalEntity: true})],
  ...PROVIDER_SAFE_CONFIG_STRING_KEYS.map(key => [key, cleanStringRule({max: 255})]),
])

// Editable provider secret settings. Their raw values are written only to Keycloak and never exposed.
export const SECRET_PROVIDER_CONFIG_KEYS = new Set([
  'clientSecret',
  'signingCertificate',
  'privateKey',
  'encryptionPublicKey',
  'publicKeySignatureVerifier',
  'bindCredential',
])

export const STRUCTURAL_REALM_KEYS = new Set([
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

export function parseSecretValue(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz sağlayıcı sırrı')
  const trimmed = value.trim()
  if (!trimmed || value.length > 16_384 || /^\*+$/.test(trimmed) || /\u0000/.test(value)) {
    throw new TypeError('Geçersiz sağlayıcı sırrı')
  }
  return value
}
