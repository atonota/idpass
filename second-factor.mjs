// Decides whether a verified Keycloak token proves the second factor its owner needs.
// It reads only parsed token claims. It never sees a password or a code.
// Keycloak enforces the same rule in the "idpass browser" flow. This check keeps a token
// that skipped the flow out of the app.

const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const MAX_AUTH_AGE_SECONDS = 604_800
const CREDENTIAL_FIELD = /^(?:password|passcode|secret|clientsecret|token|accesstoken|idtoken|refreshtoken|code|otp|username|email)$/i

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return (proto === Object.prototype || proto === null) && Object.getOwnPropertySymbols(value).length === 0
}

function hasCredentialField(value) {
  if (!value || typeof value !== 'object') return false
  return Object.keys(value).some(key => CREDENTIAL_FIELD.test(key.replace(/[_-\s]/g, '')))
}

export class SecondFactorPolicy {
  #adminRole
  #organizations

  // organizations: {'<idp_tenant>': {secondFactor?: true | false, maxAge?: number}}.
  // A listed organization without secondFactor: true keeps the default rule.
  constructor({adminRole = 'idpass-admin', organizations = {}} = {}) {
    if (typeof adminRole !== 'string' || adminRole === '') throw new TypeError('Geçersiz yönetici rolü')
    if (hasCredentialField(organizations)) throw new TypeError('Doğrudan parola girişi kapalı')
    if (!isPlainObject(organizations)) {
      throw new TypeError('Geçersiz kurum politikası')
    }
    const required = new Set()
    for (const [id, rule] of Object.entries(organizations)) {
      if (hasCredentialField(rule)) throw new TypeError('Doğrudan parola girişi kapalı')
      if (!ORGANIZATION_ID.test(id) || !isPlainObject(rule) ||
          Object.keys(rule).some(key => key !== 'secondFactor' && key !== 'maxAge')) {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (Object.hasOwn(rule, 'secondFactor') && typeof rule.secondFactor !== 'boolean') {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (Object.hasOwn(rule, 'maxAge') && rule.maxAge !== undefined &&
          (!Number.isInteger(rule.maxAge) || rule.maxAge < 1 || rule.maxAge > MAX_AUTH_AGE_SECONDS)) {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (rule.secondFactor === true) required.add(id)
    }
    this.#adminRole = adminRole
    this.#organizations = required
    Object.freeze(this)
  }

  get adminRole() { return this.#adminRole }

  // True when the token owner must prove a second factor at sign-in.
  // The organization is the idp_tenant claim of the token that #verified() accepted.
  required(access) {
    if (!access || typeof access !== 'object') return false
    const roles = access.realm_access?.roles
    if (Array.isArray(roles) && roles.includes(this.#adminRole)) return true
    const organization = access.idp_tenant
    return typeof organization === 'string' && this.#organizations.has(organization)
  }

  // Keycloak reports the password and the authenticator app code as RFC 8176 amr values.
  met(access) {
    if (!this.required(access)) return true
    const amr = Array.isArray(access.amr) ? access.amr : []
    return amr.includes('pwd') && amr.includes('otp')
  }
}
