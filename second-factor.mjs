// Decides whether a verified Keycloak token proves the second factor its owner needs.
// It reads only parsed token claims. It never sees a password or a code.
// Keycloak enforces the same rule in the "idpass browser" flow. This check keeps a token
// that skipped the flow out of the app.

const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

export class SecondFactorPolicy {
  #adminRole
  #organizations

  // organizations: {'<idp_tenant>': {secondFactor: true | false}}.
  // A listed organization without secondFactor: true keeps the default rule.
  constructor({adminRole = 'idpass-admin', organizations = {}} = {}) {
    if (typeof adminRole !== 'string' || adminRole === '') throw new TypeError('Geçersiz yönetici rolü')
    if (!organizations || typeof organizations !== 'object' || Array.isArray(organizations)) {
      throw new TypeError('Geçersiz kurum politikası')
    }
    const required = new Set()
    for (const [id, rule] of Object.entries(organizations)) {
      if (!ORGANIZATION_ID.test(id) || !rule || typeof rule !== 'object' || Array.isArray(rule) ||
          Object.keys(rule).some(key => key !== 'secondFactor') || typeof rule.secondFactor !== 'boolean') {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (rule.secondFactor) required.add(id)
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
