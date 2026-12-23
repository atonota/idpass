// Suggests a sign-in option from the domain of a typed e-mail address.
// The suggestion is only a hint for the login screen. It never proves who the user is and
// never grants access to an organization. Keycloak and the provider still verify the user,
// and the organization comes only from the verified token.
//
// Verified domains come from the provider records the app reads from Keycloak. A record lists
// the domains of the Keycloak organization it is linked to, in the shape of Keycloak's
// OrganizationDomainRepresentation: {name, verified}. Only a domain with verified: true counts.
// When the record also sets config['kc.org.domain'], only that verified domain counts.

// Plain ASCII host names only. A look-alike letter from another alphabet never matches.
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/
const ALIAS = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

export class DomainLogin {
  // Returns the domain in lower case, or null when the text is not a usable domain.
  static domain(value) {
    if (typeof value !== 'string') return null
    if (!/^[A-Za-z0-9.-]+$/.test(value)) return null
    const name = value.toLowerCase()
    if (name.length === 0 || name.length > 253) return null
    const labels = name.split('.')
    if (labels.length < 2 || labels.some(label => !LABEL.test(label))) return null
    return name
  }

  // Returns the domain part of an e-mail address, or null.
  static domainOf(email) {
    if (typeof email !== 'string') return null
    const text = email.trim()
    if (/\s/.test(text)) return null
    const at = text.lastIndexOf('@')
    if (at < 1 || at !== text.indexOf('@')) return null
    return DomainLogin.domain(text.slice(at + 1))
  }

  // Verified domains of one provider record. Unverified or malformed domains are skipped.
  static verifiedDomains(record) {
    const list = Array.isArray(record?.domains) ? record.domains : []
    const verified = new Set()
    for (const item of list) {
      if (!item || typeof item !== 'object' || item.verified !== true) continue
      const name = DomainLogin.domain(item.name)
      if (name) verified.add(name)
    }
    const linked = record?.config && typeof record.config === 'object' ? record.config['kc.org.domain'] : undefined
    if (linked === undefined) return verified
    const only = DomainLogin.domain(linked)
    return only && verified.has(only) ? new Set([only]) : new Set()
  }

  #owners = new Map()

  // records: provider records. visible: aliases the login screen may offer.
  constructor(records, visible) {
    const ambiguous = new Set()
    for (const record of Array.isArray(records) ? records : []) {
      const alias = record?.alias
      if (typeof alias !== 'string' || !ALIAS.test(alias) || !visible.has(alias)) continue
      for (const name of DomainLogin.verifiedDomains(record)) {
        const owner = this.#owners.get(name)
        if (owner !== undefined && owner !== alias) ambiguous.add(name)
        else this.#owners.set(name, alias)
      }
    }
    // Two providers claim the same domain. Nothing is suggested for it.
    for (const name of ambiguous) this.#owners.delete(name)
    Object.freeze(this)
  }

  // The provider alias for this address, or null. Only an exact domain match counts.
  // A similar spelling, a subdomain or a longer name never matches.
  providerFor(email) {
    const name = DomainLogin.domainOf(email)
    if (!name) return null
    return this.#owners.get(name) ?? null
  }
}
