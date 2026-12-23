// Fixed record of enterprise (SAML) sign-in: one organization, one Keycloak identity provider.
// Keycloak checks the SAML answer: its signature and its Issuer against idpEntityId.
// Keycloak then writes idp_tenant from a hardcoded mapper of that provider, never from the answer.
// This record lets the app pick the provider for an organization and refuse a token of another one.

const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const ALIAS = /^[a-z0-9][a-z0-9_-]*$/i
const PLACEHOLDER = /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::([^}]*))?\}/g

export class EnterpriseRegistry {
  #providers = new Map()
  #issuers = new Map()
  #organizations = new Map()

  // entries: {'<organization id>': '<Keycloak identity provider alias>'}.
  constructor(entries = {}) {
    if (!entries || typeof entries !== 'object' || Array.isArray(entries)) throw new TypeError('Geçersiz kurum kaydı')
    for (const [organization, alias] of Object.entries(entries)) {
      if (!ORGANIZATION_ID.test(organization) || typeof alias !== 'string' || !ALIAS.test(alias)) {
        throw new TypeError('Geçersiz kurum kaydı')
      }
      // One provider speaks for one organization only. Otherwise an answer could name either.
      if (this.#organizations.has(alias)) throw new TypeError('Sağlayıcı birden çok kuruma kayıtlı')
      this.#providers.set(organization, alias)
      this.#organizations.set(alias, organization)
    }
    Object.freeze(this)
  }

  // Reads the SAML providers of a realm export and the fixed idp_tenant each one writes.
  // ${NAME:default} values take env[NAME] first, then the default, like Keycloak does at import.
  static fromRealm(realm, env = {}) {
    const resolve = value => typeof value === 'string'
      ? value.replace(PLACEHOLDER, (_, name, fallback) => env[name] ?? fallback ?? '')
      : value
    const entries = Object.create(null)
    const issuers = new Set()
    const byAlias = new Map()
    for (const provider of realm?.identityProviders ?? []) {
      if (provider?.providerId !== 'saml' || provider.enabled !== true) continue
      const issuer = resolve(provider.config?.idpEntityId)
      if (typeof issuer !== 'string' || !issuer.trim() || issuer !== issuer.trim() || issuers.has(issuer)) {
        throw new TypeError('Geçersiz SAML sağlayıcı kimliği')
      }
      issuers.add(issuer)
      byAlias.set(provider.alias, issuer)
      if (provider.config.validateSignature !== 'true' || provider.config.wantAssertionsSigned !== 'true') {
        throw new TypeError('SAML imza denetimi zorunludur')
      }
      const fixed = (realm.identityProviderMappers ?? []).filter(mapper =>
        mapper?.identityProviderAlias === provider.alias &&
        mapper.identityProviderMapper === 'hardcoded-attribute-idp-mapper' &&
        mapper.config?.attribute === 'idp_tenant')
      if (fixed.length !== 1 || fixed[0].config.syncMode !== 'FORCE') {
        throw new TypeError('Kurum sağlayıcısının sabit kuruluşu yok: ' + provider.alias)
      }
      const organization = resolve(fixed[0].config['attribute.value'])
      if (typeof organization !== 'string' || !ORGANIZATION_ID.test(organization)) {
        throw new TypeError('Geçersiz kurum kaydı')
      }
      if (Object.hasOwn(entries, organization)) throw new TypeError('Kuruluş birden çok sağlayıcıya kayıtlı')
      entries[organization] = provider.alias
    }
    const registry = new EnterpriseRegistry(entries)
    registry.#issuers = byAlias
    return registry
  }

  issuerOf(alias) { return this.#issuers.get(alias) }

  matchesProvider(provider, alias, organization, mappers) {
    const issuer = this.issuerOf(alias)
    if (this.organizationOf(alias) !== organization || !issuer || provider?.alias !== alias || provider.providerId !== 'saml' ||
        provider.config?.idpEntityId !== issuer || provider.config.validateSignature !== 'true' ||
        provider.config.wantAssertionsSigned !== 'true') return false
    if (!Array.isArray(mappers)) return false
    const tenant = mappers.filter(item => item?.config?.attribute === 'idp_tenant')
    return tenant.length === 1 && tenant[0].identityProviderAlias === alias &&
      tenant[0].identityProviderMapper === 'hardcoded-attribute-idp-mapper' &&
      tenant[0].config.syncMode === 'FORCE' && tenant[0].config['attribute.value'] === organization
  }

  get aliases() { return [...this.#organizations.keys()] }

  providerFor(organization) {
    return typeof organization === 'string' ? this.#providers.get(organization) : undefined
  }

  organizationOf(alias) {
    return typeof alias === 'string' ? this.#organizations.get(alias) : undefined
  }

  has(alias) { return this.#organizations.has(alias) }
}
