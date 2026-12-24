// Organization admin: manages only the sign-in connections of their own organization.
// Runs on a server next to Keycloak, never in the browser.
// The admin and the managed organization always come from Keycloak, never from the request.
// The organization is the idp_tenant attribute of the admin's Keycloak user record.
// The EnterpriseRegistry says which identity provider belongs to which organization.
// The admin right has an end that Keycloak keeps. Every management call checks it.
// The answer never carries a secret, a certificate, a password, a code or a token.
import {EnterpriseRegistry} from './enterprise.mjs'
import {recordProviderConfigChange} from './config-audit.mjs'
import {SecondFactorPolicy} from './second-factor.mjs'

export const ORG_ADMIN_ROLE = 'idpass-org-admin'
// End of the admin right. Keycloak keeps it on the admin's user record.
// Only a realm administrator or a service account may view or change it. A login never writes it.
export const ORG_ADMIN_UNTIL = 'idpassOrgAdminUntil'
// Strict UTC instant. A time without a zone would be read as local time.
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/

const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const ALIAS = /^[a-z0-9][a-z0-9_-]*$/i
const CONTROL = /[\u0000-\u001f\u007f]/
// Only these settings are shown and may change. Trust settings such as the issuer,
// the signature checks and the fixed organization mapper stay with the realm owner.
// Shown and changeable: displayName, enabled, hideOnLogin and the two addresses below.
const URL_FIELDS = ['singleSignOnServiceUrl', 'singleLogoutServiceUrl']

const tenantOf = user => {
  const value = user?.attributes?.idp_tenant
  if (Array.isArray(value) && value.length !== 1) return null
  const tenant = Array.isArray(value) ? value[0] : value
  return typeof tenant === 'string' && ORGANIZATION_ID.test(tenant) ? tenant : null
}

// Returns the end of the admin right in milliseconds, or undefined when it is missing or unclear.
const untilOf = user => {
  const raw = user?.attributes?.[ORG_ADMIN_UNTIL]
  const list = raw === undefined || raw === null ? [] : [raw].flat()
  if (list.length !== 1 || typeof list[0] !== 'string' || !INSTANT.test(list[0])) return undefined
  const ms = Date.parse(list[0])
  // A day that does not exist, such as 30 February, must not roll over to another day.
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 19) !== list[0].slice(0, 19)) return undefined
  return ms
}

function plain(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

function httpsUrl(value) {
  if (typeof value !== 'string' || !value || value !== value.trim() || CONTROL.test(value)) return null
  let url
  try { url = new URL(value) } catch { return null }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || !url.hostname) return null
  return url.href
}

// Turns the request body into a clean list of changes. Unknown fields are refused.
function changesOf(body) {
  if (!plain(body)) throw new TypeError('Geçersiz bağlantı ayarı')
  const changes = {}
  const config = {}
  for (const [key, value] of Object.entries(body)) {
    if (key === 'organization') continue
    if (key === 'displayName') {
      if (typeof value !== 'string' || !value.trim() || value.length > 100 || CONTROL.test(value)) throw new TypeError('Geçersiz bağlantı adı')
      changes.displayName = value.trim()
    } else if (key === 'enabled' || key === 'hideOnLogin') {
      if (typeof value !== 'boolean') throw new TypeError('Geçersiz bağlantı ayarı')
      changes[key] = value
    } else if (URL_FIELDS.includes(key)) {
      const url = httpsUrl(value)
      if (!url) throw new TypeError('Geçersiz bağlantı adresi')
      config[key] = url
    } else {
      throw new TypeError('Bu ayar değiştirilemez: ' + key)
    }
  }
  if (Object.keys(changes).length === 0 && Object.keys(config).length === 0) throw new TypeError('Değişiklik yok')
  return {changes, config}
}

function view(organization, provider) {
  const connection = {alias: provider.alias, organization, providerId: provider.providerId}
  if (typeof provider.displayName === 'string') connection.displayName = provider.displayName
  connection.enabled = provider.enabled === true
  connection.hideOnLogin = provider.hideOnLogin === true
  for (const key of URL_FIELDS) {
    const url = httpsUrl(provider.config?.[key])
    if (url) connection[key] = url
  }
  return Object.freeze(connection)
}

export class OrganizationConnections {
  #keycloak
  #registry
  #role
  #secondFactor
  #now
  #audit
  #timeZone

  constructor({
    keycloak,
    registry,
    role = ORG_ADMIN_ROLE,
    organizationPolicies = {},
    secondFactor = false,
    now = Date.now,
    audit,
    timeZone = 'Europe/Istanbul',
  }) {
    for (const method of ['accountOf', 'realmRoles', 'user', 'identityProvider', 'identityProviderMappers', 'updateIdentityProvider']) {
      if (typeof keycloak?.[method] !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    }
    if (!(registry instanceof EnterpriseRegistry)) throw new TypeError('Eksik kurum kaydı')
    if (typeof role !== 'string' || !role) throw new TypeError('Geçersiz yönetici rolü')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    if (audit !== undefined && (typeof audit?.append !== 'function' || typeof keycloak?.issuer !== 'string' || !keycloak.issuer)) {
      throw new TypeError('Eksik değişiklik kaydı deposu')
    }
    const organizations = typeof organizationPolicies?.toSecondFactorMap === 'function'
      ? organizationPolicies.toSecondFactorMap()
      : organizationPolicies
    let policy
    let checksSecondFactor = false
    if (secondFactor instanceof SecondFactorPolicy) {
      if (!plain(organizations) || Object.keys(organizations).length > 0) {
        throw new TypeError('Geçersiz ikinci doğrulama kuralı')
      }
      policy = secondFactor
      checksSecondFactor = true
    } else if (typeof secondFactor === 'boolean') {
      policy = secondFactor
        ? new SecondFactorPolicy({adminRole: role, organizations})
        : new SecondFactorPolicy({organizations})
      checksSecondFactor = secondFactor || Object.values(organizations).some(rule => rule?.secondFactor === true)
    } else {
      throw new TypeError('Geçersiz ikinci doğrulama kuralı')
    }
    if (checksSecondFactor && typeof keycloak?.signInMethods !== 'function') {
      throw new TypeError('Eksik Keycloak bağlantısı')
    }
    this.#keycloak = keycloak
    this.#now = now
    this.#registry = registry
    this.#role = role
    this.#secondFactor = policy
    this.#audit = audit
    this.#timeZone = timeZone
  }

  // Returns the admin's organization, or {status} when the token is not enough.
  async #admin(accessToken) {
    const account = await this.#keycloak.accountOf(accessToken)
    if (!account) return {status: 401}
    const roles = await this.#keycloak.realmRoles(account)
    if (!Array.isArray(roles) || !roles.includes(this.#role)) return {status: 403}
    const user = await this.#keycloak.user(account)
    if (user?.enabled === false) return {status: 403}
    const organization = tenantOf(user)
    // The managed organization must be a registered one. A typo or an empty value manages nothing.
    if (!organization || this.#registry.providerFor(organization) === undefined) return {status: 403}
    // A login can change idp_tenant. Only a separate realm role grants administration.
    if (!roles.includes(this.#role + ':' + organization)) return {status: 403}
    if (this.#secondFactor.required({realm_access: {roles}, idp_tenant: organization})) {
      if (typeof this.#keycloak.signInMethods !== 'function') return {status: 403}
      const amr = await this.#keycloak.signInMethods(accessToken, account)
      if (!Array.isArray(amr) || !this.#secondFactor.met({realm_access: {roles}, idp_tenant: organization, amr})) {
        return {status: 403}
      }
    }
    // The right ends at the stored instant. Every call reads it again, so an old token stops working too.
    // A missing or unclear end means no right.
    const until = untilOf(user)
    const now = this.#now()
    if (until === undefined || !Number.isFinite(now) || now >= until) return {status: 403, expired: true}
    return {status: 200, account, organization}
  }

  async #matches(provider, alias, organization) {
    const mappers = await this.#keycloak.identityProviderMappers(alias)
    return this.#registry.matchesProvider(provider, alias, organization, mappers)
  }

  #aliases(organization) {
    return this.#registry.aliases.filter(alias => this.#registry.organizationOf(alias) === organization)
  }

  // Lists only the connections of the admin's own organization.
  async list(accessToken) {
    const admin = await this.#admin(accessToken)
    if (admin.status !== 200) return admin
    const connections = []
    for (const alias of this.#aliases(admin.organization)) {
      const provider = await this.#keycloak.identityProvider(alias)
      if (!await this.#matches(provider, alias, admin.organization)) continue
      connections.push(view(admin.organization, provider))
    }
    return {status: 200, organization: admin.organization, connections}
  }

  // Changes one connection. A provider of another organization is refused before any Keycloak write.
  async update(accessToken, alias, body) {
    const admin = await this.#admin(accessToken)
    if (admin.status !== 200) return admin
    if (typeof alias !== 'string' || !ALIAS.test(alias)) return {status: 404}
    if (this.#registry.organizationOf(alias) !== admin.organization) return {status: 403}
    // A request that names another organization is refused, even for the admin's own provider.
    if (plain(body) && Object.hasOwn(body, 'organization') && body.organization !== admin.organization) return {status: 403}
    let parsed
    try { parsed = changesOf(body) } catch (error) { return {status: 400, error: error.message} }

    const current = await this.#keycloak.identityProvider(alias)
    if (current?.alias !== alias) return {status: 404}
    if (!await this.#matches(current, alias, admin.organization)) return {status: 403}
    const next = {...current, ...parsed.changes, config: {...current.config, ...parsed.config}}
    await this.#keycloak.updateIdentityProvider(alias, next)
    if (this.#audit) {
      await recordProviderConfigChange({
        store: this.#audit,
        actor: {issuer: this.#keycloak.issuer, subject: admin.account},
        alias,
        organization: admin.organization,
        before: current,
        after: next,
        id: `org-cfg-${globalThis.crypto.randomUUID()}`,
        now: this.#now,
        timeZone: this.#timeZone,
      })
    }
    return {status: 200, organization: admin.organization, connection: view(admin.organization, next)}
  }
}

const json = (status, body) => new Response(body === undefined ? null : JSON.stringify(body), {
  status,
  headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
})

const ERRORS = {
  401: 'Giriş gerekli',
  403: 'Bu bağlantıyı yalnız kendi kurumunun yöneticisi yönetir',
  404: 'Bağlantı bulunamadı',
}
const EXPIRED = 'Yönetici yetkisinin süresi doldu'
const errorOf = answer => answer.expired ? EXPIRED : ERRORS[answer.status]

// Web standard request handler.
// GET /organization/connections lists the admin's connections.
// PUT /organization/connections/<alias> changes one of them.
export function organizationConnectionsHandler(connections, {base = '/organization/connections'} = {}) {
  if (typeof connections?.list !== 'function' || typeof connections?.update !== 'function') {
    throw new TypeError('Eksik kurum bağlantıları')
  }
  return async request => {
    const match = /^Bearer ([^\s]+)$/.exec(request.headers.get('authorization') ?? '')
    const path = new URL(request.url).pathname.replace(/\/+$/, '')
    let alias
    if (path === base) alias = null
    else if (path.startsWith(base + '/')) alias = decodeURIComponent(path.slice(base.length + 1))
    else return json(404, {error: ERRORS[404]})
    if (alias === null && request.method !== 'GET') return json(405, {error: 'Yöntem desteklenmiyor'})
    if (alias !== null && request.method !== 'PUT') return json(405, {error: 'Yöntem desteklenmiyor'})
    if (!match) return json(401, {error: ERRORS[401]})
    try {
      if (alias === null) {
        const answer = await connections.list(match[1])
        if (answer.status !== 200) return json(answer.status, {error: errorOf(answer)})
        return json(200, {organization: answer.organization, connections: answer.connections})
      }
      let body
      try { body = await request.json() } catch { return json(400, {error: 'Geçersiz bağlantı ayarı'}) }
      const answer = await connections.update(match[1], alias, body)
      if (answer.status === 400) return json(400, {error: answer.error})
      if (answer.status !== 200) return json(answer.status, {error: errorOf(answer)})
      return json(200, {organization: answer.organization, connection: answer.connection})
    } catch {
      return json(502, {error: 'Kurum bağlantıları şu anda yönetilemiyor'})
    }
  }
}
