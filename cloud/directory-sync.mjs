// Keeps organization memberships in Keycloak in step with each corporate directory.
// Runs on a server next to Keycloak, never in the browser.
// A directory connector sends one event per change. The connector signs in to Keycloak
// with its own service account (client credentials) and sends that access token.
// The organization comes from the verified client id and the server's own list, never from the event.
// Only the membership in that organization changes. The Keycloak account itself is never deleted,
// so the same person keeps the memberships of other organizations.
// Every event carries the directory's change number. An older or late event never wins over a newer one.
export const DIRECTORY_SYNC_SCOPE = 'idpass-directory-sync'

const ORGANIZATION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
// The stable directory key, for example an LDAP entryUUID.
const PERSON = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
const USER = /^[A-Za-z0-9-]{1,64}$/
const PAGE_SIZE = 100
const MAX_PAGES = 100
const STATUSES = new Set(['active', 'inactive'])
const EVENT_FIELDS = new Set(['organization', 'person', 'status', 'version'])

function keycloakUrl(value) {
  let url
  try { url = new URL(value) } catch { throw new TypeError('Geçersiz Keycloak adresi') }
  const local = url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if ((!local && url.protocol !== 'https:') || url.username || url.password ||
      url.href.includes('?') || url.href.includes('#')) throw new TypeError('Geçersiz Keycloak adresi')
  return url
}

function plain(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

const validVersion = value => Number.isSafeInteger(value) && value > 0

function eventOf(event, organization) {
  if (!plain(event)) throw new TypeError('Geçersiz dizin olayı')
  for (const key of Object.keys(event)) if (!EVENT_FIELDS.has(key)) throw new TypeError('Geçersiz dizin olayı')
  // The event may name its organization. It must be the organization of the sender.
  if (Object.hasOwn(event, 'organization') && event.organization !== organization) {
    throw new Error('Başka kurum için işlem yapılamaz')
  }
  const {person, status, version} = event
  if (typeof person !== 'string' || !PERSON.test(person)) throw new TypeError('Geçersiz dizin kişisi')
  if (!STATUSES.has(status)) throw new TypeError('Geçersiz üyelik durumu')
  if (!validVersion(version)) throw new TypeError('Geçersiz olay sürümü')
  return {person, status, version}
}

function storedOf(value) {
  if (value === null) return null
  if (!plain(value) || !STATUSES.has(value.status) || !validVersion(value.version)) {
    throw new Error('Geçersiz üyelik kaydı')
  }
  return value
}

const failed = cause => new Error('Üyelik eşitlenemedi', {cause})

export class DirectoryMembershipSync {
  #verify
  #issuer
  #audience
  #scope
  #clients
  #keycloak
  #versions
  #lock

  // verifyAccessToken: checks the signature and the expiry with a JOSE library and Keycloak's keys,
  //   for example jose's jwtVerify with createRemoteJWKSet. It returns the claims or throws.
  // clients: {clientId: {organization, subject}}. Pin each Keycloak service account's sub
  // on the server. A user of the same client may have the same scope and azp.
  // keycloak: see keycloakOrganizationMembers below.
  // versions: the server's own store of the last change number per organization and person.
  //   read({organization, user}) returns {status, version} or null. write({...}) stores one.
  // withMembershipLock: the server's lock for one organization and one person.
  constructor({verifyAccessToken, issuer, audience, scope = DIRECTORY_SYNC_SCOPE, clients, keycloak, versions, withMembershipLock} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Eksik oturum doğrulayıcı')
    if (typeof issuer !== 'string') throw new TypeError('Geçersiz Keycloak adresi')
    keycloakUrl(issuer)
    if (typeof audience !== 'string' || !audience) throw new TypeError('Geçersiz hedef uygulama')
    if (typeof scope !== 'string' || !scope) throw new TypeError('Geçersiz dizin yetkisi')
    if (!plain(clients)) throw new TypeError('Eksik dizin uygulamaları')
    const map = new Map()
    for (const [client, binding] of Object.entries(clients)) {
      if (!client || !plain(binding)) throw new TypeError('Geçersiz dizin uygulaması')
      const {organization, subject} = binding
      if (typeof organization !== 'string' || !ORGANIZATION.test(organization) ||
          typeof subject !== 'string' || !USER.test(subject)) throw new TypeError('Geçersiz dizin uygulaması')
      map.set(client, {organization, subject})
    }
    for (const method of ['person', 'isMember', 'add', 'remove']) {
      if (typeof keycloak?.[method] !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    }
    if (typeof versions?.read !== 'function' || typeof versions?.write !== 'function') throw new TypeError('Eksik sürüm deposu')
    if (typeof withMembershipLock !== 'function') throw new TypeError('Eksik üyelik kilidi')
    this.#verify = verifyAccessToken
    this.#issuer = issuer
    this.#audience = audience
    this.#scope = scope
    this.#clients = map
    this.#keycloak = keycloak
    this.#versions = versions
    this.#lock = withMembershipLock
  }

  // Returns the organization of the verified sender.
  async #sender(token) {
    if (typeof token !== 'string' || !token) throw new Error('Dizin sunucusu doğrulanamadı')
    let claims
    try {
      claims = await this.#verify(token)
    } catch {
      throw new Error('Dizin sunucusu doğrulanamadı')
    }
    const audience = Array.isArray(claims?.aud) ? claims.aud : [claims?.aud]
    if (claims?.iss !== this.#issuer || !audience.includes(this.#audience)) throw new Error('Dizin sunucusu doğrulanamadı')
    const scopes = typeof claims.scope === 'string' ? claims.scope.split(' ') : []
    const client = claims.azp
    if (!scopes.includes(this.#scope) || typeof client !== 'string' || !this.#clients.has(client)) {
      throw new Error('Bu uygulamanın dizin yetkisi yok')
    }
    const {organization, subject} = this.#clients.get(client)
    if (claims.typ !== 'Bearer' || claims.sub !== subject) throw new Error('Dizin sunucusu doğrulanamadı')
    return organization
  }

  // Applies one directory event. Returns {status: 'applied' | 'kept' | 'ignored', ...}.
  async apply({token, event} = {}) {
    const organization = await this.#sender(token)
    const {person, status, version} = eventOf(event, organization)

    let user
    try {
      user = await this.#keycloak.person({organization, key: person})
    } catch (error) {
      throw failed(error)
    }
    if (user === null) return {status: 'ignored', reason: 'unknown-person', organization, person}
    if (typeof user !== 'string' || !USER.test(user)) throw failed(new Error('Geçersiz Keycloak kullanıcısı'))

    return this.#lock({organization, user}, async () => {
      let current
      try {
        current = storedOf(await this.#versions.read({organization, user}))
      } catch (error) {
        throw failed(error)
      }
      if (current && current.version > version) {
        return {status: 'kept', reason: 'stale', organization, person, membership: current.status, version: current.version}
      }
      if (current && current.version === version && current.status !== status) {
        throw new Error('Aynı sürümde farklı üyelik durumu')
      }
      try {
        // The number is stored first. A late event is then refused even if Keycloak fails below.
        // Sending the same event again finishes the Keycloak step.
        await this.#versions.write({organization, user, status, version})
        if (status === 'active') await this.#keycloak.add({organization, user})
        else await this.#keycloak.remove({organization, user})
        const member = await this.#keycloak.isMember({organization, user})
        const saved = storedOf(await this.#versions.read({organization, user}))
        if (member !== (status === 'active') || saved?.version !== version || saved.status !== status) {
          throw new Error('Üyelik durumu doğrulanamadı')
        }
      } catch (error) {
        throw failed(error)
      }
      return {status: 'applied', organization, person, membership: status, version}
    })
  }
}

// Keycloak 26 Organizations admin API.
// organizations: {organization: {id, federation}}. id is the Keycloak organization id.
// federation is the id of the organization's LDAP user federation. A person is found only among
// the accounts that this federation imported, so one directory cannot reach another directory's people.
// accessToken: returns the admin access token of the server's own service account.
// That account needs the manage-users and view-users rights.
export function keycloakOrganizationMembers({baseUrl, realm, organizations, accessToken, fetch = globalThis.fetch, keyAttribute = 'LDAP_ID'} = {}) {
  const root = keycloakUrl(baseUrl)
  if (typeof realm !== 'string' || !ORGANIZATION.test(realm)) throw new TypeError('Geçersiz Keycloak alanı')
  if (!plain(organizations)) throw new TypeError('Eksik kurum listesi')
  for (const [name, value] of Object.entries(organizations)) {
    if (!ORGANIZATION.test(name) || !USER.test(value?.id ?? '') || !USER.test(value?.federation ?? '')) throw new TypeError('Geçersiz kurum listesi')
  }
  if (typeof accessToken !== 'function' || typeof fetch !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
  if (typeof keyAttribute !== 'string' || !PERSON.test(keyAttribute)) throw new TypeError('Geçersiz dizin anahtarı')

  const admin = `${root.href.replace(/\/+$/, '')}/admin/realms/${encodeURIComponent(realm)}`
  const orgOf = organization => {
    if (!Object.hasOwn(organizations, organization)) throw new Error('Kurum bulunamadı')
    return organizations[organization]
  }
  const call = async (path, init = {}) => {
    const token = await accessToken()
    return fetch(`${admin}${path}`, {
      ...init,
      redirect: 'error',
      headers: {authorization: `Bearer ${token}`, accept: 'application/json', ...init.headers},
    })
  }
  const membersOf = (organization, user) => {
    if (typeof user !== 'string' || !USER.test(user)) throw new TypeError('Geçersiz Keycloak kullanıcısı')
    return `/organizations/${encodeURIComponent(orgOf(organization).id)}/members`
  }

  return Object.freeze({
    async person({organization, key}) {
      const {federation} = orgOf(organization)
      if (typeof key !== 'string' || !PERSON.test(key)) throw new TypeError('Geçersiz dizin kişisi')
      // Keycloak filters by attribute across federations and may cap the page size.
      // Only an empty page proves we have checked every match for ambiguity.
      let first = 0
      let found = null
      for (let page = 0; page < MAX_PAGES; page++) {
        const query = new URLSearchParams({
          q: `${keyAttribute}:${key}`, exact: 'true', briefRepresentation: 'false',
          first: String(first), max: String(PAGE_SIZE),
        })
        const response = await call(`/users?${query}`)
        if (response.status !== 200) throw new Error('Keycloak kişi araması başarısız')
        const list = await response.json()
        if (!Array.isArray(list) || list.length > PAGE_SIZE) throw new Error('Keycloak kişi araması başarısız')
        if (list.length === 0) return found
        first += list.length
        for (const user of list) {
          const value = user?.attributes?.[keyAttribute]
          if (user?.federationLink !== federation || !Array.isArray(value) || value.length !== 1 || value[0] !== key) continue
          if (found !== null) throw new Error('Dizin anahtarı birden çok hesapta var')
          if (typeof user.id !== 'string' || !USER.test(user.id)) throw new Error('Geçersiz Keycloak kullanıcısı')
          found = user.id
        }
      }
      throw new Error('Keycloak kişi araması tamamlanamadı')
    },
    async isMember({organization, user}) {
      const response = await call(`${membersOf(organization, user)}/${encodeURIComponent(user)}`)
      if (response.status === 200) return true
      if (response.status === 404) return false
      throw new Error('Keycloak üyelik okuması başarısız')
    },
    async add({organization, user}) {
      const response = await call(membersOf(organization, user), {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify(user),
      })
      // 409: the person is already a member.
      if (response.status !== 201 && response.status !== 409) throw new Error('Keycloak üyelik eklemesi başarısız')
    },
    async remove({organization, user}) {
      const response = await call(`${membersOf(organization, user)}/${encodeURIComponent(user)}`, {method: 'DELETE'})
      // 404: the membership is already closed.
      if (response.status !== 204 && response.status !== 404) throw new Error('Keycloak üyelik kapatması başarısız')
    },
  })
}
