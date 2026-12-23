// Closes an organization account in Keycloak when the organization's own identity provider says
// the identity was closed. The notice is a Security Event Token (RFC 8417) pushed over RFC 8935.
// Only a notice signed by the organization's configured provider counts. Only the Keycloak user
// linked to that provider identity and carrying the same organization changes.
// Passwords, codes and tokens are never stored or logged.
const ACCOUNT_DISABLED = 'https://schemas.openid.net/secevent/risc/event-type/account-disabled'
const ACCOUNT_PURGED = 'https://schemas.openid.net/secevent/risc/event-type/account-purged'
const CLOSURE_EVENTS = Object.freeze([ACCOUNT_DISABLED, ACCOUNT_PURGED])
const INVALID = 'Geçersiz kapatma bildirimi'
const NO_STORE = Object.freeze({'cache-control': 'no-store'})

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function nonEmpty(value) {
  return typeof value === 'string' && value !== ''
}

function trustedUrl(raw, message) {
  let url
  try {
    url = new URL(raw)
  } catch {
    throw new TypeError(message)
  }
  if (url.username || url.password || url.search || url.hash ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
    throw new TypeError(message)
  }
  return url
}

// Reads the unverified issuer only to pick the source. The source's verifier then checks everything.
function claimedIssuer(token) {
  const parts = token.split('.')
  if (parts.length !== 3) throw new Error(INVALID)
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    if (!isPlainObject(payload) || !nonEmpty(payload.iss)) throw new Error(INVALID)
    return payload.iss
  } catch {
    throw new Error(INVALID)
  }
}

// SSF complex subject: {format: 'complex', user: {format: 'iss_sub', iss, sub}, tenant: {format: 'opaque', id}}.
function closureSubject(event) {
  const subject = event?.subject
  if (!isPlainObject(subject) || subject.format !== 'complex') throw new Error(INVALID)
  const {user, tenant} = subject
  if (!isPlainObject(user) || user.format !== 'iss_sub' || !nonEmpty(user.iss) || !nonEmpty(user.sub)) {
    throw new Error(INVALID)
  }
  if (!isPlainObject(tenant) || tenant.format !== 'opaque' || !nonEmpty(tenant.id)) throw new Error(INVALID)
  return {issuer: user.iss, subject: user.sub, organization: tenant.id}
}

// Admin REST connection with a service account that holds view-users and manage-users.
export class KeycloakClosureDirectory {
  #base
  #realm
  #token
  #fetch
  #enterprises
  #providerReader

  // token() returns the service account access token. It is read for each request and never kept.
  // enterprises: optional EnterpriseRegistry. A provider listed there has one fixed organization number,
  // written by its hardcoded Keycloak mapper. That number decides the match, not the user's idp_tenant,
  // because idp_tenant is rewritten at each sign-in and names only the last organization.
  constructor({url, realm, token, fetch = globalThis.fetch, enterprises, providerReader} = {}) {
    const base = trustedUrl(url, 'Geçersiz Keycloak adresi')
    if (!nonEmpty(realm) || realm === '.' || realm === '..') throw new TypeError('Geçersiz kimlik alanı')
    if (typeof token !== 'function' || typeof fetch !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    if (enterprises !== undefined && typeof enterprises?.organizationOf !== 'function') throw new TypeError('Geçersiz kurum kaydı')
    this.#base = base.href.replace(/\/+$/, '')
    this.#realm = realm
    this.#token = token
    this.#fetch = fetch
    this.#enterprises = enterprises
    // A separate reader keeps provider access off the user-management service account.
    this.#providerReader = providerReader
  }

  async #call(method, path, {query, body} = {}) {
    const url = new URL(this.#base + '/admin/realms/' + encodeURIComponent(this.#realm) + path)
    for (const [key, value] of Object.entries(query ?? {})) url.searchParams.set(key, String(value))
    const token = await this.#token()
    if (!nonEmpty(token)) throw new Error('Keycloak yetkisi alınamadı')
    const headers = {authorization: 'Bearer ' + token, accept: 'application/json'}
    if (body !== undefined) headers['content-type'] = 'application/json'
    const response = await this.#fetch(url, {
      method, headers, redirect: 'error', credentials: 'omit',
      ...(body === undefined ? {} : {body: JSON.stringify(body)}),
    })
    if (!response?.ok) throw new Error('Keycloak isteği başarısız: ' + (response?.status ?? 'yanıt yok'))
    return response
  }

  async #json(path, query) {
    return (await this.#call('GET', path, {query})).json()
  }

  #user(id) {
    if (!nonEmpty(id) || id === '.' || id === '..') throw new Error('Geçersiz kullanıcı yanıtı')
    return '/users/' + encodeURIComponent(id)
  }

  async #clearTenant(path, user, organization) {
    const latest = await this.#json(path)
    if (latest?.id !== user.id) throw new Error('Geçersiz kullanıcı yanıtı')
    const current = latest.attributes?.idp_tenant
    if (Array.isArray(current) && current.length === 1 && current[0] === organization) {
      const {idp_tenant: _, ...attributes} = latest.attributes
      await this.#call('PUT', path, {body: {attributes}})
      const saved = await this.#json(path)
      if (saved?.id !== user.id || saved.attributes?.idp_tenant?.includes(organization)) {
        throw new Error('Kurum alanı silinemedi')
      }
    }
  }

  // Returns 'closed', 'unlinked' or 'not-found'. An account of another organization counts as not found.
  // An account that also has its own sign-in (password, passkey) is the person's independent account:
  // only the organization link is removed, so its own sign-in and sessions stay.
  // An account that is also linked to another provider (an employee of two organizations) keeps
  // that link: only this organization's link is removed, so sign-in through the other one goes on.
  async close({provider, subject, organization}) {
    if (![provider, subject, organization].every(nonEmpty)) throw new TypeError('Geçersiz kapatma isteği')
    const fixed = this.#enterprises?.organizationOf(provider)
    if (fixed !== undefined && fixed !== organization) return 'not-found'
    if (fixed !== undefined) {
      if (!this.#providerReader) throw new Error('Kurum bağlantısı doğrulanamadı')
      const current = await this.#providerReader.identityProvider(provider)
      const mappers = await this.#providerReader.identityProviderMappers(provider)
      if (!this.#enterprises.matchesProvider(current, provider, organization, mappers)) {
        throw new Error('Kurum bağlantısı değişti')
      }
    }
    const found = await this.#json('/users', {idpAlias: provider, idpUserId: subject, briefRepresentation: false})
    if (!Array.isArray(found)) throw new Error('Geçersiz kullanıcı yanıtı')
    let result = 'not-found'
    for (const candidate of found) {
      const path = this.#user(candidate?.id)
      const links = await this.#json(path + '/federated-identity')
      if (!Array.isArray(links) || !links.some(link => link?.identityProvider === provider && link?.userId === subject)) continue
      const user = await this.#json(path)
      if (!isPlainObject(user) || user.id !== candidate.id || typeof user.enabled !== 'boolean') {
        throw new Error('Geçersiz kullanıcı yanıtı')
      }
      const tenant = user.attributes?.idp_tenant
      const named = Array.isArray(tenant) && tenant.length === 1 && tenant[0] === organization
      if (fixed === undefined && !named) continue
      const others = links.filter(link => nonEmpty(link?.identityProvider) && link.identityProvider !== provider)
      const credentials = await this.#json(path + '/credentials')
      if (!Array.isArray(credentials)) throw new Error('Geçersiz kullanıcı yanıtı')
      if (credentials.length > 0 || others.length > 0) {
        // Keep the fixed link discoverable for retries until its stale tenant is gone.
        if (fixed !== undefined) await this.#clearTenant(path, user, organization)
        await this.#call('DELETE', path + '/federated-identity/' + encodeURIComponent(provider))
        const after = await this.#json(path + '/federated-identity')
        if (!Array.isArray(after) || after.some(link => link?.identityProvider === provider)) {
          throw new Error('Kurum bağlantısı kaldırılamadı')
        }
        if (fixed !== undefined) await this.#clearTenant(path, user, organization)
        result = 'unlinked'
        continue
      }
      // Send the full record back so the update keeps every other field as it was.
      if (user.enabled) await this.#call('PUT', path, {body: {...user, enabled: false}})
      await this.#call('POST', path + '/logout')
      const check = await this.#json(path)
      if (check?.enabled !== false) throw new Error('Hesap kapatılamadı')
      result = 'closed'
    }
    return result
  }
}

// Receives closure notices. sources: [{provider, organization, issuer, audience, verify}].
// verify(token, {issuer, audience, maxTokenAge}) comes from the provider library (jose) with the
// organization's signing keys. It must check the signature, issuer, audience and age, and return {payload}.
export class OrganizationClosures {
  #sources
  #directory
  #maxTokenAge
  #now
  #seen = new Map()
  #listeners = new Set()

  constructor({sources, directory, maxTokenAge = 300, now = () => Date.now()} = {}) {
    if (!Array.isArray(sources) || sources.length === 0) throw new TypeError('Geçersiz kapatma kaynağı')
    if (!directory || typeof directory.close !== 'function') throw new TypeError('Geçersiz hesap dizini')
    if (!Number.isFinite(maxTokenAge) || maxTokenAge <= 0) throw new TypeError('Geçersiz bildirim süresi')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    const keys = new Set()
    this.#sources = sources.map(source => {
      const {provider, organization, issuer, audience, verify} = source ?? {}
      if (![provider, organization, audience].every(nonEmpty) || typeof verify !== 'function') {
        throw new TypeError('Geçersiz kapatma kaynağı')
      }
      if (typeof issuer !== 'string') throw new TypeError('Geçersiz kapatma kaynağı')
      trustedUrl(issuer, 'Geçersiz kapatma kaynağı')
      const key = provider + '\n' + organization
      if (keys.has(key)) throw new TypeError('Kapatma kaynağı iki kez verildi')
      keys.add(key)
      return Object.freeze({provider, organization, issuer, audience, verify})
    })
    this.#directory = directory
    this.#maxTokenAge = maxTokenAge
    this.#now = now
  }

  // listener({provider, organization, result}). No subject, token or personal data is passed.
  subscribe(listener) {
    if (typeof listener !== 'function') throw new TypeError('Geçersiz bildirim dinleyicisi')
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }

  // Checks the notice fully before any account is touched. Throws on any doubt.
  async verify(token) {
    if (!nonEmpty(token)) throw new Error(INVALID)
    const issuer = claimedIssuer(token)
    const candidates = this.#sources.filter(source => source.issuer === issuer)
    if (candidates.length === 0) throw new Error(INVALID)
    for (const source of candidates) {
      let claims
      try {
        claims = (await source.verify(token, {issuer: source.issuer, audience: source.audience, maxTokenAge: this.#maxTokenAge}))?.payload
      } catch {
        continue
      }
      // The library already checked these. Check again so a loose adapter cannot widen the target.
      if (!isPlainObject(claims) || claims.iss !== source.issuer) continue
      const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
      if (!audience.includes(source.audience)) continue
      const now = Math.floor(this.#now() / 1000)
      if (!Number.isFinite(claims.iat) || claims.iat > now + 60 || now - claims.iat > this.#maxTokenAge) continue
      if (!nonEmpty(claims.jti) || !isPlainObject(claims.events)) continue
      const types = Object.keys(claims.events)
      if (types.length !== 1 || !CLOSURE_EVENTS.includes(types[0])) continue
      let target
      try {
        target = closureSubject(claims.events[types[0]])
      } catch {
        continue
      }
      if (target.issuer !== source.issuer || target.organization !== source.organization) continue
      return Object.freeze({
        provider: source.provider, organization: source.organization, subject: target.subject,
        id: source.issuer + '\n' + claims.jti, until: (claims.iat + this.#maxTokenAge) * 1000,
      })
    }
    throw new Error(INVALID)
  }

  // Returns {provider, organization, result}. A repeated notice closes nothing a second time.
  async receive(token) {
    const notice = await this.verify(token)
    const now = this.#now()
    for (const [id, entry] of this.#seen) {
      if (entry.until <= now) this.#seen.delete(id)
    }
    const prior = this.#seen.get(notice.id)
    if (prior) return prior.pending
    const entry = {until: Infinity}
    entry.pending = this.#directory.close({provider: notice.provider, subject: notice.subject, organization: notice.organization})
      .then(result => {
        entry.until = notice.until
        const outcome = Object.freeze({provider: notice.provider, organization: notice.organization, result})
        for (const listener of [...this.#listeners]) {
          try { listener(outcome) } catch {}
        }
        return outcome
      }, error => {
        this.#seen.delete(notice.id)
        throw error
      })
    this.#seen.set(notice.id, entry)
    return entry.pending
  }

  // RFC 8935 push delivery: POST with content type application/secevent+jwt and the token as body.
  async handle(request) {
    const reply = (status, body) => Object.freeze({status, ok: status === 202, headers: NO_STORE,
      ...(body ? {body: Object.freeze(body)} : {})})
    if (!request || typeof request !== 'object') return reply(400, {err: 'invalid_request'})
    if (typeof request.method !== 'string' || request.method.toUpperCase() !== 'POST') return reply(405)
    const headers = request.headers
    const type = typeof headers?.get === 'function' ? headers.get('content-type')
      : Object.entries(headers ?? {}).find(([key]) => key.toLowerCase() === 'content-type')?.[1]
    if (typeof type !== 'string' || type.toLowerCase().split(';')[0].trim() !== 'application/secevent+jwt') {
      return reply(400, {err: 'invalid_request'})
    }
    let token
    try {
      token = typeof request.text === 'function' ? await request.text() : request.body
    } catch {
      return reply(400, {err: 'invalid_request'})
    }
    if (typeof token !== 'string') return reply(400, {err: 'invalid_request'})
    try {
      await this.receive(token.trim())
    } catch (error) {
      if (error?.message === INVALID) return reply(400, {err: 'authentication_failed'})
      // The sender retries a notice that could not be applied.
      return reply(503)
    }
    return reply(202)
  }
}
