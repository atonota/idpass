import {accountOrigin} from './account-origin.mjs'
// Completes an approved account deletion on the server side.
// Keycloak owns the account, the request, the deadline and the protection decision. Nothing here keeps a copy.

// User profile attributes. Only an administrator or a service account may view or change them.
const REQUESTED = 'idpassDeletionRequestedAt'
const VERIFIED = 'idpassDeletionVerifiedAt'
const CANCEL_BEFORE = 'idpassDeletionCancelBefore'
const HOLD = 'idpassDeletionHold'
const REQUIRED = [REQUESTED, VERIFIED, CANCEL_BEFORE, HOLD]
// Strict UTC instant. A time without a zone would be read as local time.
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/

const SEGMENT = /^[A-Za-z0-9._~-]+$/

function cleanSegment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new TypeError(message)
  return value
}

function values(user, name) {
  const raw = user.attributes?.[name]
  if (raw === undefined || raw === null) return []
  return Array.isArray(raw) ? raw : [raw]
}

function time(user, name) {
  const list = values(user, name)
  if (list.length !== 1 || typeof list[0] !== 'string' || !INSTANT.test(list[0])) return undefined
  const ms = Date.parse(list[0])
  return Number.isFinite(ms) ? ms : undefined
}

// Keycloak 26 Admin REST connection for the deletion job. The caller supplies a service account token.
export class KeycloakDeletionAccounts {
  #base
  #realm
  #issuer
  #token
  #fetch

  constructor({url, realm, token, fetch: fetchImpl = globalThis.fetch} = {}) {
    let base
    try {
      base = accountOrigin({authServerUrl: url, realm})
    } catch {
      throw new TypeError('Geçersiz kimlik sunucusu adresi')
    }
    this.#realm = cleanSegment(realm, 'Geçersiz kimlik alanı')
    if (typeof token !== 'function') throw new TypeError('Geçersiz erişim anahtarı sağlayıcı')
    if (typeof fetchImpl !== 'function') throw new TypeError('Geçersiz ağ istemcisi')
    this.#base = base
    this.#issuer = `${base}/realms/${encodeURIComponent(this.#realm)}`
    this.#token = token
    this.#fetch = fetchImpl
  }

  get issuer() { return this.#issuer }

  async #request(method, subject, query = '') {
    const bearer = await this.#token()
    if (typeof bearer !== 'string' || bearer.trim() === '' || /[\s\x00-\x1f\x7f]/.test(bearer)) {
      throw new Error('Kimlik sağlayıcı yetkisi alınamadı')
    }
    let response
    try {
      response = await this.#fetch(`${this.#base}/admin/realms/${encodeURIComponent(this.#realm)}/users/${encodeURIComponent(subject)}${query}`, {
        method,
        redirect: 'error',
        credentials: 'omit',
        cache: 'no-store',
        headers: {authorization: `Bearer ${bearer}`, accept: 'application/json'},
      })
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
    if (response?.status === 401 || response?.status === 403) throw new Error('Kimlik sağlayıcı izin vermedi')
    if (response?.status === 404) return null
    if (!response?.ok) throw new Error('Kimlik sağlayıcı yanıt vermedi')
    return response
  }

  // The deletion facts Keycloak holds for this user, or null when the user does not exist.
  async read(subject) {
    const response = await this.#request('GET', subject, '?userProfileMetadata=true')
    if (!response) return null
    let user
    try {
      user = await response.json()
    } catch {
      throw new Error('Geçersiz kullanıcı yanıtı')
    }
    if (!user || typeof user !== 'object' || user.id !== subject) throw new Error('Geçersiz kullanıcı yanıtı')
    // Keycloak drops attributes its user profile does not define. Without them a hold would be lost silently.
    const defined = Array.isArray(user.userProfileMetadata?.attributes)
      ? new Set(user.userProfileMetadata.attributes.map(attribute => attribute?.name))
      : new Set()
    if (!REQUIRED.every(name => defined.has(name))) throw new Error('Silme alanları tanımlı değil')
    const hold = values(user, HOLD)
    return Object.freeze({
      subject,
      requestedAt: time(user, REQUESTED),
      verifiedAt: time(user, VERIFIED),
      cancelBefore: time(user, CANCEL_BEFORE),
      // Any value, even an empty or unreadable one, counts as a protection decision.
      hold: hold.length > 0,
    })
  }

  // Deletes the user in Keycloak. Keycloak also ends the user's sessions.
  async remove(subject) {
    await this.#request('DELETE', subject)
  }
}

// Deletes an account only when the request is approved, the cancel deadline has passed
// and no protection decision exists. Checks again right before deleting and confirms afterwards.
export class ApprovedAccountDeletion {
  #accounts
  #now

  constructor({accounts, now = () => Date.now()} = {}) {
    if (!accounts || typeof accounts.read !== 'function' || typeof accounts.remove !== 'function' ||
        typeof accounts.issuer !== 'string') {
      throw new TypeError('Geçersiz hesap bağlantısı')
    }
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#accounts = accounts
    this.#now = now
  }

  #reason(facts) {
    if (facts.hold) return 'hold'
    if (facts.requestedAt === undefined) return 'not-requested'
    if (facts.verifiedAt === undefined || facts.verifiedAt < facts.requestedAt) return 'not-approved'
    const now = this.#now()
    // A deadline from an earlier request does not count for this one.
    if (facts.cancelBefore === undefined || facts.cancelBefore <= facts.verifiedAt) return 'not-due'
    if (!Number.isFinite(now) || now < facts.cancelBefore) return 'not-due'
    return null
  }

  async #facts(subject) {
    const facts = await this.#accounts.read(subject)
    if (!facts) throw new Error('Kullanıcı bulunamadı')
    return facts
  }

  // account is {issuer, subject}. The identity is matched by provider address and user id.
  async run(account) {
    if (!account || typeof account !== 'object' || typeof account.issuer !== 'string') {
      throw new TypeError('Geçersiz hesap kimliği')
    }
    const issuer = this.#accounts.issuer
    if (account.issuer !== issuer) throw new Error('Sağlayıcı adresi eşleşmedi')
    const subject = cleanSegment(account.subject, 'Geçersiz kullanıcı numarası')

    let reason = this.#reason(await this.#facts(subject))
    // A protection decision may arrive while the job runs. Read once more just before deleting.
    // Keycloak has no conditional delete, so this narrows the window but cannot close it.
    // The process that writes holds and this job must not run for the same account at once.
    if (!reason) reason = this.#reason(await this.#facts(subject))
    if (reason) return Object.freeze({status: 'kept', reason, issuer, subject})

    await this.#accounts.remove(subject)
    if (await this.#accounts.read(subject)) throw new Error('Hesap silinemedi')
    return Object.freeze({status: 'deleted', issuer, subject})
  }
}
