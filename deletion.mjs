import {accountOrigin} from './account-origin.mjs'
// Completes an approved account deletion on the server side.
// Keycloak owns the account, the request, the deadline and the protection decision. Nothing here keeps a copy.

// User profile attributes. Only an administrator or a service account may view or change them.
const REQUESTED = 'idpassDeletionRequestedAt'
const VERIFIED = 'idpassDeletionVerifiedAt'
const CANCEL_BEFORE = 'idpassDeletionCancelBefore'
const HOLD = 'idpassDeletionHold'
const deleteLockedAccount = new WeakMap()
const REQUIRED = [REQUESTED, VERIFIED, CANCEL_BEFORE, HOLD]
// Strict UTC instant. A time without a zone would be read as local time.
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/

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
  if (!Number.isFinite(ms)) return undefined
  // A day that does not exist, such as 30 February, must not roll over to another day.
  return new Date(ms).toISOString().slice(0, 19) === list[0].slice(0, 19) ? ms : undefined
}

// Keycloak 26 Admin REST connection for the deletion job. The caller supplies a service account token
// and the per-account lock of the server. Keycloak has no conditional delete, so the lock is the only
// thing that keeps a new protection decision, an approval or a cancellation out while the job runs.
// The same lock must guard every writer of the deletion fields. Reads and the delete exist only inside it.
export class KeycloakDeletionAccounts {
  #base
  #realm
  #issuer
  #token
  #fetch
  #lock

  constructor({url, realm, token, withAccountLock, fetch: fetchImpl = globalThis.fetch} = {}) {
    let base
    try {
      base = accountOrigin({authServerUrl: url, realm})
    } catch {
      throw new TypeError('Geçersiz kimlik sunucusu adresi')
    }
    this.#realm = cleanSegment(realm, 'Geçersiz kimlik alanı')
    if (typeof token !== 'function') throw new TypeError('Geçersiz erişim anahtarı sağlayıcı')
    if (typeof withAccountLock !== 'function') throw new TypeError('Hesap kilidi zorunludur')
    if (typeof fetchImpl !== 'function') throw new TypeError('Geçersiz ağ istemcisi')
    this.#base = base
    this.#issuer = `${base}/realms/${encodeURIComponent(this.#realm)}`
    this.#token = token
    this.#lock = withAccountLock
    this.#fetch = fetchImpl
  }

  get issuer() { return this.#issuer }

  // Runs work while the server holds the lock of this account. The lock key is {issuer, subject}.
  // work receives {issuer, subject, read, remove}. These stop working once the lock is released.
  // The lock may pass {signal}. An aborted signal means the lock was lost and no request is sent.
  async withAccountLock(subject, work) {
    cleanSegment(subject, 'Geçersiz kullanıcı numarası')
    if (typeof work !== 'function') throw new TypeError('Geçersiz iş')
    const issuer = this.#issuer
    let state = 'waiting'
    let done
    let failure
    try {
      await this.#lock(Object.freeze({issuer, subject}), async lease => {
        if (state !== 'waiting') throw new Error('Hesap kilidi geçerli değil')
        state = 'held'
        const held = () => {
          if (state !== 'held' || lease?.signal?.aborted) throw new Error('Hesap kilidi geçerli değil')
        }
        const account = Object.freeze({
          issuer,
          subject,
          read: async () => this.#read(subject, held),
        })
        deleteLockedAccount.set(account, () => this.#request('DELETE', subject, '', held))
        try {
          done = {value: await work(account)}
        } catch (error) {
          failure = {error}
          throw error
        } finally {
          deleteLockedAccount.delete(account)
          state = 'released'
        }
      })
    } catch {
      if (failure) throw failure.error
      throw new Error(done ? 'Hesap kilidi bırakılamadı' : 'Hesap kilidi alınamadı')
    } finally {
      state = 'released'
    }
    if (failure) throw failure.error
    if (!done) throw new Error('Hesap kilidi alınamadı')
    return done.value
  }

  async #request(method, subject, query, held) {
    held()
    const bearer = await this.#token()
    if (typeof bearer !== 'string' || bearer.trim() === '' || /[\s\x00-\x1f\x7f]/.test(bearer)) {
      throw new Error('Kimlik sağlayıcı yetkisi alınamadı')
    }
    // The token may take a while. The lock must still be held when the request leaves.
    held()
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
  async #read(subject, held) {
    const response = await this.#request('GET', subject, '?userProfileMetadata=true', held)
    if (!response) return null
    let user
    try {
      user = await response.json()
    } catch {
      throw new Error('Geçersiz kullanıcı yanıtı')
    }
    if (!user || typeof user !== 'object' || user.id !== subject) throw new Error('Geçersiz kullanıcı yanıtı')
    // Keycloak leaves attributes out when the user has none. Any other shape is a broken record.
    const attributes = user.attributes
    if (attributes !== undefined && attributes !== null && (typeof attributes !== 'object' || Array.isArray(attributes))) {
      throw new Error('Geçersiz kullanıcı yanıtı')
    }
    // Keycloak drops attributes its user profile does not define. Without them a hold would be lost silently.
    const defined = Array.isArray(user.userProfileMetadata?.attributes)
      ? new Set(user.userProfileMetadata.attributes.map(attribute => attribute?.name))
      : new Set()
    if (!REQUIRED.every(name => defined.has(name))) throw new Error('Silme alanları tanımlı değil')
    // A hold field that is present counts, whatever it carries. Even null or an empty list.
    const hold = attributes !== undefined && attributes !== null && Object.hasOwn(attributes, HOLD)
    return Object.freeze({
      issuer: this.#issuer,
      subject,
      requestedAt: time(user, REQUESTED),
      verifiedAt: time(user, VERIFIED),
      cancelBefore: time(user, CANCEL_BEFORE),
      hold,
    })
  }
}

const TIMES = ['requestedAt', 'verifiedAt', 'cancelBefore']

// Deletes an account only when the request is approved, the cancel deadline has passed
// and no protection decision exists. Every read, the last check, the delete and the confirmation
// run inside one per-account lock. Without that lock the job refuses to exist.
export class ApprovedAccountDeletion {
  #accounts
  #now

  constructor({accounts, now = () => Date.now()} = {}) {
    if (!accounts || typeof accounts !== 'object' || typeof accounts.issuer !== 'string') {
      throw new TypeError('Geçersiz hesap bağlantısı')
    }
    if (typeof accounts.withAccountLock !== 'function') throw new TypeError('Hesap kilidi zorunludur')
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
    if (typeof now !== 'number' || !Number.isFinite(now) || now < facts.cancelBefore) return 'not-due'
    return null
  }

  // Broken facts stop the job. A missing hold answer is never read as "no hold".
  async #facts(locked, issuer, subject) {
    const facts = await locked.read()
    if (facts === null) throw new Error('Kullanıcı bulunamadı')
    if (!facts || typeof facts !== 'object' || facts.issuer !== issuer || facts.subject !== subject ||
        typeof facts.hold !== 'boolean') {
      throw new Error('Geçersiz hesap verisi')
    }
    for (const name of TIMES) {
      const value = facts[name]
      if (value !== undefined && (typeof value !== 'number' || !Number.isFinite(value))) {
        throw new Error('Geçersiz hesap verisi')
      }
    }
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

    let entered = false
    let done
    const result = await this.#accounts.withAccountLock(subject, async locked => {
      if (entered) throw new Error('Hesap kilidi geçerli değil')
      entered = true
      const remove = deleteLockedAccount.get(locked) ?? locked?.remove?.bind(locked)
      if (!locked || locked.issuer !== issuer || locked.subject !== subject ||
          typeof locked.read !== 'function' || typeof remove !== 'function') {
        throw new Error('Hesap kilidi geçerli değil')
      }
      let reason = this.#reason(await this.#facts(locked, issuer, subject))
      // The last check right before deleting. Writers of the deletion fields wait on the same lock.
      if (!reason) reason = this.#reason(await this.#facts(locked, issuer, subject))
      if (reason) return (done = Object.freeze({status: 'kept', reason, issuer, subject}))

      await remove()
      if (await locked.read() !== null) throw new Error('Hesap silinemedi')
      return (done = Object.freeze({status: 'deleted', issuer, subject}))
    })
    // A lock that never ran the work, or answered with something else, proves nothing.
    if (!done || result !== done) throw new Error('Hesap kilidi alınamadı')
    return done
  }
}
