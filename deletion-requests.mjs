// Lets a signed-in user ask for the deletion of the own account and take the request back in time.
// Nothing here deletes an account or approves a deletion. deletion.mjs owns the delete.
// Keycloak owns the request, the approval, the deadline and the protection decision. Nothing here keeps a copy.

// User profile attributes. Only an administrator or a service account may view or change them.
const REQUESTED = 'idpassDeletionRequestedAt'
const VERIFIED = 'idpassDeletionVerifiedAt'
const CANCEL_BEFORE = 'idpassDeletionCancelBefore'
const FIELDS = [REQUESTED, VERIFIED, CANCEL_BEFORE]
// Strict UTC instant, read the same way as deletion.mjs. A time without a zone would be read as local time.
// This module always writes milliseconds.
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/
const SEGMENT = /^[A-Za-z0-9._~-]+$/
// The clocks of Keycloak and this server may differ by this much.
const CLOCK_SKEW_MS = 60_000
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')

function cleanSegment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new TypeError(message)
  return value
}

function positive(value, message) {
  if (!Number.isSafeInteger(value) || value <= 0) throw new TypeError(message)
  return value
}

function instant(ms) {
  return new Date(ms).toISOString()
}

// A field that is present but unreadable is a broken record. It is never read as "no request".
function time(fields, name) {
  if (!Object.hasOwn(fields, name) || fields[name] === undefined) return undefined
  const value = fields[name]
  if (typeof value !== 'string' || !INSTANT.test(value)) throw new Error('Geçersiz hesap verisi')
  const ms = Date.parse(value)
  // A day that does not exist, such as 30 February, must not roll over to another day.
  if (!Number.isFinite(ms) || instant(ms).slice(0, 19) !== value.slice(0, 19)) throw new Error('Geçersiz hesap verisi')
  return ms
}

function same(a, b) {
  return a.requestedAt === b.requestedAt && a.verifiedAt === b.verifiedAt && a.cancelBefore === b.cancelBefore
}

// Server side requests for the deletion of the caller's own account.
//
// verifyAccessToken(token) is the server's trusted check of a Keycloak access token: signature,
// expiry and token type. It resolves to the verified claims {iss, aud, sub, auth_time}.
//
// provider is the server's trusted Keycloak connection:
//   issuer                                    the realm address
//   read({issuer, subject, signal})           null when the account does not exist, otherwise
//                                             {issuer, subject, fields} with the deletion fields that are set
//   update({issuer, subject, set, remove, signal})
//                                             one atomic change of exactly the named fields. It must leave every
//                                             other attribute as it is and must never create an account.
//
// withAccountLock({issuer, subject}, work) is the same per-account lock that deletion.mjs takes.
// Every read and write here runs inside it, so the deletion job never sees a half-written request.
export class OwnDeletionRequests {
  #verify
  #provider
  #lock
  #issuer
  #audience
  #maxAuthAgeMs
  #cancelWindowMs
  #now

  constructor({verifyAccessToken, provider, withAccountLock, audience, cancelWindowMs, maxAuthAgeMs = 300_000, now = () => Date.now()} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (!provider || typeof provider !== 'object' || typeof provider.issuer !== 'string' || provider.issuer === '' ||
        typeof provider.read !== 'function' || typeof provider.update !== 'function') {
      throw new TypeError('Geçersiz hesap bağlantısı')
    }
    if (typeof withAccountLock !== 'function') throw new TypeError('Hesap kilidi zorunludur')
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#cancelWindowMs = positive(cancelWindowMs, 'Geçersiz iptal süresi')
    this.#maxAuthAgeMs = positive(maxAuthAgeMs, 'Geçersiz yeniden giriş süresi')
    this.#verify = verifyAccessToken
    this.#provider = provider
    this.#issuer = provider.issuer
    this.#lock = withAccountLock
    this.#audience = audience
    this.#now = now
  }

  #clock() {
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now < 0 || now > MAX_MS) throw new Error('Geçersiz saat')
    return now
  }

  // The subject comes from the verified token only. A subject the caller names must be the same one.
  async #caller(input, fresh) {
    if (!input || typeof input !== 'object' || typeof input.token !== 'string' || input.token === '') {
      throw new TypeError('Geçersiz oturum')
    }
    let claims
    try {
      claims = await this.#verify(input.token)
    } catch {
      throw new Error('Oturum doğrulanamadı')
    }
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) throw new Error('Oturum doğrulanamadı')
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (!audiences.includes(this.#audience)) throw new Error('Oturum doğrulanamadı')
    let subject
    try {
      subject = cleanSegment(claims.sub, 'Geçersiz kullanıcı numarası')
    } catch {
      throw new Error('Oturum doğrulanamadı')
    }
    if (input.subject !== undefined && input.subject !== subject) throw new Error('Başka hesap için işlem yapılamaz')
    if (fresh) {
      // Only auth_time proves a new sign-in. A refreshed token has a new iat and an old auth_time.
      const authTime = claims.auth_time
      if (typeof authTime !== 'number' || !Number.isFinite(authTime) || authTime <= 0) {
        throw new Error('Yeniden giriş gerekli')
      }
      const age = this.#clock() - authTime * 1000
      if (age > this.#maxAuthAgeMs || age < -CLOCK_SKEW_MS) throw new Error('Yeniden giriş gerekli')
    }
    return subject
  }

  // Runs work while the server holds the lock of this account. read and update stop working once it is released.
  async #locked(subject, work) {
    const issuer = this.#issuer
    let state = 'waiting'
    let done
    let failure
    try {
      await this.#lock(Object.freeze({issuer, subject}), async lease => {
        if (state !== 'waiting') throw new Error('Hesap kilidi geçerli değil')
        state = 'held'
        const signal = lease?.signal
        const held = () => {
          if (state !== 'held' || signal?.aborted) throw new Error('Hesap kilidi geçerli değil')
        }
        const read = async () => {
          held()
          let account
          try {
            account = await this.#provider.read({issuer, subject, signal})
          } catch {
            throw new Error('Kimlik sağlayıcı yanıt vermedi')
          }
          held()
          if (account === null) return null
          const fields = account?.fields
          if (typeof account !== 'object' || account.issuer !== issuer || account.subject !== subject ||
              !fields || typeof fields !== 'object' || Array.isArray(fields)) {
            throw new Error('Geçersiz hesap verisi')
          }
          return {
            requestedAt: time(fields, REQUESTED),
            verifiedAt: time(fields, VERIFIED),
            cancelBefore: time(fields, CANCEL_BEFORE),
          }
        }
        const update = async (set, remove) => {
          held()
          try {
            await this.#provider.update({issuer, subject, set: Object.freeze(set), remove: Object.freeze(remove), signal})
          } catch {
            throw new Error('Kimlik sağlayıcı yanıt vermedi')
          }
          held()
        }
        // The last check right before a write. Both reads must agree.
        const current = async () => {
          const first = await read()
          const second = await read()
          if ((first === null) !== (second === null) || (first && !same(first, second))) {
            throw new Error('Hesap verisi değişti')
          }
          return second
        }
        try {
          done = {value: await work({current, read, update})}
        } catch (error) {
          failure = {error}
          throw error
        } finally {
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
    // A lock that never ran the work proves nothing.
    if (!done) throw new Error('Hesap kilidi alınamadı')
    return done.value
  }

  #pending(subject, facts, created) {
    return Object.freeze({
      status: 'pending',
      created,
      issuer: this.#issuer,
      subject,
      requestedAt: instant(facts.requestedAt),
      cancelBefore: facts.cancelBefore === undefined ? undefined : instant(facts.cancelBefore),
    })
  }

  // Read an existing request without opening a new one.
  async status(input) {
    const subject = await this.#caller(input, false)
    return this.#locked(subject, async ({read}) => {
      const facts = await read()
      if (facts === null) return Object.freeze({status: 'gone'})
      if (facts.requestedAt === undefined) return Object.freeze({status: 'none'})
      return this.#pending(subject, facts, false)
    })
  }

  // Records one pending request for the caller's own account. input is {token, subject?}.
  // The token must come from a sign-in that just happened. An open request is returned as it is,
  // so asking again never moves the deadline. The approval field is cleared and never set here.
  async request(input) {
    const subject = await this.#caller(input, true)
    return this.#locked(subject, async ({current, read, update}) => {
      const facts = await current()
      if (facts === null) throw new Error('Kullanıcı bulunamadı')
      if (facts.requestedAt !== undefined) return this.#pending(subject, facts, false)

      // A delayed lock or provider read may have outlived the reauthentication.
      if (await this.#caller(input, true) !== subject) throw new Error('Oturum değişti')
      const now = this.#clock()
      const cancelBefore = now + this.#cancelWindowMs
      if (cancelBefore > MAX_MS) throw new Error('Geçersiz saat')
      // An approval or deadline left over from an earlier request must not count for this one.
      await update({[REQUESTED]: instant(now), [CANCEL_BEFORE]: instant(cancelBefore)}, [VERIFIED])
      const saved = await read()
      if (saved === null || saved.requestedAt !== now || saved.cancelBefore !== cancelBefore || saved.verifiedAt !== undefined) {
        throw new Error('Silme talebi kaydedilemedi')
      }
      return this.#pending(subject, saved, true)
    })
  }

  // Takes back the caller's own open request. input is {token, subject?}.
  // It works only while the request is open and the deadline Keycloak holds has not passed.
  // A deleted account stays deleted. Nothing is written for it.
  async cancel(input) {
    const subject = await this.#caller(input, false)
    const issuer = this.#issuer
    return this.#locked(subject, async ({current, read, update}) => {
      const facts = await current()
      if (facts === null) return Object.freeze({status: 'gone', issuer, subject})
      if (facts.requestedAt === undefined) return Object.freeze({status: 'kept', reason: 'not-requested', issuer, subject})
      if (await this.#caller(input, false) !== subject) throw new Error('Oturum değişti')
      if (input.requestedAt !== undefined && input.requestedAt !== instant(facts.requestedAt)) {
        return Object.freeze({status: 'kept', reason: 'request-changed', issuer, subject})
      }
      // A request without a readable deadline cannot prove that it is still in time.
      if (facts.cancelBefore === undefined || this.#clock() >= facts.cancelBefore) {
        return Object.freeze({status: 'kept', reason: 'too-late', issuer, subject})
      }
      await update({}, [...FIELDS])
      const saved = await read()
      if (saved === null || saved.requestedAt !== undefined ||
          saved.verifiedAt !== undefined || saved.cancelBefore !== undefined) {
        throw new Error('Silme talebi iptal edilemedi')
      }
      return Object.freeze({status: 'cancelled', issuer, subject})
    })
  }
}
