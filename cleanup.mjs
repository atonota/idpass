// Server-side job. Removes sign-ups that idpass marked as temporary and that nobody completed in time.
// The job never talks to Keycloak and never deletes by itself. The host passes an account store with three methods:
//
//   listExpired({realm, createdBefore, after, max})
//     Up to `max` accounts of the realm in a stable id order, starting after the id `after` (null on the first page).
//     Paging by id keeps the position when accounts disappear between two pages.
//   get({realm, id})
//     The current account, or null when it no longer exists.
//   removeIfEligible({realm, id, createdTimestamp, createdBefore})
//     Checks the rule of isExpiredTemporarySignup and the exact createdTimestamp against the live account, and removes
//     the account, in ONE transaction. Resolves true only when it removed the account, false when the check failed.
//     A read followed by an unconditional delete does not satisfy this contract.
//
// An account is {id, realm, temporary, emailVerified, empty, createdTimestamp}. The host sets these fields itself:
//   temporary  true only when the idpass sign-up flow marked the account. A person cannot set or change it.
//   empty      true only when the account has no session, no linked identity, no membership and no consent.
// Everything else is kept: verified accounts, ordinary users, other realms and records the job cannot read with certainty.

const ID = /^[\w.:\-]{1,255}$/
const MAX_PAGE = 1000

const validId = value => typeof value === 'string' && ID.test(value)
const absent = value => value === undefined || value === null

// The single eligibility rule. Store adapters must apply the same rule inside removeIfEligible.
export function isExpiredTemporarySignup(account, {realm, createdBefore}) {
  return account !== null && typeof account === 'object' &&
    validId(account.id) && validId(realm) && account.realm === realm &&
    account.temporary === true && account.emailVerified === false && account.empty === true &&
    absent(account.federationLink) && absent(account.serviceAccountClientId) &&
    Number.isSafeInteger(account.createdTimestamp) && account.createdTimestamp > 0 &&
    Number.isSafeInteger(createdBefore) && account.createdTimestamp <= createdBefore
}

export class TemporarySignupCleanup {
  #accounts
  #realm
  #maxAge
  #now
  #pageSize

  constructor(accounts, {realm, maxAge, now = () => Date.now(), pageSize = 100} = {}) {
    for (const name of ['listExpired', 'get', 'removeIfEligible']) {
      if (typeof accounts?.[name] !== 'function') throw new TypeError('Geçersiz hesap deposu')
    }
    if (!validId(realm)) throw new TypeError('Geçersiz alan adı')
    if (!Number.isSafeInteger(maxAge) || maxAge <= 0) throw new TypeError('Geçersiz bekleme süresi')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    if (!Number.isInteger(pageSize) || pageSize <= 0 || pageSize > MAX_PAGE) throw new TypeError('Geçersiz sayfa boyu')
    this.#accounts = accounts
    this.#realm = realm
    this.#maxAge = maxAge
    this.#now = now
    this.#pageSize = pageSize
  }

  // Accounts created at or before this time are expired. Read the clock again before every decision.
  #limit() {
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now <= this.#maxAge) throw new Error('Saat okunamadı')
    return now - this.#maxAge
  }

  async #candidates() {
    const realm = this.#realm
    const createdBefore = this.#limit()
    const seen = new Set()
    const candidates = []
    for (let after = null; ;) {
      const page = await this.#accounts.listExpired({realm, createdBefore, after, max: this.#pageSize})
      if (!Array.isArray(page) || page.length > this.#pageSize) throw new Error('Hesap listesi okunamadı')
      for (const account of page) {
        // A repeated or unreadable id means the position is lost. Stop before any removal.
        if (!validId(account?.id) || seen.has(account.id)) throw new Error('Hesap listesi tutarsız')
        seen.add(account.id)
        if (isExpiredTemporarySignup(account, {realm, createdBefore})) candidates.push({id: account.id, createdTimestamp: account.createdTimestamp})
      }
      if (page.length < this.#pageSize) return candidates
      after = page.at(-1).id
    }
  }

  async run() {
    const realm = this.#realm
    const removed = [], kept = []
    for (const {id, createdTimestamp} of await this.#candidates()) {
      // Read again. The person may have verified, signed in or left since the list was read.
      const current = await this.#accounts.get({realm, id})
      if (current === null || current === undefined) continue
      const createdBefore = this.#limit()
      if (current.id !== id || current.createdTimestamp !== createdTimestamp || !isExpiredTemporarySignup(current, {realm, createdBefore})) {
        kept.push(id)
        continue
      }
      // The store decides again at the moment of removal. A lost race keeps the account.
      const done = await this.#accounts.removeIfEligible({realm, id, createdTimestamp, createdBefore})
      if (typeof done !== 'boolean') throw new Error('Silme sonucu okunamadı')
      if (done) removed.push(id)
      else kept.push(id)
    }
    return Object.freeze({removed: Object.freeze(removed), kept: Object.freeze(kept)})
  }
}
