// Checks each customer's draft invoice of one month before the draft becomes final.
// Runs as a server job. It never runs in the browser.
//
// The meter wrote a total of unique accounts into each draft. This job counts again from the
// Keycloak events of the month. The two counts are independent of each other.
// - The counts are equal: the draft is marked verified.
// - The counts differ: only that draft is held. The drafts of other customers go on.
// - The count cannot be finished: that draft stays unverified. The drafts of other customers go on.
// A draft becomes final only after it is verified. Final invoices are never changed here.
// Nothing here creates, edits, sends or finalizes an invoice.

const ORGANIZATION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const ID = /^[\w.:\-]{1,255}$/
const MONTH = /^(20\d{2})-(0[1-9]|1[0-2])$/
const PAGE_SIZE = 100
const MAX_PAGES = 1000
const MAX_TOKEN = 8192

const nonEmpty = value => typeof value === 'string' && value !== ''

// Only these messages reach the report. Any other error text may come from a provider.
class AuditError extends Error {}

function monthRange(month) {
  const match = typeof month === 'string' ? MONTH.exec(month) : null
  if (!match) throw new TypeError('Geçersiz ay')
  const year = Number(match[1])
  const index = Number(match[2]) - 1
  // The month runs from its first millisecond (UTC) up to, but not including, the next month.
  return {from: Date.UTC(year, index, 1), to: Date.UTC(year, index + 1, 1)}
}

function cleanDraft(raw, month) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const {id, customer, total, version, status} = raw
  if (!nonEmpty(id) || !ID.test(id) || !nonEmpty(customer) || !ORGANIZATION.test(customer)) return null
  if (raw.month !== month || !['draft', 'final'].includes(status)) return null
  if (!Number.isSafeInteger(total) || total < 0 || !Number.isSafeInteger(version) || version < 0) return null
  return Object.freeze({id, customer, total, version, status})
}

// verifyAccessToken(token) is the server's trusted check of a Keycloak access token: signature,
// expiry and token type. It resolves to the verified claims {iss, aud, azp, sub, realm_access}.
//
// directory.organizationOf(userId) reads the organization of an account from Keycloak on the server.
// It resolves to the organization name, or null.
//
// events.read({customer, from, to, first, max}) reads the sign-in events of one customer with
// from <= time < to. Each event is {id, userId, time}.
//
// drafts is the invoice store:
//   list({month})                              every invoice of the month:
//                                              {id, customer, month, total, version, status: 'draft' | 'final'}
//   verify({id, version, counted})             marks the draft verified
//   hold({id, version, counted, expected})     stops the draft from becoming final
// verify and hold change the draft only while its version is the same. They resolve to true when they change it.
//
// Only a member of the operator organization with the role, through the named application, may run the audit.
export class MeterAudit {
  #verify
  #issuer
  #audience
  #application
  #role
  #operator
  #directory
  #events
  #drafts
  #now
  #running = new Map()

  constructor({verifyAccessToken, issuer, audience, application, role, operator, directory, events, drafts, now = () => Date.now()} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (![issuer, audience, application, role].every(nonEmpty)) throw new TypeError('Eksik yetki ayarı')
    if (!nonEmpty(operator) || !ORGANIZATION.test(operator)) throw new TypeError('Geçersiz işletmeci kurumu')
    if (typeof directory?.organizationOf !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    if (typeof events?.read !== 'function') throw new TypeError('Eksik olay bağlantısı')
    for (const method of ['list', 'verify', 'hold']) {
      if (typeof drafts?.[method] !== 'function') throw new TypeError('Eksik fatura bağlantısı')
    }
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#verify = verifyAccessToken
    this.#issuer = issuer
    this.#audience = audience
    this.#application = application
    this.#role = role
    this.#operator = operator
    this.#directory = directory
    this.#events = events
    this.#drafts = drafts
    this.#now = now
  }

  // Resolves to {month, results}. Each result is one of:
  //   {customer, draft, status: 'verified', counted}
  //   {customer, draft, status: 'mismatch', counted, expected}
  //   {customer, draft, status: 'error', error}
  // Requests for the same month at the same time share one run. Each draft is checked once.
  async audit({token, month} = {}) {
    await this.#caller(token)
    const range = monthRange(month)
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now < 0) throw new Error('Geçersiz saat')
    // Events of an open month are not complete yet.
    if (range.to > now) throw new Error('Ay henüz bitmedi')
    let run = this.#running.get(month)
    if (!run) {
      run = this.#run(month, range).finally(() => this.#running.delete(month))
      this.#running.set(month, run)
    }
    return run
  }

  // Every decision comes from the verified token and from Keycloak. A name the caller sends is never trusted.
  async #caller(token) {
    if (!nonEmpty(token) || token.length > MAX_TOKEN) throw new Error('Oturum doğrulanamadı')
    let claims
    try {
      claims = await this.#verify(token)
    } catch {
      throw new Error('Oturum doğrulanamadı')
    }
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) throw new Error('Oturum doğrulanamadı')
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (!audiences.includes(this.#audience)) throw new Error('Oturum doğrulanamadı')
    if (!nonEmpty(claims.sub) || !ID.test(claims.sub)) throw new Error('Oturum doğrulanamadı')
    if (claims.azp !== this.#application) throw new Error('Bu işlem için yetkiniz yok')
    const roles = claims.realm_access?.roles
    if (!Array.isArray(roles) || !roles.includes(this.#role)) throw new Error('Bu işlem için yetkiniz yok')
    let organization
    try {
      organization = await this.#directory.organizationOf(claims.sub)
    } catch {
      throw new Error('Yetki doğrulanamadı')
    }
    // A customer's own administrator must not check or change any invoice, not even the own one.
    if (organization !== this.#operator) throw new Error('Bu işlem için yetkiniz yok')
    return claims.sub
  }

  async #run(month, range) {
    let rows
    try {
      rows = await this.#drafts.list({month})
    } catch {
      throw new Error('Taslaklar okunamadı')
    }
    if (!Array.isArray(rows)) throw new Error('Taslaklar okunamadı')

    const results = []
    const groups = new Map()
    for (const raw of rows) {
      const draft = cleanDraft(raw, month)
      if (!draft) {
        const customer = nonEmpty(raw?.customer) && ORGANIZATION.test(raw.customer) ? raw.customer : null
        const id = nonEmpty(raw?.id) && ID.test(raw.id) ? raw.id : null
        results.push(Object.freeze({customer, draft: id, status: 'error', error: 'Geçersiz taslak'}))
        continue
      }
      // A final invoice is never touched.
      if (draft.status !== 'draft') continue
      if (!groups.has(draft.customer)) groups.set(draft.customer, [])
      groups.get(draft.customer).push(draft)
    }

    const owners = new Map()
    const organizationOf = userId => {
      if (!owners.has(userId)) owners.set(userId, Promise.resolve().then(() => this.#directory.organizationOf(userId)))
      return owners.get(userId)
    }

    // Each customer is checked on its own. One failure never stops another customer.
    const checks = []
    for (const [customer, list] of groups) {
      if (list.length > 1) {
        for (const draft of list) {
          results.push(Object.freeze({customer, draft: draft.id, status: 'error', error: 'Aynı müşteri için birden çok taslak'}))
        }
        continue
      }
      checks.push(this.#check(list[0], range, organizationOf).catch(error => Object.freeze({
        customer, draft: list[0].id, status: 'error', error: error instanceof AuditError ? error.message : 'Doğrulanamadı',
      })))
    }
    results.push(...await Promise.all(checks))
    results.sort((a, b) => String(a.customer).localeCompare(String(b.customer)) || String(a.draft).localeCompare(String(b.draft)))
    return Object.freeze({month, results: Object.freeze(results)})
  }

  async #check(draft, {from, to}, organizationOf) {
    const {customer} = draft
    const counted = await this.#count(customer, from, to, organizationOf)
    if (counted === draft.total) {
      const applied = await this.#drafts.verify({id: draft.id, version: draft.version, counted})
      if (applied !== true) throw new AuditError('Taslak değişti')
      return Object.freeze({customer, draft: draft.id, status: 'verified', counted})
    }
    const applied = await this.#drafts.hold({id: draft.id, version: draft.version, counted, expected: draft.total})
    if (applied !== true) throw new AuditError('Taslak değişti')
    return Object.freeze({customer, draft: draft.id, status: 'mismatch', counted, expected: draft.total})
  }

  // Counts the unique accounts of one customer. A partial count is never used.
  async #count(customer, from, to, organizationOf) {
    const accounts = new Set()
    const seen = new Map()
    let first = 0
    for (let page = 0; page < MAX_PAGES; page++) {
      const events = await this.#events.read({customer, from, to, first, max: PAGE_SIZE})
      if (!Array.isArray(events) || events.length > PAGE_SIZE) throw new Error('Geçersiz olay listesi')
      if (events.length === 0) return accounts.size
      first += events.length
      for (const event of events) {
        if (!event || typeof event !== 'object' || !nonEmpty(event.id) || !ID.test(event.id)) {
          throw new Error('Geçersiz olay')
        }
        const {id, userId, time} = event
        if (!Number.isSafeInteger(time) || !Number.isFinite(new Date(time).getTime())) {
          throw new Error('Geçersiz olay zamanı')
        }
        // Compare copies across pages before filtering by month or organization.
        const previous = seen.get(id)
        if (previous) {
          if (previous.userId !== userId || previous.time !== time) throw new Error('Çelişkili olay')
          continue
        }
        seen.set(id, {userId, time})
        if (time < from || time >= to) continue
        if (!nonEmpty(userId) || !ID.test(userId)) throw new Error('Geçersiz olay')
        if (accounts.has(userId)) continue
        // Only a known, different owner can safely exclude this account.
        const owner = await organizationOf(userId)
        if (!nonEmpty(owner) || !ORGANIZATION.test(owner)) throw new Error('Kurum doğrulanamadı')
        if (owner === customer) accounts.add(userId)
      }
    }
    throw new Error('Sayım tamamlanamadı')
  }
}
