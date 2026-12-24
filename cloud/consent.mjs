// Starts a paid plan only after an administrator accepts the price version the server showed.
// The customer and the person come from the server's verified session, never from the request body.
// The price is read again from the server's own price table at the moment of acceptance.
// An acceptance of an older price version, another amount or another currency never starts a tariff.
// The database primary key (customer, plan) keeps one subscription per plan, even for two clicks at once.
// The free start in free.mjs needs no acceptance and is not handled here.
// The saved acceptance moment is also written to the overage grace record in grace.mjs.
// Only usage evaluated at or after that moment can be charged. A new overage starts no second free period.

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const CURRENCY = /^[A-Z]{3}$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
const UNCLEAR = 'Abonelik kaydı doğrulanamadı'

export const SUBSCRIPTIONS_TABLE_SQL = `CREATE TABLE IF NOT EXISTS idpass_subscriptions (
  customer text NOT NULL,
  plan text NOT NULL,
  price_version text NOT NULL,
  amount bigint NOT NULL CHECK (amount > 0),
  currency char(3) NOT NULL,
  accepted_by text NOT NULL,
  accepted_at bigint NOT NULL,
  PRIMARY KEY (customer, plan)
)`
const INSERT_SQL = 'INSERT INTO idpass_subscriptions (customer, plan, price_version, amount, currency, accepted_by, accepted_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING'
const SELECT_SQL = 'SELECT customer, plan, price_version, amount, currency, accepted_by, accepted_at FROM idpass_subscriptions WHERE customer = $1 AND plan = $2'

function segment(value, message) {
  if (typeof value !== 'string' || value.length > 128 || !SEGMENT.test(value) || value === '.' || value === '..') throw new Error(message)
  return value
}

// PostgreSQL returns bigint columns as strings.
function whole(value) {
  return typeof value === 'string' && /^\d{1,15}$/.test(value) ? Number(value) : value
}

// Amounts are whole minor units, for example kuruş.
function price(value, message) {
  if (!value || typeof value !== 'object') throw new Error(message)
  const {version, amount, currency} = value
  segment(version, message)
  if (!Number.isSafeInteger(amount) || amount <= 0) throw new Error(message)
  if (typeof currency !== 'string' || !CURRENCY.test(currency)) throw new Error(message)
  return Object.freeze({version, amount, currency})
}

function subscription(value) {
  if (!value || typeof value !== 'object') throw new Error(UNCLEAR)
  const {version, amount, currency} = price({version: value.priceVersion, amount: value.amount, currency: value.currency}, UNCLEAR)
  const acceptedAt = value.acceptedAt
  if (!Number.isSafeInteger(acceptedAt) || acceptedAt <= 0 || acceptedAt > MAX_MS) throw new Error(UNCLEAR)
  return Object.freeze({
    customer: segment(value.customer, UNCLEAR),
    plan: segment(value.plan, UNCLEAR),
    priceVersion: version,
    amount,
    currency,
    acceptedBy: segment(value.acceptedBy, UNCLEAR),
    acceptedAt,
  })
}

// Writes the approval moment into idpass_overage_grace. The first approval after the first overage is kept.
// A later click never moves it. A customer without an overage row gets no approval written.
export const APPROVE_GRACE_SQL = 'UPDATE idpass_overage_grace SET approved_ms = $2 WHERE customer = $1 AND $2 >= first_overage_ms AND (approved_ms IS NULL OR approved_ms < first_overage_ms)'

export class SqlGraceApproval {
  #query

  constructor({query} = {}) {
    if (typeof query !== 'function') throw new TypeError('Geçersiz veritabanı bağlantısı')
    this.#query = query
  }

  async record({customer, approvedAt} = {}) {
    const name = segment(customer, 'Geçersiz müşteri')
    if (!Number.isSafeInteger(approvedAt) || approvedAt <= 0 || approvedAt > MAX_MS) throw new Error('Geçersiz saat')
    const result = await this.#query(APPROVE_GRACE_SQL, [name, approvedAt])
    if (result?.rowCount !== 0 && result?.rowCount !== 1) throw new Error('Onay kaydı doğrulanamadı')
  }
}

// PostgreSQL store. query(text, values) is a pg style client call, for example pg Pool.query.
// Run SUBSCRIPTIONS_TABLE_SQL once when the database is prepared.
export class SqlSubscriptions {
  #query

  constructor({query} = {}) {
    if (typeof query !== 'function') throw new TypeError('Geçersiz veritabanı bağlantısı')
    this.#query = query
  }

  // {created: true} when this call opened the subscription, otherwise the one already saved.
  async activateOnce(row) {
    const item = subscription(row)
    const values = [item.customer, item.plan, item.priceVersion, item.amount, item.currency, item.acceptedBy, item.acceptedAt]
    const inserted = await this.#query(INSERT_SQL, values)
    if (inserted?.rowCount === 1) return Object.freeze({created: true, subscription: item})
    if (inserted?.rowCount !== 0) throw new Error(UNCLEAR)
    const found = await this.#query(SELECT_SQL, [item.customer, item.plan])
    if (!Array.isArray(found?.rows) || found.rows.length !== 1) throw new Error(UNCLEAR)
    const saved = found.rows[0]
    return Object.freeze({
      created: false,
      subscription: subscription({
        customer: saved.customer,
        plan: saved.plan,
        priceVersion: saved.price_version,
        amount: whole(saved.amount),
        currency: saved.currency,
        acceptedBy: saved.accepted_by,
        acceptedAt: whole(saved.accepted_at),
      }),
    })
  }
}

// prices.current(plan) is the server's price table. It returns {version, amount, currency} or null for an unknown plan.
// isAdmin({customer, userId}) is the server's role table. It returns true only for an administrator of that customer.
// store is SqlSubscriptions in production: activateOnce(row).
// approvals is SqlGraceApproval in production: record({customer, approvedAt}). It is optional.
// now() is the server clock in UTC epoch milliseconds.
export class PaidPlanConsent {
  #prices
  #isAdmin
  #store
  #approvals
  #now

  constructor({prices, isAdmin, store, approvals = null, now = () => Date.now()} = {}) {
    if (!prices || typeof prices.current !== 'function') throw new TypeError('Geçersiz fiyat tablosu')
    if (typeof isAdmin !== 'function') throw new TypeError('Geçersiz yetki tablosu')
    if (!store || typeof store.activateOnce !== 'function') throw new TypeError('Geçersiz abonelik deposu')
    if (approvals !== null && typeof approvals?.record !== 'function') throw new TypeError('Geçersiz onay deposu')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#approvals = approvals
    this.#prices = prices
    this.#isAdmin = isAdmin
    this.#store = store
    this.#now = now
  }

  // customer and userId come from the verified session. shown is the price the page displayed: {version, amount, currency}.
  async accept({customer, userId, plan, shown} = {}) {
    const name = segment(customer, 'Geçersiz müşteri')
    const person = segment(userId, 'Geçersiz kullanıcı')
    const planName = segment(plan, 'Geçersiz plan')
    const seen = price(shown, 'Gösterilen fiyat geçersiz')

    let admin
    try {
      admin = await this.#isAdmin(Object.freeze({customer: name, userId: person}))
    } catch {
      throw new Error('Yetki kaynağı yanıt vermedi')
    }
    if (typeof admin !== 'boolean') throw new Error('Yetki doğrulanamadı')
    if (!admin) throw new Error('Yalnız yönetici ücretli planı başlatabilir')

    let found
    try {
      found = await this.#prices.current(planName)
    } catch {
      throw new Error('Fiyat kaynağı yanıt vermedi')
    }
    if (found === null || found === undefined) throw new Error('Bilinmeyen plan')
    const current = price(found, 'Fiyat doğrulanamadı')
    if (seen.version !== current.version || seen.amount !== current.amount || seen.currency !== current.currency) {
      throw new Error('Onaylanan fiyat güncel değil')
    }

    const now = this.#now()
    if (!Number.isSafeInteger(now) || now <= 0 || now > MAX_MS) throw new Error('Geçersiz saat')
    const row = subscription({customer: name, plan: planName, priceVersion: current.version, amount: current.amount, currency: current.currency, acceptedBy: person, acceptedAt: now})

    let result
    try {
      result = await this.#store.activateOnce(row)
    } catch (error) {
      if (error?.message === UNCLEAR) throw error
      throw new Error('Abonelik deposu yanıt vermedi')
    }
    if (!result || typeof result.created !== 'boolean') throw new Error(UNCLEAR)
    const saved = subscription(result.subscription)
    if (saved.customer !== name || saved.plan !== planName) throw new Error(UNCLEAR)
    if (result.created) {
      for (const key of Object.keys(row)) if (saved[key] !== row[key]) throw new Error(UNCLEAR)
    }
    // The saved moment is recorded every time, so a retry after a failure still records it. The SQL keeps the first one.
    if (this.#approvals) {
      try {
        await this.#approvals.record(Object.freeze({customer: name, approvedAt: saved.acceptedAt}))
      } catch (error) {
        if (error?.message === 'Onay kaydı doğrulanamadı') throw error
        throw new Error('Onay kaydı yanıt vermedi')
      }
    }
    return Object.freeze({status: result.created ? 'activated' : 'already-active', subscription: saved})
  }
}
