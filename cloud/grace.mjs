// Thirty free days after a customer's first usage overage.
// The first overage moment is stored once per customer. A later overage or warning never moves it.
// During the 30 days the overage charge is zero.
// After the 30 days the charge stays zero until the customer has explicitly approved paid usage.
// The panel then asks for that approval. This module never moves a customer to a paid plan.
// The customer comes from the server's own records. The overage amount comes from the server's own count.

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
export const GRACE_MS = 30 * 24 * 60 * 60 * 1000

export const GRACE_TABLE_SQL = `CREATE TABLE IF NOT EXISTS idpass_overage_grace (
  customer text PRIMARY KEY,
  first_overage_ms bigint NOT NULL,
  approved_ms bigint
)`
// The primary key keeps the first row. A later insert for the same customer changes nothing.
const INSERT_SQL = 'INSERT INTO idpass_overage_grace (customer, first_overage_ms) VALUES ($1, $2) ON CONFLICT (customer) DO NOTHING'
const READ_SQL = 'SELECT first_overage_ms, approved_ms FROM idpass_overage_grace WHERE customer = $1'

function segment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new Error(message)
  return value
}

function moment(raw, message) {
  // PostgreSQL returns bigint as a string.
  const value = typeof raw === 'string' && /^\d+$/.test(raw) ? Number(raw) : raw
  if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_MS) throw new Error(message)
  return value
}

// PostgreSQL store. query(text, values) is a pg style client call, for example pg Pool.query.
// Run GRACE_TABLE_SQL once when the database is prepared.
// approved_ms is written only by the panel's explicit approval step, never by this module.
export class SqlGrace {
  #query

  constructor({query} = {}) {
    if (typeof query !== 'function') throw new TypeError('Geçersiz veritabanı bağlantısı')
    this.#query = query
  }

  // Stores at as the first overage when none exists. Returns the stored row: {firstOverageAt, approvedAt}.
  async markFirstOverage({customer, at} = {}) {
    const name = segment(customer, 'Geçersiz müşteri')
    const time = moment(at, 'Geçersiz saat')
    const inserted = await this.#query(INSERT_SQL, [name, time])
    if (inserted?.rowCount !== 0 && inserted?.rowCount !== 1) throw new Error('Geçiş kaydı doğrulanamadı')
    const result = await this.#query(READ_SQL, [name])
    if (result?.rowCount !== 1) throw new Error('Geçiş kaydı doğrulanamadı')
    const row = result.rows?.[0]
    const approved = row?.approved_ms
    return {
      firstOverageAt: moment(row?.first_overage_ms, 'Geçiş kaydı doğrulanamadı'),
      approvedAt: approved === null || approved === undefined ? null : moment(approved, 'Geçiş kaydı doğrulanamadı'),
    }
  }
}

// store is SqlGrace in production: markFirstOverage({customer, at}).
// now() is the server clock in UTC epoch milliseconds.
export class OverageGrace {
  #store
  #now

  constructor({store, now = () => Date.now()} = {}) {
    if (!store || typeof store.markFirstOverage !== 'function') throw new TypeError('Geçersiz geçiş deposu')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#store = store
    this.#now = now
  }

  // customer is resolved by the server. overageCents is the server's own overage total for the period.
  // An overage can round to zero cents and still start the grace period.
  async evaluate({customer, overageCents, exceeded = false, usageMonth} = {}) {
    const name = segment(customer, 'Geçersiz müşteri')
    if (!Number.isSafeInteger(overageCents) || overageCents < 0) throw new Error('Geçersiz aşım tutarı')
    const now = moment(this.#now(), 'Geçersiz saat')
    if (usageMonth !== undefined && new Date(now).toISOString().slice(0, 7) !== usageMonth) {
      throw new Error('Kullanım dönemi değişti')
    }
    if (overageCents === 0 && exceeded !== true) return Object.freeze({status: 'within-limit', customer: name, chargeCents: 0})

    let row
    try {
      row = await this.#store.markFirstOverage(Object.freeze({customer: name, at: now}))
    } catch (error) {
      if (error?.message === 'Geçiş kaydı doğrulanamadı') throw error
      throw new Error('Geçiş deposu yanıt vermedi')
    }
    const firstOverageAt = moment(row?.firstOverageAt, 'Geçiş kaydı doğrulanamadı')
    const approvedAt = row?.approvedAt === null ? null : moment(row?.approvedAt, 'Geçiş kaydı doğrulanamadı')
    // A first overage later than now means a broken record. Do not trust it.
    if (firstOverageAt > now) throw new Error('Geçiş kaydı doğrulanamadı')
    const graceEndsAt = firstOverageAt + GRACE_MS
    const base = {customer: name, firstOverageAt, graceEndsAt}

    if (now < graceEndsAt) return Object.freeze({status: 'grace', ...base, chargeCents: 0, approvalRequired: false})
    // An approval older than the first overage was not given for this overage. It allows no charge.
    if (approvedAt === null || approvedAt < firstOverageAt || approvedAt > now) return Object.freeze({status: 'approval-required', ...base, chargeCents: 0, approvalRequired: true})
    return Object.freeze({status: 'billable', ...base, chargeCents: overageCents, approvalRequired: false})
  }
}
