// Usage notices at 70, 90 and 100 percent of a customer's monthly limit.
// Every crossed level is reported once per customer and UTC month, even when usage jumps over a level.
// The database primary key decides "once", so two checks at the same moment create one notice.
// The usage total comes from the server's own count and the limit from the server's own plan table.
// The inserted rows are the outbox. A delivery worker sends unsent rows, so a notice is never sent twice.

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
export const LEVELS = Object.freeze([70, 90, 100])

export const NOTICES_TABLE_SQL = `CREATE TABLE IF NOT EXISTS idpass_usage_notices (
  customer text NOT NULL,
  month char(7) NOT NULL,
  level smallint NOT NULL CHECK (level IN (70, 90, 100)),
  sent_at timestamptz,
  PRIMARY KEY (customer, month, level)
)`
const INSERT_SQL = 'INSERT INTO idpass_usage_notices (customer, month, level) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING'

function segment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new Error(message)
  return value
}

function count(value, message) {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(message)
  return value
}

function notice({customer, month, level} = {}) {
  if (typeof month !== 'string' || !/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw new Error('Geçersiz ay')
  if (!LEVELS.includes(level)) throw new Error('Geçersiz eşik')
  return [segment(customer, 'Geçersiz müşteri'), month, level]
}

// PostgreSQL store. query(text, values) is a pg style client call, for example pg Pool.query.
// Run NOTICES_TABLE_SQL once when the database is prepared.
export class SqlNotices {
  #query

  constructor({query} = {}) {
    if (typeof query !== 'function') throw new TypeError('Geçersiz veritabanı bağlantısı')
    this.#query = query
  }

  // true when this call created the notice, false when it already existed.
  async claimOnce(row) {
    const result = await this.#query(INSERT_SQL, notice(row))
    if (result?.rowCount === 1) return true
    if (result?.rowCount === 0) return false
    throw new Error('Bildirim kaydı doğrulanamadı')
  }
}

// usage.total({customer, month}) is the server's monthly count, for example MonthlyUniqueUsers from unique.mjs.
// limitOf(customer) is the server's plan table. It returns the monthly limit or null for an unknown customer.
// store is SqlNotices in production: claimOnce({customer, month, level}).
// now() is the server clock in UTC epoch milliseconds.
export class UsageThresholds {
  #usage
  #limitOf
  #store
  #now

  constructor({usage, limitOf, store, now = () => Date.now()} = {}) {
    if (!usage || typeof usage.total !== 'function') throw new TypeError('Geçersiz kullanım kaynağı')
    if (typeof limitOf !== 'function') throw new TypeError('Geçersiz plan tablosu')
    if (!store || typeof store.claimOnce !== 'function') throw new TypeError('Geçersiz bildirim deposu')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#usage = usage
    this.#limitOf = limitOf
    this.#store = store
    this.#now = now
  }

  // customer is resolved by the server. Returns the notices created by this call, lowest level first.
  async check({customer} = {}) {
    const name = segment(customer, 'Geçersiz müşteri')
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now <= 0 || now > MAX_MS) throw new Error('Geçersiz saat')
    const month = new Date(now).toISOString().slice(0, 7)
    const found = this.#limitOf(name)
    if (found === null || found === undefined) throw new Error('Bilinmeyen müşteri planı')
    if (!Number.isSafeInteger(found) || found <= 0) throw new Error('Geçersiz kullanım sınırı')

    let total
    try {
      total = await this.#usage.total(Object.freeze({customer: name, month}))
    } catch {
      throw new Error('Kullanım kaynağı yanıt vermedi')
    }
    count(total, 'Kullanım toplamı doğrulanamadı')

    if (!Number.isSafeInteger(total * 100) || !Number.isSafeInteger(found * 100)) throw new Error('Kullanım toplamı doğrulanamadı')
    // Whole numbers only: total / limit >= level / 100 without rounding.
    const crossed = LEVELS.filter(level => total * 100 >= found * level)

    const created = []
    for (const level of crossed) {
      let added
      try {
        added = await this.#store.claimOnce(Object.freeze({customer: name, month, level}))
      } catch (error) {
        if (error?.message === 'Bildirim kaydı doğrulanamadı') throw error
        throw new Error('Bildirim deposu yanıt vermedi')
      }
      if (typeof added !== 'boolean') throw new Error('Bildirim kaydı doğrulanamadı')
      if (added) created.push(Object.freeze({customer: name, month, level}))
    }
    return Object.freeze({customer: name, month, total, limit: found, notices: Object.freeze(created)})
  }
}
