// Counts each account once per customer and UTC month.
// The key is the customer, the UTC month and the internal Keycloak account number. E-mail is never used.
// The server resolves the customer from its own client table. A login never names its customer.
// The database primary key decides uniqueness in one INSERT, so two sign-ins at once add one row.

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const MONTH = /^\d{4}-(0[1-9]|1[0-2])$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
// The clocks of Keycloak and this server may differ by this much.
const CLOCK_SKEW_MS = 60_000

export const MONTHLY_USERS_TABLE_SQL = `CREATE TABLE IF NOT EXISTS idpass_monthly_users (
  customer text NOT NULL,
  month char(7) NOT NULL,
  subject text NOT NULL,
  PRIMARY KEY (customer, month, subject)
)`
const INSERT_SQL = 'INSERT INTO idpass_monthly_users (customer, month, subject) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING'
const TOTAL_SQL = 'SELECT count(*) AS total FROM idpass_monthly_users WHERE customer = $1 AND month = $2'

function segment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new Error(message)
  return value
}

function month(value) {
  if (typeof value !== 'string' || !MONTH.test(value)) throw new Error('Geçersiz ay')
  return value
}

function key({customer, month: at, subject} = {}) {
  return [segment(customer, 'Geçersiz müşteri'), month(at), segment(subject, 'Geçersiz giriş kaydı')]
}

// PostgreSQL store. query(text, values) is a pg style client call, for example pg Pool.query.
// Run MONTHLY_USERS_TABLE_SQL once when the database is prepared.
export class SqlMonthlyUsers {
  #query

  constructor({query} = {}) {
    if (typeof query !== 'function') throw new TypeError('Geçersiz veritabanı bağlantısı')
    this.#query = query
  }

  // true when this call added the row, false when the row was already there.
  async insertOnce(row) {
    const result = await this.#query(INSERT_SQL, key(row))
    if (result?.rowCount === 1) return true
    if (result?.rowCount === 0) return false
    throw new Error('Kullanım kaydı doğrulanamadı')
  }

  async total({customer, month: at} = {}) {
    const result = await this.#query(TOTAL_SQL, [segment(customer, 'Geçersiz müşteri'), month(at)])
    const raw = result?.rows?.[0]?.total
    // PostgreSQL returns count(*) as a bigint string.
    const total = typeof raw === 'string' && /^\d+$/.test(raw) ? Number(raw) : raw
    if (!Number.isSafeInteger(total) || total < 0) throw new Error('Kullanım kaydı doğrulanamadı')
    return total
  }
}

// Server side monthly unique user count.
//
// customerOf(clientId) is the server's trusted table. It returns the customer id or null for an unknown client.
// store is SqlMonthlyUsers in production: insertOnce({customer, month, subject}) and total({customer, month}).
//
// record(login) takes a sign-in the server has already verified: {clientId, userId, time}.
// time is UTC epoch milliseconds. Any other field, such as e-mail or a named customer, is ignored.
export class MonthlyUniqueUsers {
  #customerOf
  #store
  #now

  constructor({customerOf, store, now = () => Date.now()} = {}) {
    if (typeof customerOf !== 'function') throw new TypeError('Geçersiz müşteri tablosu')
    if (!store || typeof store.insertOnce !== 'function' || typeof store.total !== 'function') {
      throw new TypeError('Geçersiz kullanım deposu')
    }
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#customerOf = customerOf
    this.#store = store
    this.#now = now
  }

  async record(login) {
    if (!login || typeof login !== 'object') throw new Error('Geçersiz giriş kaydı')
    const subject = segment(login.userId, 'Geçersiz giriş kaydı')
    const clientId = segment(login.clientId, 'Geçersiz giriş kaydı')
    const time = login.time
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now <= 0 || now > MAX_MS) throw new Error('Geçersiz saat')
    if (!Number.isSafeInteger(time) || time <= 0 || time > now + CLOCK_SKEW_MS) throw new Error('Geçersiz giriş zamanı')
    const found = this.#customerOf(clientId)
    if (found === null || found === undefined) throw new Error('Bilinmeyen müşteri uygulaması')
    const customer = segment(found, 'Geçersiz müşteri')
    const at = new Date(time).toISOString().slice(0, 7)

    let added
    try {
      added = await this.#store.insertOnce(Object.freeze({customer, month: at, subject}))
    } catch (error) {
      if (error?.message === 'Kullanım kaydı doğrulanamadı') throw error
      throw new Error('Kullanım deposu yanıt vermedi')
    }
    if (typeof added !== 'boolean') throw new Error('Kullanım kaydı doğrulanamadı')
    return Object.freeze({status: added ? 'counted' : 'already-counted', customer, month: at, subject})
  }

  async total({customer, month: at} = {}) {
    const row = {customer: segment(customer, 'Geçersiz müşteri'), month: month(at)}
    let total
    try {
      total = await this.#store.total(Object.freeze(row))
    } catch (error) {
      if (error?.message === 'Kullanım kaydı doğrulanamadı') throw error
      throw new Error('Kullanım deposu yanıt vermedi')
    }
    if (!Number.isSafeInteger(total) || total < 0) throw new Error('Kullanım kaydı doğrulanamadı')
    return total
  }
}
