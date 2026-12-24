// Builds one monthly draft invoice per customer and closed UTC month.
// Approved usage and approved extra services become separate lines.
// An extra without a valid approval, or approved after the closing, never enters the draft.
// The database primary key (customer, month) keeps one draft, so a repeated or parallel closing returns the same number and total.
// A draft is not an official invoice and collects no money.

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const MONTH = /^\d{4}-(0[1-9]|1[0-2])$/
const CURRENCY = /^[A-Z]{3}$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
const MAX_LINES = 500
const UNCLEAR = 'Taslak kaydı doğrulanamadı'

export const DRAFTS_TABLE_SQL = `CREATE TABLE IF NOT EXISTS idpass_invoice_drafts (
  customer text NOT NULL,
  month char(7) NOT NULL,
  number text NOT NULL UNIQUE,
  currency char(3) NOT NULL,
  total bigint NOT NULL CHECK (total >= 0),
  lines jsonb NOT NULL,
  PRIMARY KEY (customer, month)
)`
const INSERT_SQL = 'INSERT INTO idpass_invoice_drafts (customer, month, number, currency, total, lines) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING'
const SELECT_SQL = 'SELECT customer, month, number, currency, total, lines FROM idpass_invoice_drafts WHERE customer = $1 AND month = $2'

function segment(value, message) {
  if (typeof value !== 'string' || value.length > 128 || !SEGMENT.test(value) || value === '.' || value === '..') throw new Error(message)
  return value
}

function month(value) {
  if (typeof value !== 'string' || !MONTH.test(value)) throw new Error('Geçersiz ay')
  return value
}

function text(value, message) {
  // No control characters, so a line cannot break the printed draft.
  if (typeof value !== 'string' || value.length === 0 || value.length > 200 || /[\u0000-\u001f\u007f]/.test(value)) throw new Error(message)
  return value
}

function amount(value, message, {positive}) {
  if (!Number.isSafeInteger(value) || value < (positive ? 1 : 0)) throw new Error(message)
  return value
}

// PostgreSQL returns bigint columns as strings.
function whole(value) {
  return typeof value === 'string' && /^\d{1,15}$/.test(value) ? Number(value) : value
}

export function draftNumber(customer, at) {
  return `TASLAK-${month(at)}-${segment(customer, 'Geçersiz müşteri')}`
}

function line(value, message) {
  if (!value || typeof value !== 'object') throw new Error(message)
  if (value.kind === 'usage') {
    return Object.freeze({kind: 'usage', id: segment(value.id, message), description: text(value.description, message), amount: amount(value.amount, message, {positive: false})})
  }
  if (value.kind === 'extra') {
    const approvedAt = value.approvedAt
    if (!Number.isSafeInteger(approvedAt) || approvedAt <= 0 || approvedAt > MAX_MS) throw new Error(message)
    return Object.freeze({
      kind: 'extra',
      id: segment(value.id, message),
      description: text(value.description, message),
      amount: amount(value.amount, message, {positive: true}),
      approvedBy: segment(value.approvedBy, message),
      approvedAt,
    })
  }
  throw new Error(message)
}

function draft(value) {
  if (!value || typeof value !== 'object') throw new Error(UNCLEAR)
  const customer = segment(value.customer, UNCLEAR)
  const at = typeof value.month === 'string' && MONTH.test(value.month) ? value.month : null
  if (!at || value.number !== draftNumber(customer, at)) throw new Error(UNCLEAR)
  if (typeof value.currency !== 'string' || !CURRENCY.test(value.currency)) throw new Error(UNCLEAR)
  if (!Array.isArray(value.lines) || value.lines.length > MAX_LINES) throw new Error(UNCLEAR)
  const lines = value.lines.map(item => line(item, UNCLEAR))
  const keys = new Set(lines.map(item => `${item.kind}\n${item.id}`))
  if (keys.size !== lines.length) throw new Error(UNCLEAR)
  const total = lines.reduce((sum, item) => sum + item.amount, 0)
  if (!Number.isSafeInteger(total) || value.total !== total) throw new Error(UNCLEAR)
  return Object.freeze({customer, month: at, number: value.number, currency: value.currency, total, lines: Object.freeze(lines)})
}

// PostgreSQL store. query(text, values) is a pg style client call, for example pg Pool.query.
// Run DRAFTS_TABLE_SQL once when the database is prepared.
export class SqlDrafts {
  #query

  constructor({query} = {}) {
    if (typeof query !== 'function') throw new TypeError('Geçersiz veritabanı bağlantısı')
    this.#query = query
  }

  async find({customer, month: at} = {}) {
    const found = await this.#query(SELECT_SQL, [segment(customer, 'Geçersiz müşteri'), month(at)])
    if (!Array.isArray(found?.rows) || found.rows.length > 1) throw new Error(UNCLEAR)
    if (found.rows.length === 0) return null
    const row = found.rows[0]
    let lines = row.lines
    if (typeof lines === 'string') {
      try {
        lines = JSON.parse(lines)
      } catch {
        throw new Error(UNCLEAR)
      }
    }
    return draft({customer: row.customer, month: row.month, number: row.number, currency: row.currency, total: whole(row.total), lines})
  }

  // {created: true} when this call saved the draft, otherwise the draft already saved.
  async saveOnce(value) {
    const item = draft(value)
    const inserted = await this.#query(INSERT_SQL, [item.customer, item.month, item.number, item.currency, item.total, JSON.stringify(item.lines)])
    if (inserted?.rowCount === 1) return Object.freeze({created: true, draft: item})
    if (inserted?.rowCount !== 0) throw new Error(UNCLEAR)
    const saved = await this.find(item)
    if (!saved) throw new Error(UNCLEAR)
    return Object.freeze({created: false, draft: saved})
  }
}

// usage.charges({customer, month}) is the server's own rated usage: [{id, description, amount}].
// extras.list({customer, month}) is the server's extra service table: [{id, description, amount, approval: {by, at} | null}].
// Amounts are whole minor units in the billing currency, for example kuruş.
// store is SqlDrafts in production: find({customer, month}) and saveOnce(draft).
// now() is the server clock in UTC epoch milliseconds.
export class MonthlyDrafts {
  #usage
  #extras
  #store
  #currency
  #now

  constructor({usage, extras, store, currency = 'TRY', now = () => Date.now()} = {}) {
    if (!usage || typeof usage.charges !== 'function') throw new TypeError('Geçersiz kullanım kaynağı')
    if (!extras || typeof extras.list !== 'function') throw new TypeError('Geçersiz ek hizmet kaynağı')
    if (!store || typeof store.find !== 'function' || typeof store.saveOnce !== 'function') throw new TypeError('Geçersiz taslak deposu')
    if (typeof currency !== 'string' || !CURRENCY.test(currency)) throw new TypeError('Geçersiz para birimi')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#usage = usage
    this.#extras = extras
    this.#store = store
    this.#currency = currency
    this.#now = now
  }

  async #storeCall(action) {
    try {
      return await action()
    } catch (error) {
      if (error?.message === UNCLEAR) throw error
      throw new Error('Taslak deposu yanıt vermedi')
    }
  }

  // customer and month are chosen by the server's closing job. Only a finished UTC month can be closed.
  async close({customer, month: at} = {}) {
    const name = segment(customer, 'Geçersiz müşteri')
    const closing = month(at)
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now <= 0 || now > MAX_MS) throw new Error('Geçersiz saat')
    if (closing >= new Date(now).toISOString().slice(0, 7)) throw new Error('Ay henüz kapanmadı')
    const query = Object.freeze({customer: name, month: closing})

    const existing = await this.#storeCall(() => this.#store.find(query))
    if (existing !== null && existing !== undefined) return Object.freeze({status: 'existing', draft: this.#own(draft(existing), name, closing)})

    let charges
    try {
      charges = await this.#usage.charges(query)
    } catch {
      throw new Error('Kullanım kaynağı yanıt vermedi')
    }
    let listed
    try {
      listed = await this.#extras.list(query)
    } catch {
      throw new Error('Ek hizmet kaynağı yanıt vermedi')
    }
    if (!Array.isArray(charges) || charges.length > MAX_LINES) throw new Error('Kullanım satırı doğrulanamadı')
    if (!Array.isArray(listed) || listed.length > MAX_LINES) throw new Error('Ek hizmet satırı doğrulanamadı')

    const lines = []
    const seen = new Set()
    for (const item of charges) {
      const row = line({...item, kind: 'usage'}, 'Kullanım satırı doğrulanamadı')
      if (seen.has(`usage\n${row.id}`)) throw new Error('Kullanım satırı doğrulanamadı')
      seen.add(`usage\n${row.id}`)
      lines.push(row)
    }
    const excluded = []
    for (const item of listed) {
      if (!item || typeof item !== 'object') throw new Error('Ek hizmet satırı doğrulanamadı')
      const id = segment(item.id, 'Ek hizmet satırı doğrulanamadı')
      text(item.description, 'Ek hizmet satırı doğrulanamadı')
      amount(item.amount, 'Ek hizmet satırı doğrulanamadı', {positive: true})
      if (seen.has(`extra\n${id}`)) throw new Error('Ek hizmet satırı doğrulanamadı')
      seen.add(`extra\n${id}`)
      const approval = item.approval
      const approved = approval && typeof approval === 'object' &&
        typeof approval.by === 'string' && SEGMENT.test(approval.by) && approval.by.length <= 128 &&
        Number.isSafeInteger(approval.at) && approval.at > 0 && approval.at <= MAX_MS &&
        new Date(approval.at).toISOString().slice(0, 7) <= closing
      if (!approved) {
        excluded.push(id)
        continue
      }
      lines.push(line({kind: 'extra', id, description: item.description, amount: item.amount, approvedBy: approval.by, approvedAt: approval.at}, 'Ek hizmet satırı doğrulanamadı'))
    }
    if (lines.length > MAX_LINES) throw new Error('Kullanım satırı doğrulanamadı')
    const total = lines.reduce((sum, item) => sum + item.amount, 0)
    if (!Number.isSafeInteger(total)) throw new Error('Kullanım satırı doğrulanamadı')
    const built = draft({customer: name, month: closing, number: draftNumber(name, closing), currency: this.#currency, total, lines})

    const result = await this.#storeCall(() => this.#store.saveOnce(built))
    if (!result || typeof result.created !== 'boolean') throw new Error(UNCLEAR)
    const saved = this.#own(draft(result.draft), name, closing)
    if (result.created && JSON.stringify(saved) !== JSON.stringify(built)) throw new Error(UNCLEAR)
    // excluded is only known for a draft built by this call.
    if (!result.created) return Object.freeze({status: 'existing', draft: saved})
    return Object.freeze({status: 'created', draft: saved, excluded: Object.freeze(excluded)})
  }

  #own(value, customer, at) {
    if (value.customer !== customer || value.month !== at) throw new Error(UNCLEAR)
    return value
  }
}
