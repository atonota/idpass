// Customer spending limit for paid add-on services.
// Before a paid add-on runs, its price is taken from the customer's remaining budget in one atomic step.
// Two requests at the same moment cannot both spend the same cents.
// The customer comes from the server's own client table. A request never names its customer or its price.
// Only the new paid operation is stopped. Sign-in, sessions and security work never call this module.
// When a charge is refused, the customer's own notice address gets a warning before the refusal is answered.
// A failed warning never turns the refusal into a charge.
import {verifiedAddress} from '../alerts.mjs'

const SEGMENT = /^[A-Za-z0-9._~-]+$/

export const BUDGETS_TABLE_SQL = `CREATE TABLE IF NOT EXISTS idpass_budgets (
  customer text PRIMARY KEY,
  remaining_cents bigint NOT NULL CHECK (remaining_cents >= 0)
)`
// One UPDATE checks and lowers the budget. PostgreSQL locks the row and rechecks the condition,
// so a second request at the same moment sees the lowered amount.
const RESERVE_SQL = 'UPDATE idpass_budgets SET remaining_cents = remaining_cents - $2 WHERE customer = $1 AND remaining_cents >= $2 RETURNING remaining_cents'
const REMAINING_SQL = 'SELECT remaining_cents FROM idpass_budgets WHERE customer = $1'

function segment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new Error(message)
  return value
}

function cents(value, message) {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(message)
  return value
}

// PostgreSQL returns bigint as a string.
function storedCents(raw) {
  const value = typeof raw === 'string' && /^\d+$/.test(raw) ? Number(raw) : raw
  return cents(value, 'Bütçe kaydı doğrulanamadı')
}

// PostgreSQL store. query(text, values) is a pg style client call, for example pg Pool.query.
// Run BUDGETS_TABLE_SQL once when the database is prepared.
export class SqlBudgets {
  #query

  constructor({query} = {}) {
    if (typeof query !== 'function') throw new TypeError('Geçersiz veritabanı bağlantısı')
    this.#query = query
  }

  // {accepted: true, remaining} when the price was taken, {accepted: false, remaining} when the budget is too small.
  async reserve({customer, cents: price} = {}) {
    const values = [segment(customer, 'Geçersiz müşteri'), cents(price, 'Geçersiz tutar')]
    const result = await this.#query(RESERVE_SQL, values)
    if (result?.rowCount === 1) return {accepted: true, remaining: storedCents(result.rows?.[0]?.remaining_cents)}
    if (result?.rowCount !== 0) throw new Error('Bütçe kaydı doğrulanamadı')
    const current = await this.#query(REMAINING_SQL, [values[0]])
    if (current?.rowCount === 0) throw new Error('Müşteri bütçesi bulunamadı')
    if (current?.rowCount !== 1) throw new Error('Bütçe kaydı doğrulanamadı')
    return {accepted: false, remaining: storedCents(current.rows?.[0]?.remaining_cents)}
  }
}

// customerOf(clientId) is the server's trusted client table. It returns the customer id or null.
// priceOf(service) is the server's trusted price list. It returns cents or null for an unknown service.
// store is SqlBudgets in production: reserve({customer, cents}).
// addressOf(customer) is the server's notice address table. mailer is SmtpMailer from alerts.mjs: send({to, subject, text}).
// Give both or neither. Without them a refusal is answered with no warning.
export class SpendingLimit {
  #customerOf
  #priceOf
  #store
  #addressOf
  #mailer

  constructor({customerOf, priceOf, store, addressOf, mailer} = {}) {
    if (typeof customerOf !== 'function') throw new TypeError('Geçersiz müşteri tablosu')
    if (typeof priceOf !== 'function') throw new TypeError('Geçersiz fiyat listesi')
    if (!store || typeof store.reserve !== 'function') throw new TypeError('Geçersiz bütçe deposu')
    if ((addressOf === undefined) !== (mailer === undefined)) throw new TypeError('Bildirim adresi ve posta gönderici birlikte verilmeli')
    if (addressOf !== undefined && typeof addressOf !== 'function') throw new TypeError('Geçersiz bildirim adresi tablosu')
    if (mailer !== undefined && typeof mailer?.send !== 'function') throw new TypeError('Geçersiz posta gönderici')
    this.#customerOf = customerOf
    this.#priceOf = priceOf
    this.#store = store
    this.#addressOf = addressOf
    this.#mailer = mailer
  }

  // Sends one warning to the customer's own address. Returns 'sent', 'failed' or 'no-address'.
  async #warn({customer, service, cents: price, remaining}) {
    let to
    try {
      to = verifiedAddress({email: this.#addressOf(customer), emailVerified: true})
    } catch {
      to = null
    }
    if (!to) return 'no-address'
    try {
      await this.#mailer.send({
        to,
        subject: 'Harcama sınırına ulaşıldı',
        text: `${service} hizmeti ${price} sent tutuyor. Kalan bütçeniz ${remaining} sent. İşlem yapılmadı ve borç yazılmadı.`,
      })
      return 'sent'
    } catch {
      return 'failed'
    }
  }

  // request is {clientId, service}, taken from the server's verified client. Any other field is ignored.
  async reserve(request) {
    if (!request || typeof request !== 'object') throw new Error('Geçersiz istek')
    const clientId = segment(request.clientId, 'Geçersiz istek')
    const service = segment(request.service, 'Geçersiz hizmet')
    const found = this.#customerOf(clientId)
    if (found === null || found === undefined) throw new Error('Bilinmeyen müşteri uygulaması')
    const customer = segment(found, 'Geçersiz müşteri')
    const price = this.#priceOf(service)
    if (price === null || price === undefined) throw new Error('Bilinmeyen ücretli hizmet')
    // A free service never touches the budget.
    if (!Number.isSafeInteger(price) || price <= 0) throw new Error('Geçersiz tutar')

    let result
    try {
      result = await this.#store.reserve(Object.freeze({customer, cents: price}))
    } catch (error) {
      if (error?.message === 'Bütçe kaydı doğrulanamadı' || error?.message === 'Müşteri bütçesi bulunamadı') throw error
      throw new Error('Bütçe deposu yanıt vermedi')
    }
    if (!result || typeof result.accepted !== 'boolean') throw new Error('Bütçe kaydı doğrulanamadı')
    const remaining = cents(result.remaining, 'Bütçe kaydı doğrulanamadı')
    const answer = {status: result.accepted ? 'accepted' : 'limit-reached', customer, service, cents: price, remaining}
    if (!result.accepted && this.#mailer) answer.alert = await this.#warn(answer)
    return Object.freeze(answer)
  }
}
