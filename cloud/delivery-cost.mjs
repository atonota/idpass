// Shows the cost of paid messages, for example SMS, as one line per channel and currency.
// Only messages that the provider reports as delivered cost money. Each message counts once.
// Amounts are whole minor units, for example cents or kuruş. Nothing here sends a message or takes a payment.

export const DELIVERED = 'delivered'

const ID = /^[A-Za-z0-9._~:-]{1,128}$/
const CHANNEL = /^[a-z][a-z0-9-]{0,31}$/
const CURRENCY = /^[A-Z]{3}$/
const PERIOD = /^\d{4}-(0[1-9]|1[0-2])$/

const isId = value => typeof value === 'string' && ID.test(value)
const isChannel = value => typeof value === 'string' && CHANNEL.test(value)
const isPrice = value => Number.isSafeInteger(value) && value >= 0

// tariff is the approved price list:
//   {sms: {unitPrice: 3, currency: 'USD', approved: true}, ...}
// A channel without approved: true has no price. Its delivered messages are an error, not free.
function priceOf(tariff, channel) {
  const entry = Object.hasOwn(tariff, channel) ? tariff[channel] : undefined
  if (!entry || typeof entry !== 'object' || entry.approved !== true ||
      !isPrice(entry.unitPrice) || typeof entry.currency !== 'string' || !CURRENCY.test(entry.currency)) {
    throw new Error(`Onaylı tarife yok: ${channel}`)
  }
  return entry
}

// deliveries are the provider's delivery reports:
//   {messageId, channel, status}
// A repeated report of the same message, or a resend that was not delivered, adds no cost.
export function deliveryCostLines(tariff, deliveries) {
  if (!tariff || typeof tariff !== 'object' || Array.isArray(tariff)) throw new TypeError('Geçersiz tarife')
  if (!Array.isArray(deliveries)) throw new TypeError('Geçersiz teslim listesi')

  const channelOf = new Map()
  const delivered = new Set()
  for (const report of deliveries) {
    if (!report || typeof report !== 'object' || !isId(report.messageId) ||
        !isChannel(report.channel) || typeof report.status !== 'string') {
      throw new TypeError('Geçersiz teslim kaydı')
    }
    const known = channelOf.get(report.messageId)
    if (known !== undefined && known !== report.channel) throw new Error('Aynı iletinin kanalı tutarsız')
    channelOf.set(report.messageId, report.channel)
    if (report.status === DELIVERED) delivered.add(report.messageId)
  }

  const counts = new Map()
  for (const messageId of delivered) {
    const channel = channelOf.get(messageId)
    counts.set(channel, (counts.get(channel) ?? 0) + 1)
  }

  const lines = []
  for (const [channel, count] of counts) {
    const {unitPrice, currency} = priceOf(tariff, channel)
    const amount = unitPrice * count
    if (!Number.isSafeInteger(amount)) throw new RangeError('Tutar çok büyük')
    lines.push(Object.freeze({channel, currency, count, unitPrice, amount}))
  }
  lines.sort((a, b) => a.channel < b.channel ? -1 : a.channel > b.channel ? 1 : 0)
  return Object.freeze(lines)
}

// The server side entry point. The caller has already checked that the viewer may see this account.
//   tariffs.approved({account, period})     the approved tariff for the account in that month
//   deliveries.list({account, period})      the provider's delivery reports for that month
export class DeliveryCostReport {
  #tariffs
  #deliveries

  constructor({tariffs, deliveries} = {}) {
    if (!tariffs || typeof tariffs.approved !== 'function') throw new TypeError('Geçersiz tarife kaydı')
    if (!deliveries || typeof deliveries.list !== 'function') throw new TypeError('Geçersiz teslim kaydı kaynağı')
    this.#tariffs = tariffs
    this.#deliveries = deliveries
  }

  async lines({account, period} = {}) {
    if (!isId(account)) throw new TypeError('Geçersiz hesap')
    if (typeof period !== 'string' || !PERIOD.test(period)) throw new TypeError('Geçersiz dönem')
    let tariff
    let reports
    try {
      ;[tariff, reports] = await Promise.all([
        this.#tariffs.approved({account, period}),
        this.#deliveries.list({account, period}),
      ])
    } catch {
      throw new Error('Gider kaynakları yanıt vermedi')
    }
    return deliveryCostLines(tariff, reports)
  }
}
