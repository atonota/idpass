// Applies a payment result from the payment provider to one invoice, at most once.
// Stripe's own library checks the signature of a Stripe notification.
// ID-P356: paddleEventVerifier checks Paddle's signature with Paddle's published HMAC method.
// No card data is read or kept. Nothing here takes a payment.

import {createHmac, timingSafeEqual} from 'node:crypto'

export const PAYMENT_SUCCEEDED = 'payment.succeeded'

const ID = /^[A-Za-z0-9._~-]{1,128}$/
const CURRENCY = /^[A-Z]{3}$/
const MAX_BODY_BYTES = 64 * 1024

const isId = value => typeof value === 'string' && ID.test(value)
const isAmount = value => Number.isSafeInteger(value) && value > 0

// One payment of one invoice of one account. The same three values are the same payment.
export function paymentKey({account, invoice, amount}) {
  return JSON.stringify([account, invoice, amount])
}

function frozen(status, reason) {
  return Object.freeze(reason === undefined ? {status} : {status, reason})
}

// Reads the verified event. Amounts are whole minor units, for example kuruş.
function paymentOf(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) return {bad: true}
  if (event.type !== PAYMENT_SUCCEEDED) return {other: true}
  const {account, invoice, amount, currency} = event
  if (!isId(account) || !isId(invoice) || !isAmount(amount) || typeof currency !== 'string' || !CURRENCY.test(currency)) {
    return {bad: true}
  }
  return {payment: {account, invoice, amount, currency}}
}

// verifyEvent({rawBody, signature}) is the payment provider's library call on the untouched body bytes.
// It throws when the signature does not match and resolves to the event:
//   {type, account, invoice, amount, currency}
//
// invoices is the server's trusted invoice store:
//   read({account, invoice})      null, or {account, invoice, amount, currency, status: 'open' | 'paid' | ..., paymentKey?}
//   markPaid({account, invoice, amount, currency, paymentKey})
//                                 one atomic step. It turns an open invoice with this amount and currency into paid
//                                 and keeps paymentKey. It resolves to true when it changed the invoice, otherwise false.
export class PaymentResults {
  #verifyEvent
  #invoices

  constructor({verifyEvent, invoices} = {}) {
    if (typeof verifyEvent !== 'function') throw new TypeError('Geçersiz imza doğrulayıcı')
    if (!invoices || typeof invoices.read !== 'function' || typeof invoices.markPaid !== 'function') {
      throw new TypeError('Geçersiz fatura kaydı')
    }
    this.#verifyEvent = verifyEvent
    this.#invoices = invoices
  }

  async #read(account, invoice) {
    let row
    try {
      row = await this.#invoices.read({account, invoice})
    } catch {
      throw new Error('Fatura kaydı yanıt vermedi')
    }
    if (row === null) return null
    if (!row || typeof row !== 'object' || row.account !== account || row.invoice !== invoice ||
        !isAmount(row.amount) || typeof row.currency !== 'string' || typeof row.status !== 'string') {
      throw new Error('Geçersiz fatura verisi')
    }
    return row
  }

  // input is {rawBody, signature}. rawBody is the request body exactly as it arrived.
  // The answer is one of:
  //   {status: 'paid'}                       the invoice was open and is now paid
  //   {status: 'duplicate'}                  this payment was already applied
  //   {status: 'ignored'}                    the event is not a successful payment
  //   {status: 'kept', reason}               the invoice did not change
  //   {status: 'rejected', reason}           the notification is not trusted
  async apply({rawBody, signature} = {}) {
    if (!(rawBody instanceof Uint8Array) || rawBody.byteLength === 0 || rawBody.byteLength > MAX_BODY_BYTES ||
        typeof signature !== 'string' || signature === '') {
      return frozen('rejected', 'bad-request')
    }
    let event
    try {
      event = await this.#verifyEvent({rawBody, signature})
    } catch {
      return frozen('rejected', 'bad-signature')
    }
    const read = paymentOf(event)
    if (read.bad) return frozen('rejected', 'bad-event')
    if (read.other) return frozen('ignored')
    const {account, invoice, amount, currency} = read.payment
    const key = paymentKey(read.payment)

    const row = await this.#read(account, invoice)
    if (row === null) return frozen('kept', 'unknown-invoice')
    if (row.amount !== amount || row.currency !== currency) return frozen('kept', 'amount-mismatch')
    if (row.status === 'paid') return row.paymentKey === key ? frozen('duplicate') : frozen('kept', 'already-paid')
    if (row.status !== 'open') return frozen('kept', 'not-open')

    let changed
    try {
      changed = await this.#invoices.markPaid({account, invoice, amount, currency, paymentKey: key})
    } catch {
      throw new Error('Fatura kaydı yanıt vermedi')
    }
    // Read back in both cases. A second copy of the same notification may have won the race.
    const saved = await this.#read(account, invoice)
    if (saved?.status === 'paid' && saved.paymentKey === key) return frozen(changed === true ? 'paid' : 'duplicate')
    if (changed === true) throw new Error('Ödeme kaydedilemedi')
    return frozen('kept', 'not-open')
  }
}

const STRIPE_PAID = new Set(['checkout.session.completed', 'checkout.session.async_payment_succeeded'])

// verifyEvent for PaymentResults that hands the raw body to Stripe's official library.
// stripe is an instance of the official stripe package. Its webhooks.constructEventAsync checks the
// signature on the untouched bytes and throws when it does not match.
// endpointSecret is the endpoint's whsec_ secret from the server's secret store.
// orders is the server's trusted order store: read(orderId) resolves to null or {orderId, account, invoice}.
// The order id comes from client_reference_id, which CheckoutSessions sends to Stripe.
// Only test-mode events are accepted. Live events need a separate approval.
export function stripeEventVerifier({stripe, endpointSecret, orders} = {}) {
  if (typeof stripe?.webhooks?.constructEventAsync !== 'function') throw new TypeError('Geçersiz Stripe kitaplığı')
  if (typeof endpointSecret !== 'string' || !/^whsec_[A-Za-z0-9_]+$/.test(endpointSecret)) throw new TypeError('Geçersiz bildirim anahtarı')
  if (!orders || typeof orders.read !== 'function') throw new TypeError('Geçersiz sipariş kaydı')
  return async ({rawBody, signature}) => {
    const event = await stripe.webhooks.constructEventAsync(Buffer.from(rawBody), signature, endpointSecret)
    if (event?.livemode !== false) return null
    if (!STRIPE_PAID.has(event.type)) return {type: event.type}
    const session = event.data?.object
    if (session?.livemode !== false) return null
    if (session.payment_status !== 'paid') return {type: 'checkout.session.unpaid'}
    const orderId = session.client_reference_id
    if (!isId(orderId) || typeof session.currency !== 'string') return null
    const order = await orders.read(orderId)
    if (!order || order.orderId !== orderId) return null
    return {
      type: PAYMENT_SUCCEEDED, account: order.account, invoice: order.invoice,
      amount: session.amount_total, currency: session.currency.toUpperCase(),
    }
  }
}

const PADDLE_PAID = new Set(['transaction.paid', 'transaction.completed'])
const PADDLE_TRANSACTION = /^txn_[a-z0-9]{26}$/
const CENTS = /^(0|[1-9][0-9]{0,14})$/

// Paddle's check: HMAC-SHA256 of "<ts>:<raw body>" with the notification secret.
// The Paddle-Signature header reads "ts=<seconds>;h1=<hex>". A secret rotation sends two h1 values.
export function verifyPaddleSignature({rawBody, signature, secret, nowSeconds, tolerance = 300}) {
  if (!(rawBody instanceof Uint8Array) || typeof signature !== 'string' || typeof secret !== 'string') return false
  let stamp = null
  const given = []
  for (const item of signature.split(';')) {
    const [name, value = ''] = item.trim().split('=', 2)
    if (name === 'ts' && /^[0-9]{1,12}$/.test(value)) stamp = Number(value)
    else if (name === 'h1' && /^[0-9a-f]{64}$/.test(value)) given.push(Buffer.from(value, 'hex'))
  }
  if (stamp === null || !given.length || Math.abs(nowSeconds - stamp) > tolerance) return false
  const expected = createHmac('sha256', secret).update(`${stamp}:`).update(rawBody).digest()
  return given.some(value => timingSafeEqual(value, expected))
}

// verifyEvent for PaymentResults that checks a Paddle notification.
// webhookSecret is the notification destination's pdl_ntfset_ secret from the server's secret store.
// orders is the server's trusted order store: read(orderId) resolves to null or {orderId, account, invoice, sessionId}.
// The order id comes from custom_data.idpass_invoice, which PaddleCheckout sends to Paddle.
// sessionId is the transaction id saved for the order. Another transaction of the same order is not this payment.
// The amount is the subtotal after discount. Paddle adds the tax and pays it as merchant of record.
export function paddleEventVerifier({webhookSecret, orders, now = () => Date.now()} = {}) {
  if (typeof webhookSecret !== 'string' || !/^pdl_ntfset_[A-Za-z0-9_]{10,200}$/.test(webhookSecret)) throw new TypeError('Geçersiz bildirim anahtarı')
  if (!orders || typeof orders.read !== 'function') throw new TypeError('Geçersiz sipariş kaydı')
  if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
  return async ({rawBody, signature}) => {
    if (!verifyPaddleSignature({rawBody, signature, secret: webhookSecret, nowSeconds: Math.floor(now() / 1000)})) {
      throw new Error('Bildirim imzası geçersiz')
    }
    let event
    try {
      event = JSON.parse(Buffer.from(rawBody).toString('utf8'))
    } catch {
      return null
    }
    if (!PADDLE_PAID.has(event?.event_type)) return {type: event?.event_type}
    const data = event.data
    if (data?.status !== 'paid' && data?.status !== 'completed') return {type: 'transaction.unpaid'}
    const orderId = data.custom_data?.idpass_invoice
    const totals = data.details?.totals
    const discount = totals?.discount ?? '0'
    if (!PADDLE_TRANSACTION.test(data.id ?? '') || !isId(orderId) || typeof data.currency_code !== 'string' ||
        !CENTS.test(totals?.subtotal ?? '') || !CENTS.test(discount)) return null
    const amount = Number(totals.subtotal) - Number(discount)
    const order = await orders.read(orderId)
    if (!order || order.orderId !== orderId || order.sessionId !== data.id) return null
    return {type: PAYMENT_SUCCEEDED, account: order.account, invoice: order.invoice, amount, currency: data.currency_code}
  }
}

const json = (status, body) => new Response(JSON.stringify(body), {status, headers: {'content-type': 'application/json'}})

// The HTTP entry point for the provider's notification. It uses the standard Request and Response of Node.
// signatureHeader is the header in which the provider sends its signature.
export function paymentHookHandler(results, {signatureHeader} = {}) {
  if (!(results instanceof PaymentResults)) throw new TypeError('Geçersiz ödeme işleyici')
  if (typeof signatureHeader !== 'string' || !/^[a-z0-9-]+$/.test(signatureHeader)) throw new TypeError('Geçersiz imza başlığı')
  return async request => {
    if (request.method !== 'POST') return json(405, frozen('rejected', 'method'))
    const length = Number(request.headers.get('content-length') ?? 0)
    if (length > MAX_BODY_BYTES) return json(400, frozen('rejected', 'bad-request'))
    let rawBody
    try {
      const reader = request.body.getReader()
      const buffer = new Uint8Array(MAX_BODY_BYTES)
      let used = 0
      try {
        while (true) {
          const {done, value} = await reader.read()
          if (done) break
          if (value.byteLength > MAX_BODY_BYTES - used) {
            await reader.cancel()
            return json(400, frozen('rejected', 'bad-request'))
          }
          buffer.set(value, used)
          used += value.byteLength
        }
        rawBody = buffer.slice(0, used)
      } finally {
        reader.releaseLock()
      }
    } catch {
      return json(400, frozen('rejected', 'bad-request'))
    }
    let result
    try {
      result = await results.apply({rawBody, signature: request.headers.get(signatureHeader) ?? ''})
    } catch {
      // The provider sends the notification again later. Nothing changed for an invoice that could not be read.
      return json(503, frozen('retry'))
    }
    return json(result.status === 'rejected' ? 400 : 200, result)
  }
}
