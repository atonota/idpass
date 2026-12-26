// Opens a payment page for a signed offer at a payment provider.
// The server signs the offer with HMAC-SHA256. A changed amount breaks the signature, so the provider is never called.
// The order id is claimed once in the database before the provider call, so one order opens one session.
// The provider also gets an idempotency key from the order id. A retry after a failure returns the same session there.
// Card data is never taken here. The provider's hosted page collects it.
// A test provider is the default. A live provider runs only with liveApproved: true and StripeLiveCheckout
// or PaddleLiveCheckout. ID-P356: Paddle is the merchant of record and pays the sales tax itself.

import {createHmac, randomUUID, timingSafeEqual} from 'node:crypto'

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const BASE64URL = /^[A-Za-z0-9_-]+$/
const CURRENCY = /^[A-Z]{3}$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
const OFFER_FIELDS = ['orderId', 'customer', 'plan', 'amount', 'currency', 'expiresAt']
const BAD_SIGNATURE = 'Teklif imzası geçersiz'
const BAD_OFFER = 'Teklif doğrulanamadı'
const UNCLEAR = 'Ödeme oturumu kaydı doğrulanamadı'
const NO_PROVIDER = 'Ödeme sağlayıcısı yanıt vermedi'
const BAD_SESSION = 'Ödeme oturumu doğrulanamadı'

export const CHECKOUTS_TABLE_SQL = `CREATE TABLE IF NOT EXISTS idpass_checkouts (
  order_id text PRIMARY KEY,
  customer text NOT NULL,
  plan text NOT NULL,
  amount bigint NOT NULL CHECK (amount > 0),
  currency char(3) NOT NULL,
  session_id text,
  url text,
  first_attempt_at timestamptz NOT NULL,
  lease_id uuid,
  lease_until timestamptz
);
ALTER TABLE idpass_checkouts
  ADD COLUMN IF NOT EXISTS first_attempt_at timestamptz,
  ADD COLUMN IF NOT EXISTS lease_id uuid,
  ADD COLUMN IF NOT EXISTS lease_until timestamptz`

// PostgreSQL serializes contenders on order_id. Preserve the first attempt on
// every retry. Stop an hour before Stripe can prune the key at 24 hours.
// Legacy rows with unknown timestamps require reconciliation, never a new charge.
const INSERT_SQL = `INSERT INTO idpass_checkouts
  (order_id, customer, plan, amount, currency, first_attempt_at, lease_id, lease_until)
  VALUES ($1, $2, $3, $4, $5, statement_timestamp(), $6, statement_timestamp() + interval '1 minute')
  ON CONFLICT (order_id) DO UPDATE
  SET lease_id = EXCLUDED.lease_id, lease_until = EXCLUDED.lease_until
  WHERE idpass_checkouts.session_id IS NULL AND idpass_checkouts.url IS NULL
    AND idpass_checkouts.customer = EXCLUDED.customer AND idpass_checkouts.plan = EXCLUDED.plan
    AND idpass_checkouts.amount = EXCLUDED.amount AND idpass_checkouts.currency = EXCLUDED.currency
    AND idpass_checkouts.lease_until <= statement_timestamp()
    AND idpass_checkouts.first_attempt_at > statement_timestamp() - interval '23 hours'`
const SELECT_SQL = `SELECT order_id, customer, plan, amount, currency, session_id, url,
  (first_attempt_at IS NULL OR first_attempt_at <= statement_timestamp() - interval '23 hours') AS retry_expired
  FROM idpass_checkouts WHERE order_id = $1`
const SAVE_SQL = `UPDATE idpass_checkouts SET session_id = $2, url = $3, lease_id = NULL, lease_until = NULL
  WHERE order_id = $1 AND lease_id = $4 AND session_id IS NULL`
const RELEASE_SQL = `UPDATE idpass_checkouts SET lease_id = NULL, lease_until = statement_timestamp()
  WHERE order_id = $1 AND lease_id = $2 AND session_id IS NULL`

function segment(value, message, maxLength = 128) {
  if (typeof value !== 'string' || value.length > maxLength || !SEGMENT.test(value) || value === '.' || value === '..') throw new Error(message)
  return value
}

function httpsUrl(value) {
  if (typeof value !== 'string' || value.length > 2048) return null
  try {
    const url = new URL(value)
    if (url.protocol !== 'https:' || url.username || url.password) return null
    return url.href
  } catch {
    return null
  }
}

// PostgreSQL returns bigint columns as strings.
function whole(value) {
  return typeof value === 'string' && /^\d{1,15}$/.test(value) ? Number(value) : value
}

function key(secret) {
  if (!(secret instanceof Uint8Array) || secret.length < 32) throw new TypeError('Geçersiz teklif anahtarı')
  return secret
}

function payload(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(BAD_OFFER)
  const fields = Object.keys(value)
  if (fields.length !== OFFER_FIELDS.length || !OFFER_FIELDS.every(field => fields.includes(field))) throw new Error(BAD_OFFER)
  const {amount, currency, expiresAt} = value
  if (!Number.isSafeInteger(amount) || amount <= 0) throw new Error(BAD_OFFER)
  if (typeof currency !== 'string' || !CURRENCY.test(currency)) throw new Error(BAD_OFFER)
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= 0 || expiresAt > MAX_MS) throw new Error(BAD_OFFER)
  return Object.freeze({
    orderId: segment(value.orderId, BAD_OFFER),
    customer: segment(value.customer, BAD_OFFER),
    plan: segment(value.plan, BAD_OFFER),
    amount,
    currency,
    expiresAt,
  })
}

function mac(secret, body) {
  return createHmac('sha256', secret).update(body).digest()
}

// Used by the server that shows the offer. The result is "<payload>.<signature>" in base64url.
export function signOffer({secret, payload: value} = {}) {
  const item = payload(value)
  const body = Buffer.from(JSON.stringify(item)).toString('base64url')
  return `${body}.${mac(key(secret), body).toString('base64url')}`
}

function verifyOffer(secret, offer) {
  if (typeof offer !== 'string' || offer.length > 4096) throw new Error(BAD_SIGNATURE)
  const parts = offer.split('.')
  if (parts.length !== 2 || !parts.every(part => BASE64URL.test(part))) throw new Error(BAD_SIGNATURE)
  const [body, signature] = parts
  const given = Buffer.from(signature, 'base64url')
  const expected = mac(secret, body)
  // Only the canonical encoding is accepted, so one offer has one valid text.
  if (given.toString('base64url') !== signature || given.length !== expected.length || !timingSafeEqual(given, expected)) {
    throw new Error(BAD_SIGNATURE)
  }
  let parsed
  try {
    parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'))
  } catch {
    throw new Error(BAD_OFFER)
  }
  return payload(parsed)
}

function savedRow(value) {
  if (!value || typeof value !== 'object') throw new Error(UNCLEAR)
  const amount = whole(value.amount)
  if (!Number.isSafeInteger(amount) || amount <= 0) throw new Error(UNCLEAR)
  if (typeof value.currency !== 'string' || !CURRENCY.test(value.currency)) throw new Error(UNCLEAR)
  const pending = value.sessionId === null && value.url === null
  const url = pending ? null : httpsUrl(value.url)
  if (!pending && (!url || !SEGMENT.test(value.sessionId ?? ''))) throw new Error(UNCLEAR)
  return Object.freeze({
    orderId: segment(value.orderId, UNCLEAR),
    customer: segment(value.customer, UNCLEAR),
    plan: segment(value.plan, UNCLEAR),
    amount,
    currency: value.currency,
    sessionId: pending ? null : value.sessionId,
    url,
  })
}

// PostgreSQL store. query(text, values) is a pg style client call, for example pg Pool.query.
// Run CHECKOUTS_TABLE_SQL once when the database is prepared.
export class SqlCheckouts {
  #query

  constructor({query} = {}) {
    if (typeof query !== 'function') throw new TypeError('Geçersiz veritabanı bağlantısı')
    this.#query = query
  }

  // {claimed: true, leaseId} when this call owns the order, otherwise {claimed: false, row}.
  async claim({orderId, customer, plan, amount, currency} = {}) {
    const leaseId = randomUUID()
    const values = [segment(orderId, UNCLEAR), segment(customer, UNCLEAR), segment(plan, UNCLEAR), amount, currency, leaseId]
    const inserted = await this.#query(INSERT_SQL, values)
    if (inserted?.rowCount === 1) return Object.freeze({claimed: true, leaseId})
    if (inserted?.rowCount !== 0) throw new Error(UNCLEAR)
    const found = await this.#query(SELECT_SQL, [values[0]])
    if (!Array.isArray(found?.rows) || found.rows.length !== 1) throw new Error(UNCLEAR)
    const row = found.rows[0]
    return Object.freeze({
      claimed: false,
      retryExpired: row.retry_expired === true,
      row: savedRow({orderId: row.order_id, customer: row.customer, plan: row.plan, amount: row.amount, currency: row.currency, sessionId: row.session_id ?? null, url: row.url ?? null}),
    })
  }

  // true when the address was saved for a claimed order without a session.
  async save({orderId, sessionId, url, leaseId} = {}) {
    const result = await this.#query(SAVE_SQL, [segment(orderId, UNCLEAR), segment(sessionId, UNCLEAR), url, segment(leaseId, UNCLEAR)])
    if (result?.rowCount === 1) return true
    if (result?.rowCount === 0) return false
    throw new Error(UNCLEAR)
  }

  // Only the current attempt can yield its lease. Keep the original retry deadline.
  async release({orderId, leaseId} = {}) {
    await this.#query(RELEASE_SQL, [segment(orderId, UNCLEAR), segment(leaseId, UNCLEAR)])
  }
}

// One Stripe Checkout call. keyPattern and sessionPattern keep one account mode end to end.
class StripeCheckout {
  #secretKey
  #successUrl
  #cancelUrl
  #fetch
  #sessionPattern
  #livemode

  constructor({secretKey, successUrl, cancelUrl, fetch: request = globalThis.fetch}, {keyPattern, keyMessage, sessionPattern, livemode}) {
    if (typeof secretKey !== 'string' || !keyPattern.test(secretKey)) throw new TypeError(keyMessage)
    const success = httpsUrl(successUrl)
    const cancel = httpsUrl(cancelUrl)
    if (!success || !cancel) throw new TypeError('Geçersiz dönüş adresi')
    if (typeof request !== 'function') throw new TypeError('Geçersiz istemci')
    this.#secretKey = secretKey
    this.#successUrl = success
    this.#cancelUrl = cancel
    this.#fetch = request
    this.#sessionPattern = sessionPattern
    this.#livemode = livemode
  }

  // expiresAt is optional, in epoch seconds. The page then closes no later than the offer.
  async createSession({orderId, plan, amount, currency, idempotencyKey, expiresAt} = {}) {
    const body = new URLSearchParams({
      mode: 'payment',
      client_reference_id: segment(orderId, BAD_OFFER),
      success_url: this.#successUrl,
      cancel_url: this.#cancelUrl,
      'line_items[0][quantity]': '1',
      'line_items[0][price_data][currency]': currency.toLowerCase(),
      'line_items[0][price_data][unit_amount]': String(amount),
      'line_items[0][price_data][product_data][name]': `idpass ${segment(plan, BAD_OFFER)}`,
      // The offer is in one currency. Stripe's adaptive pricing would charge another one.
      'adaptive_pricing[enabled]': 'false',
    })
    if (expiresAt !== undefined) {
      if (!Number.isSafeInteger(expiresAt) || expiresAt <= 0) throw new Error(BAD_OFFER)
      body.append('expires_at', String(expiresAt))
    }
    let response
    try {
      response = await this.#fetch('https://api.stripe.com/v1/checkout/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.#secretKey}`,
          'Content-Type': 'application/x-www-form-urlencoded',
          'Idempotency-Key': segment(idempotencyKey, BAD_OFFER, 255),
        },
        body: body.toString(),
        redirect: 'error',
        signal: AbortSignal.timeout(30_000),
      })
    } catch {
      throw new Error(NO_PROVIDER)
    }
    if (response?.status !== 200) throw new Error(NO_PROVIDER)
    let session
    try {
      session = await response.json()
    } catch {
      throw new Error(BAD_SESSION)
    }
    if (typeof session?.id !== 'string' || !this.#sessionPattern.test(session.id)) throw new Error(BAD_SESSION)
    if (this.#livemode && session.livemode !== true) throw new Error(BAD_SESSION)
    const url = httpsUrl(session.url)
    if (!url || !url.startsWith('https://checkout.stripe.com/')) throw new Error(BAD_SESSION)
    return Object.freeze({id: session.id, url})
  }
}

// Stripe Checkout adapter that refuses live keys.
// secretKey is read from the server's secret store and must start with sk_test_.
export class StripeTestCheckout extends StripeCheckout {
  constructor(options = {}) {
    super(options, {keyPattern: /^sk_test_[A-Za-z0-9]+$/, keyMessage: 'Yalnız test anahtarı kabul edilir', sessionPattern: /^cs_test_[A-Za-z0-9_]+$/, livemode: false})
  }

  get mode() {
    return 'test'
  }
}

// Stripe Checkout adapter for the approved live account. It refuses test keys.
// secretKey is read from the server's secret store and must start with sk_live_.
// CheckoutSessions uses it only with liveApproved: true. The answer must be a live session.
export class StripeLiveCheckout extends StripeCheckout {
  constructor(options = {}) {
    super(options, {keyPattern: /^sk_live_[A-Za-z0-9]+$/, keyMessage: 'Yalnız canlı anahtar kabul edilir', sessionPattern: /^cs_live_[A-Za-z0-9_]+$/, livemode: true})
  }

  get mode() {
    return 'live'
  }
}

const PADDLE_TRANSACTION = /^txn_[a-z0-9]{26}$/
const PADDLE_HOSTS = {test: 'https://sandbox-api.paddle.com', live: 'https://api.paddle.com'}

// One Paddle Billing transaction with a non-catalog price. The same interface as StripeCheckout.
// The offer excludes tax. tax_mode "external" lets Paddle add the buyer's tax and pay it as merchant of record.
// Paddle has no idempotency key. SqlCheckouts claims the order once, so one order makes one transaction.
// checkoutUrl is the seller's page with Paddle.js. Paddle answers with <checkoutUrl>?_ptxn=<transaction>.
class PaddleCheckout {
  #apiKey
  #checkoutUrl
  #fetch
  #host

  constructor({apiKey, checkoutUrl, fetch: request = globalThis.fetch}, {keyPattern, keyMessage, host}) {
    if (typeof apiKey !== 'string' || !keyPattern.test(apiKey)) throw new TypeError(keyMessage)
    const page = httpsUrl(checkoutUrl)
    if (!page || new URL(page).search || new URL(page).hash) throw new TypeError('Geçersiz ödeme sayfası adresi')
    if (typeof request !== 'function') throw new TypeError('Geçersiz istemci')
    this.#apiKey = apiKey
    this.#checkoutUrl = page
    this.#fetch = request
    this.#host = host
  }

  // idempotencyKey and expiresAt keep the StripeCheckout interface. Paddle takes neither.
  async createSession({orderId, plan, amount, currency, idempotencyKey} = {}) {
    const order = segment(orderId, BAD_OFFER)
    const title = `idpass ${segment(plan, BAD_OFFER)}`
    segment(idempotencyKey, BAD_OFFER, 255)
    if (!Number.isSafeInteger(amount) || amount <= 0 || typeof currency !== 'string' || !CURRENCY.test(currency)) throw new Error(BAD_OFFER)
    const body = {
      items: [{quantity: 1, price: {
        description: title, name: title, tax_mode: 'external',
        unit_price: {amount: String(amount), currency_code: currency},
        product: {name: title, tax_category: 'standard'},
      }}],
      currency_code: currency,
      collection_mode: 'automatic',
      custom_data: {idpass_invoice: order},
      checkout: {url: this.#checkoutUrl},
    }
    let response
    try {
      response = await this.#fetch(`${this.#host}/transactions`, {
        method: 'POST',
        headers: {Authorization: `Bearer ${this.#apiKey}`, 'Content-Type': 'application/json'},
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(30_000),
      })
    } catch {
      throw new Error(NO_PROVIDER)
    }
    if (response?.status !== 200 && response?.status !== 201) throw new Error(NO_PROVIDER)
    let answer
    try {
      answer = await response.json()
    } catch {
      throw new Error(BAD_SESSION)
    }
    const data = answer?.data
    if (typeof data?.id !== 'string' || !PADDLE_TRANSACTION.test(data.id)) throw new Error(BAD_SESSION)
    if (data.custom_data?.idpass_invoice !== order) throw new Error(BAD_SESSION)
    const url = httpsUrl(data.checkout?.url)
    if (url !== `${this.#checkoutUrl}?_ptxn=${data.id}`) throw new Error(BAD_SESSION)
    return Object.freeze({id: data.id, url})
  }
}

// Paddle sandbox adapter. apiKey comes from the server's secret store and must start with pdl_sdbx_apikey_.
export class PaddleSandboxCheckout extends PaddleCheckout {
  constructor(options = {}) {
    super(options, {keyPattern: /^pdl_sdbx_apikey_[A-Za-z0-9_]{10,200}$/, keyMessage: 'Yalnız test anahtarı kabul edilir', host: PADDLE_HOSTS.test})
  }

  get mode() {
    return 'test'
  }
}

// Paddle live adapter for the approved account. apiKey must start with pdl_live_apikey_.
// CheckoutSessions uses it only with liveApproved: true.
export class PaddleLiveCheckout extends PaddleCheckout {
  constructor(options = {}) {
    super(options, {keyPattern: /^pdl_live_apikey_[A-Za-z0-9_]{10,200}$/, keyMessage: 'Yalnız canlı anahtar kabul edilir', host: PADDLE_HOSTS.live})
  }

  get mode() {
    return 'live'
  }
}

// secret is the offer signing key from the server's secret store, at least 32 bytes.
// provider is StripeTestCheckout or PaddleSandboxCheckout: mode 'test' and createSession({orderId, plan, amount, currency, idempotencyKey}).
// liveApproved: true is the approved live setup. Then provider must be StripeLiveCheckout or PaddleLiveCheckout.
// A test provider is refused.
// store is SqlCheckouts in production: claim(row), save({orderId, leaseId, sessionId, url}) and release({orderId, leaseId}).
// now() is the server clock in UTC epoch milliseconds.
export class CheckoutSessions {
  #secret
  #provider
  #store
  #now
  #running = new Map()

  constructor({secret, provider, store, now = () => Date.now(), liveApproved = false} = {}) {
    this.#secret = key(secret)
    if (!provider || typeof provider.createSession !== 'function') throw new TypeError('Geçersiz ödeme sağlayıcısı')
    if (liveApproved === true) {
      if (provider.mode === 'test') throw new TypeError('Test ve canlı ödeme ayarları karışık')
      if (!(provider instanceof StripeLiveCheckout) && !(provider instanceof PaddleLiveCheckout)) throw new TypeError('Geçersiz ödeme sağlayıcısı')
    } else if (provider.mode !== 'test') {
      throw new TypeError('Yalnız test ödeme sağlayıcısı kullanılabilir')
    }
    if (!store || typeof store.claim !== 'function' || typeof store.save !== 'function' || typeof store.release !== 'function') {
      throw new TypeError('Geçersiz ödeme deposu')
    }
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#provider = provider
    this.#store = store
    this.#now = now
  }

  // customer comes from the verified session. offer is the signed text the page received.
  async open({customer, offer} = {}) {
    const name = segment(customer, 'Geçersiz müşteri')
    const order = verifyOffer(this.#secret, offer)
    if (order.customer !== name) throw new Error('Teklif bu müşteriye ait değil')
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now <= 0 || now > MAX_MS) throw new Error('Geçersiz saat')
    if (now >= order.expiresAt) throw new Error('Teklifin süresi doldu')

    // Two requests on this server for the same offer share one attempt.
    const running = `${order.orderId}\n${offer}`
    if (!this.#running.has(running)) {
      this.#running.set(running, this.#openOnce(order).finally(() => this.#running.delete(running)))
    }
    return this.#running.get(running)
  }

  async #storeCall(action) {
    try {
      return await action()
    } catch (error) {
      if (error?.message === UNCLEAR) throw error
      throw new Error('Ödeme deposu yanıt vermedi')
    }
  }

  async #openOnce(order) {
    const {orderId, customer, plan, amount, currency} = order
    const claim = await this.#storeCall(() => this.#store.claim(Object.freeze({orderId, customer, plan, amount, currency})))
    if (!claim || typeof claim.claimed !== 'boolean') throw new Error(UNCLEAR)
    if (!claim.claimed) {
      const row = savedRow(claim.row)
      if (row.orderId !== orderId || row.customer !== customer || row.plan !== plan || row.amount !== amount || row.currency !== currency) {
        throw new Error('Sipariş başka bir teklifle kayıtlı')
      }
      if (row.url === null && claim.retryExpired) throw new Error('Ödeme sağlayıcısındaki sipariş kaydını kontrol edin')
      if (row.url === null) throw new Error('Ödeme oturumu hazırlanıyor')
      return Object.freeze({status: 'existing', orderId, sessionId: row.sessionId, url: row.url})
    }

    const leaseId = segment(claim.leaseId, UNCLEAR)
    const release = async () => {
      try {
        await this.#store.release(Object.freeze({orderId, leaseId}))
      } catch {
        // A process crash or unavailable store recovers when the lease expires.
      }
    }
    let session
    try {
      session = await this.#provider.createSession(Object.freeze({orderId, plan, amount, currency, idempotencyKey: `idpass-checkout-${orderId}`}))
    } catch {
      await release()
      throw new Error(NO_PROVIDER)
    }
    const url = httpsUrl(session?.url)
    if (!url || typeof session?.id !== 'string' || !SEGMENT.test(session.id) || session.id.length > 128) {
      await release()
      throw new Error(BAD_SESSION)
    }
    try {
      const saved = await this.#storeCall(() => this.#store.save(Object.freeze({orderId, leaseId, sessionId: session.id, url})))
      if (saved !== true) throw new Error(UNCLEAR)
    } catch (error) {
      await release()
      throw error
    }
    return Object.freeze({status: 'created', orderId, sessionId: session.id, url})
  }
}
