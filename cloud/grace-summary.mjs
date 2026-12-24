// HTTP entry point for the billing panel: GET <path>.
// One server answer shows the free usage limit, current monthly usage, approval requirement and overage charge.
// The customer comes only from the server-verified session with billing:read permission.
// Any client-supplied customer, usage, price or approval parameter is refused.
// Usage and overage grace come from trusted server sources and OverageGrace.
// Nothing here writes an approval, starts a subscription, creates an invoice or takes a payment.
// The session token is only passed to the session check. It is never stored or returned.

import {quoteMonthly} from './quote.mjs'
import {GRACE_MS, OverageGrace} from './grace.mjs'

export const PERMISSION = 'billing:read'
export const FREE_LIMIT = 10_000

const BEARER = /^Bearer +([A-Za-z0-9._~+/=-]{1,8192})$/i
const CUSTOMER = /^[A-Za-z0-9._~-]{1,128}$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
const UNCLEAR = 'Özet doğrulanamadı'

const CUSTOMER_KEYS = new Set(['customer', 'account', 'organization', 'tenant', 'org', 'idptenant'])
const USAGE_KEYS = new Set(['usage', 'currentusage', 'total', 'count', 'users', 'retainedusers', 'limit', 'freelimit', 'overage'])
const PRICE_KEYS = new Set(['price', 'amount', 'cents', 'overagecents', 'chargecents', 'unitprice', 'unitcents', 'rate', 'currency', 'plan', 'tariff'])
const APPROVAL_KEYS = new Set(['approved', 'approvedat', 'approval', 'approvalrequired', 'consent', 'firstoverageat', 'graceendsat'])

const json = (status, body) => new Response(JSON.stringify(body), {
  status,
  headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
})

class HttpError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

const cleanKey = name => name.toLowerCase().replace(/[-_]/g, '')

function forbiddenMessage(key) {
  if (CUSTOMER_KEYS.has(key)) return 'Kurum istemciden seçilemez'
  if (USAGE_KEYS.has(key)) return 'Kullanım istemciden iletilemez'
  if (PRICE_KEYS.has(key)) return 'Fiyat istemciden iletilemez'
  if (APPROVAL_KEYS.has(key)) return 'Onay istemciden iletilemez'
  return null
}

function defaultPriceOf({overage}) {
  return quoteMonthly({retainedUsers: FREE_LIMIT + overage, branding: false, connections: 0}).usageCents
}

function rejectClientOverrides(request, url) {
  for (const name of url.searchParams.keys()) {
    throw new HttpError(400, forbiddenMessage(cleanKey(name)) ?? 'Geçersiz istek')
  }
  for (const name of request.headers.keys()) {
    if (!name.startsWith('x-')) continue
    const message = forbiddenMessage(cleanKey(name.replace(/^x-(idpass-)?/i, '')))
    if (message !== null) throw new HttpError(400, message)
  }
  const length = request.headers.get('content-length')
  if (request.body !== null || (length !== null && length !== '0')) {
    throw new HttpError(400, 'Geçersiz istek')
  }
}

function verifyDecision(decision, {customer, overage, overageCents, at}) {
  if (!decision || typeof decision !== 'object' || decision.customer !== customer) throw new Error(UNCLEAR)
  if (overage === 0) {
    if (decision.status !== 'within-limit' || decision.chargeCents !== 0) throw new Error(UNCLEAR)
    return {status: 'within-limit', chargeCents: 0, approvalRequired: false, firstOverageAt: null, graceEndsAt: null}
  }
  const {status, chargeCents, approvalRequired, firstOverageAt, graceEndsAt} = decision
  if (!Number.isSafeInteger(firstOverageAt) || firstOverageAt <= 0 || firstOverageAt > at) throw new Error(UNCLEAR)
  if (graceEndsAt !== firstOverageAt + GRACE_MS) throw new Error(UNCLEAR)
  const valid =
    (status === 'grace' && chargeCents === 0 && approvalRequired === false && at < graceEndsAt) ||
    (status === 'approval-required' && chargeCents === 0 && approvalRequired === true && at >= graceEndsAt) ||
    (status === 'billable' && chargeCents === overageCents && approvalRequired === false && at >= graceEndsAt)
  if (!valid) throw new Error(UNCLEAR)
  return {status, chargeCents, approvalRequired, firstOverageAt, graceEndsAt}
}

// grace is an OverageGrace from grace.mjs.
// usage.total({customer, month}) reads the server's monthly count, for example MonthlyUniqueUsers or SqlMonthlyUsers.
// session.check(accessToken) verifies the token on the server and returns {customer, permissions: [...]} or null.
// limitOf(customer) returns the customer's free usage limit or null for an unknown customer plan.
// priceOf({customer, limit, usage, overage}) returns the server's overage price in whole minor units.
// now() is the server clock in UTC epoch milliseconds.
export function graceSummaryHandler({
  grace,
  usage,
  session,
  limitOf = () => FREE_LIMIT,
  priceOf = defaultPriceOf,
  now = () => Date.now(),
  path = '/billing/grace-summary',
} = {}) {
  if (!(grace instanceof OverageGrace)) throw new TypeError('Geçersiz geçiş değerlendiricisi')
  if (typeof usage?.total !== 'function') throw new TypeError('Geçersiz kullanım kaynağı')
  if (typeof session?.check !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
  if (typeof limitOf !== 'function') throw new TypeError('Geçersiz sınır kaynağı')
  if (typeof priceOf !== 'function') throw new TypeError('Geçersiz fiyat kaynağı')
  if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
  if (typeof path !== 'string' || !path.startsWith('/')) throw new TypeError('Geçersiz yol')
  const target = path.replace(/\/+$/, '') || '/'

  return async request => {
    const cancelBody = () => {
      if (request?.body && !request.body.locked) void request.body.cancel().catch(() => {})
    }
    let url
    try {
      url = new URL(request.url)
    } catch {
      cancelBody()
      return json(400, {error: 'Geçersiz istek'})
    }
    if ((url.pathname.replace(/\/+$/, '') || '/') !== target) {
      cancelBody()
      return json(404, {error: 'Bulunamadı'})
    }
    if (request.method !== 'GET') {
      cancelBody()
      return json(405, {error: 'Yöntem desteklenmiyor'})
    }

    try {
      const token = BEARER.exec(request.headers.get('authorization') ?? '')?.[1]
      if (!token) throw new HttpError(401, 'Giriş gerekli')
      let verified
      try {
        verified = await session.check(token)
      } catch {
        throw new HttpError(503, 'Oturum doğrulanamadı')
      }
      if (!verified || typeof verified !== 'object' || ('active' in verified && verified.active !== true)) {
        throw new HttpError(401, 'Giriş gerekli')
      }
      if (verified.customer !== undefined && verified.organization !== undefined && verified.customer !== verified.organization) {
        throw new HttpError(403, 'Yetki yok')
      }
      const customer = verified.customer ?? verified.organization
      if (typeof customer !== 'string' || !CUSTOMER.test(customer) || customer === '.' || customer === '..' ||
          !Array.isArray(verified.permissions) || !verified.permissions.includes(PERMISSION)) {
        throw new HttpError(403, 'Yetki yok')
      }

      rejectClientOverrides(request, url)

      const at = now()
      if (!Number.isSafeInteger(at) || at <= 0 || at > MAX_MS) throw new Error(UNCLEAR)
      const month = new Date(at).toISOString().slice(0, 7)

      let limit
      try {
        limit = await limitOf(customer)
      } catch {
        throw new Error(UNCLEAR)
      }
      if (limit === null || limit === undefined) throw new HttpError(403, 'Bilinmeyen müşteri planı')
      if (!Number.isSafeInteger(limit) || limit <= 0) throw new Error(UNCLEAR)

      let currentUsage
      try {
        currentUsage = await usage.total(Object.freeze({customer, month}))
      } catch {
        throw new Error(UNCLEAR)
      }
      if (!Number.isSafeInteger(currentUsage) || currentUsage < 0) throw new Error(UNCLEAR)

      const overage = Math.max(0, currentUsage - limit)
      let overageCents = 0
      if (overage > 0) {
        try {
          overageCents = await priceOf(Object.freeze({customer, limit, usage: currentUsage, overage}))
        } catch {
          throw new Error(UNCLEAR)
        }
        if (!Number.isSafeInteger(overageCents) || overageCents < 0 || (overageCents === 0 && priceOf !== defaultPriceOf)) throw new Error(UNCLEAR)
      }

      let decision
      try {
        decision = await grace.evaluate(Object.freeze({customer, overageCents, exceeded: overage > 0, usageMonth: month}))
      } catch {
        throw new Error(UNCLEAR)
      }
      // Reading usage may take time. Recheck the clock before trusting the decision.
      const end = now()
      if (!Number.isSafeInteger(end) || end < at || end > MAX_MS ||
          new Date(end).toISOString().slice(0, 7) !== month) throw new Error(UNCLEAR)
      const checked = verifyDecision(decision, {customer, overage, overageCents, at: end})

      return json(200, {
        customer,
        month,
        status: checked.status,
        limit,
        usage: currentUsage,
        overage,
        overageCents,
        chargeCents: checked.chargeCents,
        approvalRequired: checked.approvalRequired,
        firstOverageAt: checked.firstOverageAt,
        graceEndsAt: checked.graceEndsAt,
      })
    } catch (error) {
      cancelBody()
      if (error instanceof HttpError) return json(error.status, {error: error.message})
      return json(503, {error: UNCLEAR})
    }
  }
}
