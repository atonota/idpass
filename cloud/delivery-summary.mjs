// HTTP entry point for the billing panel: GET <path>?period=YYYY-MM.
// One answer shows the saved monthly service draft and the paid message cost as separate parts.
// The customer is taken only from the server-verified session. A customer, account, organization
// or tenant in the request is refused. Only a finished UTC month can be shown.
// Everything is read only. Nothing here creates an invoice, takes a payment or sends a message.
// The session token is only passed to the session check. It is never stored or returned.

import {DeliveryCostReport} from './delivery-cost.mjs'

export const PERMISSION = 'billing:read'
const BEARER = /^Bearer ([A-Za-z0-9._~+/=-]{1,8192})$/
const CUSTOMER = /^[A-Za-z0-9._~-]{1,128}$/
const PERIOD = /^\d{4}-(0[1-9]|1[0-2])$/
const CURRENCY = /^[A-Z]{3}$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
const FOREIGN = new Set(['customer', 'account', 'organization', 'tenant'])
const UNCLEAR = 'Özet doğrulanamadı'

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

const whole = value => Number.isSafeInteger(value) && value >= 0

// Checks the saved draft again, so a broken amount is never shown as a valid total.
function service(value, customer, period) {
  if (!value || typeof value !== 'object' || value.customer !== customer || value.month !== period) throw new Error(UNCLEAR)
  if (typeof value.number !== 'string' || typeof value.currency !== 'string' || !CURRENCY.test(value.currency)) throw new Error(UNCLEAR)
  if (!Array.isArray(value.lines)) throw new Error(UNCLEAR)
  let total = 0
  const lines = value.lines.map(line => {
    if (!line || typeof line !== 'object' || (line.kind !== 'usage' && line.kind !== 'extra') ||
        typeof line.id !== 'string' || typeof line.description !== 'string' || !whole(line.amount)) throw new Error(UNCLEAR)
    total += line.amount
    return {kind: line.kind, id: line.id, description: line.description, amount: line.amount}
  })
  if (!Number.isSafeInteger(total) || value.total !== total) throw new Error(UNCLEAR)
  return {number: value.number, currency: value.currency, total, lines}
}

// Message lines keep their own currency. Totals are per currency and never added to the service total.
function messages(lines) {
  const totals = new Map()
  const shown = lines.map(line => {
    if (!CURRENCY.test(line.currency) || !whole(line.amount) || !whole(line.count) || !whole(line.unitPrice) ||
        line.amount !== line.count * line.unitPrice) throw new Error(UNCLEAR)
    const sum = (totals.get(line.currency) ?? 0) + line.amount
    if (!Number.isSafeInteger(sum)) throw new Error(UNCLEAR)
    totals.set(line.currency, sum)
    return {channel: line.channel, currency: line.currency, count: line.count, unitPrice: line.unitPrice, amount: line.amount}
  })
  return {lines: shown, totals: [...totals].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([currency, amount]) => ({currency, amount}))}
}

// costs is a DeliveryCostReport. drafts.find({customer, month}) reads the saved draft, for example SqlDrafts.
// session.check(accessToken) verifies the token on the server and returns
// {customer, permissions: [...]} or null. The customer must be the one the session is allowed to see.
// now() is the server clock in UTC epoch milliseconds.
export function deliverySummaryHandler({costs, drafts, session, now = () => Date.now(), path = '/billing/delivery-summary'} = {}) {
  if (!(costs instanceof DeliveryCostReport)) throw new TypeError('Geçersiz gider raporu')
  if (typeof drafts?.find !== 'function') throw new TypeError('Geçersiz taslak deposu')
  if (typeof session?.check !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
  if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
  return async request => {
    const url = new URL(request.url)
    if (url.pathname.replace(/\/+$/, '') !== path) return json(404, {error: 'Bulunamadı'})
    if (request.method !== 'GET') return json(405, {error: 'Yöntem desteklenmiyor'})
    try {
      const token = BEARER.exec(request.headers.get('authorization') ?? '')?.[1]
      if (!token) throw new HttpError(401, 'Giriş gerekli')
      let verified
      try {
        verified = await session.check(token)
      } catch {
        throw new HttpError(503, 'Oturum doğrulanamadı')
      }
      if (!verified || typeof verified !== 'object') throw new HttpError(401, 'Giriş gerekli')
      const customer = verified.customer
      if (typeof customer !== 'string' || !CUSTOMER.test(customer) || customer === '.' || customer === '..' ||
          !Array.isArray(verified.permissions) || !verified.permissions.includes(PERMISSION)) throw new HttpError(403, 'Yetki yok')

      for (const name of url.searchParams.keys()) {
        if (FOREIGN.has(name.toLowerCase())) throw new HttpError(400, 'Kurum istemciden seçilemez')
        if (name !== 'period') throw new HttpError(400, 'Geçersiz istek')
      }
      const asked = url.searchParams.getAll('period')
      const period = asked.length === 1 ? asked[0] : null
      if (period === null || !PERIOD.test(period)) throw new HttpError(400, 'Geçersiz dönem')
      const at = now()
      if (!Number.isSafeInteger(at) || at <= 0 || at > MAX_MS) throw new Error(UNCLEAR)
      if (period >= new Date(at).toISOString().slice(0, 7)) throw new HttpError(400, 'Dönem henüz kapanmadı')

      let saved
      try {
        saved = await drafts.find({customer, month: period})
      } catch {
        throw new Error(UNCLEAR)
      }
      if (saved === null || saved === undefined) throw new HttpError(404, 'Hizmet taslağı bulunamadı')
      const shownService = service(saved, customer, period)
      let lines
      try {
        lines = await costs.lines({account: customer, period})
      } catch {
        throw new Error(UNCLEAR)
      }
      return json(200, {customer, period, service: shownService, messages: messages(lines)})
    } catch (error) {
      if (error instanceof HttpError) return json(error.status, {error: error.message})
      return json(503, {error: UNCLEAR})
    }
  }
}
