// Keeps people working while their organization has an unpaid invoice.
// Billing never decides who is signed in. Keycloak does. An unpaid invoice only
// warns the admins and stops new paid add-ons.
import {SessionVerification} from '../headless.mjs'

const SEGMENT = /^[A-Za-z0-9._~-]+$/

const PAYMENT_STATES = {'payment.failed': 'declined', 'payment.succeeded': 'paid'}

const isSegment = value => typeof value === 'string' && SEGMENT.test(value) && value !== '.' && value !== '..'

function segment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new TypeError(message)
  return value
}

// Asks Keycloak whether a token still belongs to a live session (RFC 7662 token introspection).
// The token is never decoded here. A revoked or ended session comes back as inactive.
// clientSecret comes from server configuration. It is never stored by this module.
export function keycloakIntrospection({
  issuer,
  clientId,
  clientSecret,
  fetch = globalThis.fetch?.bind(globalThis),
  now = () => Date.now(),
} = {}) {
  if (typeof issuer !== 'string' || !/^https:\/\/[^/]+\/realms\/[^/]+$/.test(issuer)) throw new TypeError('Geçersiz sağlayıcı adresi')
  if (typeof clientId !== 'string' || !clientId) throw new TypeError('Geçersiz istemci')
  if (typeof clientSecret !== 'string' || !clientSecret) throw new TypeError('Geçersiz istemci')
  if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
  if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
  const url = issuer + '/protocol/openid-connect/token/introspect'
  const basic = 'Basic ' + Buffer.from(encodeURIComponent(clientId) + ':' + encodeURIComponent(clientSecret)).toString('base64')

  return async function session(token) {
    const response = await fetch(url, {
      method: 'POST',
      redirect: 'error',
      headers: {Authorization: basic, 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json'},
      body: new URLSearchParams({token, token_type_hint: 'access_token'}).toString(),
    })
    if (!response?.ok) {
      const error = new Error('Oturum doğrulanamadı')
      error.status = response?.status
      throw error
    }
    const body = await response.json()
    const audience = Array.isArray(body?.aud) ? body.aud : [body?.aud]
    if (!audience.includes(clientId) || body.azp !== clientId || body.typ !== 'Bearer' ||
        (body.client_id !== undefined && body.client_id !== clientId) ||
        (body.token_type !== undefined && body.token_type !== 'Bearer')) return {active: false}
    if (body?.active !== true || body.iss !== issuer || typeof body.sub !== 'string' || !body.sub ||
        !Number.isFinite(body.exp) || body.exp * 1000 <= now()) {
      return {active: false}
    }
    return {active: true, subject: body.sub}
  }
}

// session(token)                 resolves to {active, subject}. keycloakIntrospection builds one.
// billing(organization)          resolves to {overdue, invoice}. invoice names the unpaid invoice.
// notifyAdmins(organization, n)  shows notice n to the organization's admins.
export class BillingContinuity {
  #session
  #authorize
  #billing
  #notifyAdmins
  #warned = new Set()
  // organization -> the newest applied payment result: {state, invoice, occurredAt}
  #payments = new Map()

  constructor({session, billing, notifyAdmins, authorize} = {}) {
    if (typeof session !== 'function') throw new TypeError('Geçersiz oturum denetimi')
    if (typeof billing !== 'function') throw new TypeError('Geçersiz fatura denetimi')
    if (typeof notifyAdmins !== 'function') throw new TypeError('Geçersiz yönetici bildirimi')
    this.#authorize = authorize
    this.#session = session
    this.#billing = billing
    this.#notifyAdmins = notifyAdmins
  }

  // The identity check comes first and alone decides access.
  async #signedIn(token) {
    if (typeof token !== 'string' || token === '') return {status: 'signin-required', reason: 'session'}
    let answer
    try {
      answer = await this.#session(token)
    } catch (error) {
      return SessionVerification.isTemporaryOutage(error)
        ? {status: 'retry', reason: 'session-unavailable'}
        : {status: 'signin-required', reason: 'session'}
    }
    if (answer?.active !== true || typeof answer.subject !== 'string' || !answer.subject) {
      return {status: 'signin-required', reason: 'session'}
    }
    return {status: 'ok', subject: answer.subject}
  }

  // 'overdue', 'paid' or 'unknown'. A billing failure is never a sign-in failure.
  async #invoice(organization) {
    const payment = this.#payments.get(organization)
    if (payment?.state === 'declined') return {state: 'overdue', invoice: payment.invoice}
    try {
      const state = await this.#billing(organization)
      if (state?.overdue === true) return {state: 'overdue', invoice: typeof state.invoice === 'string' ? state.invoice : null}
      if (state?.overdue === false) return {state: 'paid'}
    } catch {
      // Fall through.
    }
    return {state: 'unknown'}
  }

  #warnKey(organization, invoice) {
    return organization + '\n' + (invoice ?? '')
  }

  async #warn(organization, invoice) {
    const key = this.#warnKey(organization, invoice)
    if (this.#warned.has(key)) return
    try {
      await this.#notifyAdmins(organization, {kind: 'invoice-overdue', invoice})
      this.#warned.add(key)
    } catch {
      // A failed notice is tried again on the next access. Work goes on.
    }
  }

  async #permitted(context) {
    try {
      return (await this.#authorize?.(context)) === true
    } catch {
      return false
    }
  }

  // Daily work. input is {token, organization}.
  async access(input) {
    const organization = segment(input?.organization, 'Geçersiz kurum')
    const who = await this.#signedIn(input?.token)
    if (who.status !== 'ok') return who
    if (!await this.#permitted({subject: who.subject, organization, action: 'access'})) {
      return {status: 'forbidden'}
    }
    const bill = await this.#invoice(organization)
    if (bill.state === 'overdue') await this.#warn(organization, bill.invoice)
    return {status: 'allowed', subject: who.subject, billing: bill.state}
  }

  // A new paid add-on. input is {token, organization, addon}.
  async startAddon(input) {
    const organization = segment(input?.organization, 'Geçersiz kurum')
    const addon = segment(input?.addon, 'Geçersiz eklenti')
    const who = await this.#signedIn(input?.token)
    if (who.status !== 'ok') return who
    if (!await this.#permitted({subject: who.subject, organization, action: 'startAddon', addon})) {
      return {status: 'forbidden'}
    }
    const bill = await this.#invoice(organization)
    if (bill.state === 'overdue') {
      await this.#warn(organization, bill.invoice)
      return {status: 'blocked', reason: 'invoice-overdue'}
    }
    if (bill.state === 'unknown') return {status: 'blocked', reason: 'billing-unknown'}
    return {status: 'allowed', subject: who.subject, addon}
  }

  // A verified payment result from the payment provider. The provider's library checks the signature first.
  // event is {type: 'payment.failed' | 'payment.succeeded', organization, invoice, occurredAt}.
  // occurredAt is the provider's event time in milliseconds. Results are applied in that order.
  // An event that is not newer than the last applied one is stale and changes nothing.
  async paymentResult(event) {
    const state = PAYMENT_STATES[event?.type]
    if (!state || !isSegment(event.organization) || !isSegment(event.invoice) ||
        !Number.isSafeInteger(event.occurredAt) || event.occurredAt < 0) {
      return {status: 'rejected', reason: 'bad-event'}
    }
    const {organization, invoice, occurredAt} = event
    const last = this.#payments.get(organization)
    if (last && occurredAt <= last.occurredAt) return {status: 'stale'}
    // Recorded before any wait, so a late event that arrives meanwhile sees it.
    this.#payments.set(organization, {state, invoice, occurredAt})
    const key = this.#warnKey(organization, invoice)
    if (state === 'paid') this.#warned.delete(key)
    try {
      await this.#notifyAdmins(organization, {kind: state === 'paid' ? 'payment-recovered' : 'payment-declined', invoice})
      if (state === 'declined') this.#warned.add(key)
    } catch {
      // A failed decline notice is sent again as an overdue notice on the next access.
    }
    return {status: 'applied', state}
  }
}
