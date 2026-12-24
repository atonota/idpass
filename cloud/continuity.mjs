// Keeps people working while their organization has an unpaid invoice.
// Billing never decides who is signed in. Keycloak does. An unpaid invoice only
// warns the admins and stops new paid add-ons.
import {randomUUID} from 'node:crypto'
import {readFile, rename, writeFile} from 'node:fs/promises'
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

// A stored payment result: {state: 'declined' | 'paid', invoice, occurredAt, notified}.
function paymentRecord(value) {
  return value && (value.state === 'declined' || value.state === 'paid') && isSegment(value.invoice) &&
    Number.isSafeInteger(value.occurredAt) && value.occurredAt >= 0 && typeof value.notified === 'boolean'
    ? {state: value.state, invoice: value.invoice, occurredAt: value.occurredAt, notified: value.notified}
    : undefined
}

// Keeps payment results in memory only. They are lost when the process ends.
function memoryPayments() {
  const records = new Map()
  return {get: async organization => records.get(organization), set: async (organization, record) => { records.set(organization, record) }}
}

// Keeps payment results in a JSON file, so a restart does not forget them.
// One process owns the file. Each write goes to a temporary file first and then replaces the old one.
// A missing file means no results yet. An unreadable file is an error and is never overwritten.
export function paymentResultFile(path) {
  if (typeof path !== 'string' || !path) throw new TypeError('Geçersiz dosya yolu')
  async function load() {
    let text
    try {
      text = await readFile(path, 'utf8')
    } catch (error) {
      if (error?.code === 'ENOENT') return {}
      throw error
    }
    const data = JSON.parse(text)
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Geçersiz ödeme kaydı')
    return data
  }
  return {
    async get(organization) {
      const data = await load()
      return Object.hasOwn(data, organization) ? data[organization] : undefined
    },
    async set(organization, record) {
      const data = await load()
      data[organization] = record
      const temporary = path + '.' + randomUUID() + '.tmp'
      await writeFile(temporary, JSON.stringify(data), {mode: 0o600})
      await rename(temporary, path)
    },
  }
}

// session(token)                 resolves to {active, subject}. keycloakIntrospection builds one.
// billing(organization)          resolves to {overdue, invoice}. invoice names the unpaid invoice.
// notifyAdmins(organization, n)  shows notice n to the organization's admins.
// payments                       optional result store {get(organization), set(organization, record)}.
//                                paymentResultFile builds one. Without it, results live in memory only.
export class BillingContinuity {
  #session
  #authorize
  #billing
  #notifyAdmins
  #warned = new Set()
  // organization -> the newest applied payment result. See paymentRecord.
  #payments
  // Payment results are applied one at a time, so a late event always sees the newer one.
  #queue = Promise.resolve()

  constructor({session, billing, notifyAdmins, authorize, payments = memoryPayments()} = {}) {
    if (typeof payments?.get !== 'function' || typeof payments?.set !== 'function') throw new TypeError('Geçersiz ödeme deposu')
    this.#payments = payments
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
    let payment
    try {
      payment = paymentRecord(await this.#payments.get(organization))
    } catch {
      // The billing service still answers.
    }
    if (payment?.state === 'declined') {
      // The decline notice was sent before a restart. Do not send it again.
      if (payment.notified) this.#warned.add(this.#warnKey(organization, payment.invoice))
      return {state: 'overdue', invoice: payment.invoice}
    }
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
  // If the store cannot be read or written, nothing changes and the result is {status: 'retry'}.
  // The provider then sends the event again.
  paymentResult(event) {
    const result = this.#queue.then(() => this.#applyPayment(event))
    this.#queue = result.catch(() => {})
    return result
  }

  async #applyPayment(event) {
    const state = PAYMENT_STATES[event?.type]
    if (!state || !isSegment(event.organization) || !isSegment(event.invoice) ||
        !Number.isSafeInteger(event.occurredAt) || event.occurredAt < 0) {
      return {status: 'rejected', reason: 'bad-event'}
    }
    const {organization, invoice, occurredAt} = event
    const record = {state, invoice, occurredAt, notified: false}
    try {
      const stored = await this.#payments.get(organization)
      const last = paymentRecord(stored)
      if (stored !== undefined && !last) return {status: 'retry', reason: 'store-unavailable'}
      if (last && occurredAt <= last.occurredAt) return {status: 'stale'}
      // Stored before the notice, so the result survives a failed notice or a restart.
      await this.#payments.set(organization, record)
    } catch {
      return {status: 'retry', reason: 'store-unavailable'}
    }
    const key = this.#warnKey(organization, invoice)
    if (state === 'paid') this.#warned.delete(key)
    try {
      await this.#notifyAdmins(organization, {kind: state === 'paid' ? 'payment-recovered' : 'payment-declined', invoice})
      if (state === 'declined') {
        this.#warned.add(key)
        await this.#payments.set(organization, {...record, notified: true}).catch(() => {})
      }
    } catch {
      // A failed decline notice is sent again as an overdue notice on the next access.
    }
    return {status: 'applied', state}
  }
}
