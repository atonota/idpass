// Opens support tickets and puts them in the right queue.
// Only the server decides the queue. A priority flag, header or plan name from the caller is never read.
// A ticket goes to the priority queue only when the caller's organization has an active subscription
// with the priority support entitlement. Keycloak names the caller and the organization.
// The ticket never carries the session token or any other session content.

import {randomUUID} from 'node:crypto'

export const PRIORITY_SUPPORT = 'priority-support'
const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const SUBJECT = /^[A-Za-z0-9._~-]{1,128}$/
// Strict UTC instant. A time without a zone would be read as local time.
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/
export const MAX_TITLE = 200
export const MAX_BODY = 10_000
// Includes JSON quoting and six-byte Unicode escapes for every allowed character.
export const MAX_REQUEST_BYTES = 64 * 1024
const SUBSCRIPTION_STATES = new Set(['active', 'cancelled', 'expired', 'inactive', 'suspended'])

// status follows HTTP: 400 bad input, 401 no valid session, 403 not allowed, 413 too large, 503 a trusted service failed.
export class SupportError extends Error {
  constructor(status, message) {
    super(message)
    this.name = 'SupportError'
    this.status = status
  }
}

const fail = (status, message) => { throw new SupportError(status, message) }

function text(value, max, message) {
  if (typeof value !== 'string') fail(400, message)
  const trimmed = value.trim()
  if (trimmed === '' || trimmed.length > max) fail(400, message)
  return trimmed
}

function instant(value) {
  if (typeof value !== 'string' || !INSTANT.test(value)) return undefined
  const ms = Date.parse(value)
  // A day that does not exist, such as 30 February, must not roll over to another day.
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 19) !== value.slice(0, 19)) return undefined
  return ms
}

async function readTicket(request) {
  const invalid = 'Geçersiz destek talebi'
  const tooLarge = 'Destek talebi çok büyük'
  const length = request.headers.get('content-length')
  if (length !== null && !/^\d+$/.test(length)) fail(400, invalid)
  if (Number(length) > MAX_REQUEST_BYTES) fail(413, tooLarge)
  if (!request.body) fail(400, invalid)

  const reader = request.body.getReader()
  try {
    const bytes = new Uint8Array(MAX_REQUEST_BYTES)
    let used = 0
    while (true) {
      const {done, value} = await reader.read()
      if (done) break
      if (!(value instanceof Uint8Array) || !value.byteLength) fail(400, invalid)
      if (value.byteLength > MAX_REQUEST_BYTES - used) fail(413, tooLarge)
      bytes.set(value, used)
      used += value.byteLength
    }
    const payload = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes.subarray(0, used)))
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) fail(400, invalid)
    return payload
  } catch (error) {
    if (error instanceof SupportError) throw error
    fail(400, invalid)
  } finally {
    reader.releaseLock()
  }
}

// Server side support tickets.
//
// verifyAccessToken(token) is the server's trusted check of a Keycloak access token: signature,
// expiry and token type. It resolves to the verified claims {iss, aud, azp, sub, idp_tenant}.
// An unverified token is never decoded here.
//
// subscriptions.find({organization, signal}) is the server's trusted billing record. It resolves to
// null when the organization has no subscription, otherwise
// {organization, status, entitlements, expiresAt} where expiresAt is an ISO instant or null.
//
// queue.enqueue(ticket) stores one ticket. ticket.lane is 'priority' or 'normal'.
export class SupportTickets {
  #verify
  #subscriptions
  #queue
  #issuer
  #audience
  #clients
  #now
  #newId

  constructor({verifyAccessToken, subscriptions, queue, issuer, audience, clients, now = () => Date.now(), newId = randomUUID} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (typeof subscriptions?.find !== 'function') throw new TypeError('Geçersiz abonelik kaydı')
    if (typeof queue?.enqueue !== 'function') throw new TypeError('Geçersiz destek kuyruğu')
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Geçersiz kimlik sağlayıcı')
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    if (!Array.isArray(clients) || clients.length === 0 || !clients.every(c => typeof c === 'string' && c !== '')) {
      throw new TypeError('Geçersiz uygulama listesi')
    }
    if (typeof now !== 'function' || typeof newId !== 'function') throw new TypeError('Geçersiz yardımcı')
    this.#verify = verifyAccessToken
    this.#subscriptions = subscriptions
    this.#queue = queue
    this.#issuer = issuer
    this.#audience = audience
    this.#clients = new Set(clients)
    this.#now = now
    this.#newId = newId
  }

  // The user, the organization and the application come from the verified token only.
  async #caller(token) {
    if (typeof token !== 'string' || token === '') fail(401, 'Giriş gerekli')
    let claims
    try {
      claims = await this.#verify(token)
    } catch {
      fail(401, 'Oturum doğrulanamadı')
    }
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) fail(401, 'Oturum doğrulanamadı')
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (!audiences.includes(this.#audience)) fail(401, 'Oturum doğrulanamadı')
    if (typeof claims.sub !== 'string' || !SUBJECT.test(claims.sub)) fail(401, 'Oturum doğrulanamadı')
    // Only the listed applications may open tickets.
    if (typeof claims.azp !== 'string' || !this.#clients.has(claims.azp)) fail(403, 'Bu uygulama destek talebi açamaz')
    const organization = claims.idp_tenant
    if (typeof organization !== 'string' || !ORGANIZATION_ID.test(organization)) fail(403, 'Kurum bulunamadı')
    return {subject: claims.sub, organization, client: claims.azp}
  }

  // A broken or missing answer never grants priority. A failed lookup stops the ticket,
  // so the caller can try again instead of waiting in the wrong queue.
  async #priority(organization, signal) {
    let record
    try {
      record = await this.#subscriptions.find({organization, signal})
    } catch {
      fail(503, 'Abonelik şu anda doğrulanamıyor')
    }
    if (record === null) return false
    const end = record?.expiresAt === null ? null : instant(record?.expiresAt)
    if (!record || typeof record !== 'object' || record.organization !== organization ||
        !SUBSCRIPTION_STATES.has(record.status) || end === undefined ||
        !Array.isArray(record.entitlements) ||
        !record.entitlements.every(item => typeof item === 'string' && item.trim())) {
      fail(503, 'Abonelik şu anda doğrulanamıyor')
    }
    return record.status === 'active' && record.entitlements.includes(PRIORITY_SUPPORT) &&
      (end === null || this.#clock() < end)
  }

  #clock() {
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now < 0) fail(503, 'Geçersiz saat')
    return now
  }

  // input is {token, title, body, organization?, signal?}.
  // A named organization must be the caller's own organization.
  async open(input) {
    if (!input || typeof input !== 'object') fail(400, 'Geçersiz destek talebi')
    return this.#enqueue(await this.#caller(input.token), input)
  }

  // Authenticate exactly once before reading any part of the request body.
  async openRequest(request) {
    const match = /^Bearer +([a-z0-9._~+/-]+=*)$/i.exec(request.headers.get('authorization') ?? '')
    if (!match) fail(401, 'Giriş gerekli')
    const caller = await this.#caller(match[1])
    const {title, body, organization} = await readTicket(request)
    return this.#enqueue(caller, {title, body, organization, signal: request.signal})
  }

  async #enqueue(caller, input) {
    if (input.organization !== undefined && input.organization !== caller.organization) {
      fail(403, 'Başka kurum için destek talebi açılamaz')
    }
    const title = text(input.title, MAX_TITLE, 'Başlık 1 ile 200 karakter arasında olmalı')
    const body = text(input.body, MAX_BODY, 'Açıklama 1 ile 10000 karakter arasında olmalı')
    const priority = await this.#priority(caller.organization, input.signal)
    const ticket = Object.freeze({
      id: this.#newId(),
      lane: priority ? 'priority' : 'normal',
      organization: caller.organization,
      subject: caller.subject,
      client: caller.client,
      title,
      body,
      createdAt: new Date(this.#clock()).toISOString(),
    })
    try {
      await this.#queue.enqueue(ticket)
    } catch {
      fail(503, 'Destek talebi şu anda kaydedilemiyor')
    }
    return Object.freeze({id: ticket.id, lane: ticket.lane, organization: ticket.organization, createdAt: ticket.createdAt})
  }
}

const json = (status, body) => new Response(JSON.stringify(body), {
  status,
  headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
})

// Web standard request handler for POST <base>.
// The body is {title, body, organization?}. No caller-provided field can choose the queue.
export function supportTicketHandler(tickets, {base = '/support/tickets'} = {}) {
  if (!(tickets instanceof SupportTickets)) throw new TypeError('Eksik destek talepleri')
  return async request => {
    const path = new URL(request.url).pathname.replace(/\/+$/, '')
    if (path !== base) return json(404, {error: 'Bulunamadı'})
    if (request.method !== 'POST') return json(405, {error: 'Yöntem desteklenmiyor'})
    try {
      return json(201, await tickets.openRequest(request))
    } catch (error) {
      // Stop the upload even when authentication failed before the first read.
      if (request.body && !request.body.locked) void request.body.cancel().catch(() => {})
      if (error instanceof SupportError) return json(error.status, {error: error.message})
      return json(503, {error: 'Destek talebi şu anda kaydedilemiyor'})
    }
  }
}
