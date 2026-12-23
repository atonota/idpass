// Phone number verification. Runs on the application server, never in the browser.
// The code is bound to the person, the number and the operation. Only a keyed digest is kept in memory.
// Codes, numbers and tokens are never logged or put into error messages.

const PHONE = /^\+[1-9]\d{7,14}$/
const OPERATION = /^[a-z][a-z0-9-]{0,63}$/
const CODE = /^\d{6}$/

export function normalizePhone(value) {
  if (typeof value !== 'string') return null
  const phone = value.replace(/[\s().-]/g, '')
  return PHONE.test(phone) ? phone : null
}

function checkIdentity(identity) {
  if (!identity || typeof identity.issuer !== 'string' || !identity.issuer ||
      typeof identity.subject !== 'string' || !identity.subject) {
    throw new TypeError('Geçersiz kimlik')
  }
  return identity
}

function checkOperation(operation, allowed) {
  if (typeof operation !== 'string' || !OPERATION.test(operation) || !allowed.has(operation)) {
    throw new TypeError('Geçersiz işlem')
  }
  return operation
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

const FAILED = Object.freeze({verified: false})

export class PhoneVerification {
  #sender
  #directory
  #now
  #ttl
  #maxAttempts
  #operations
  #pending = new Map()
  #key

  // sender.send({phone, code, operation}) delivers the code, for example by SMS.
  // directory.setVerifiedPhone(identity, phone) records the result on the Keycloak user.
  constructor({sender, directory, operations = ['verify-phone'], ttlSeconds = 300, maxAttempts = 5, now = () => Date.now()}) {
    if (typeof sender?.send !== 'function') throw new TypeError('Geçersiz gönderici')
    if (typeof directory?.setVerifiedPhone !== 'function') throw new TypeError('Geçersiz kullanıcı dizini')
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < 30 || ttlSeconds > 900) throw new TypeError('Geçersiz süre')
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 10) throw new TypeError('Geçersiz deneme sayısı')
    this.#sender = sender
    this.#directory = directory
    this.#now = now
    this.#ttl = ttlSeconds * 1000
    this.#maxAttempts = maxAttempts
    this.#operations = new Set(operations)
    for (const operation of this.#operations) checkOperation(operation, this.#operations)
  }

  async #digest(identity, operation, phone, code) {
    this.#key ??= crypto.subtle.generateKey({name: 'HMAC', hash: 'SHA-256'}, false, ['sign'])
    const data = new TextEncoder().encode([identity.issuer, identity.subject, operation, phone, code].join('\0'))
    return new Uint8Array(await crypto.subtle.sign('HMAC', await this.#key, data))
  }

  #slot(identity, operation) {
    return JSON.stringify([identity.issuer, identity.subject, operation])
  }

  #code() {
    const limit = 4294000000 // largest multiple of 1e6 below 2^32, avoids modulo bias
    const buffer = new Uint32Array(1)
    do crypto.getRandomValues(buffer)
    while (buffer[0] >= limit)
    return String(buffer[0] % 1000000).padStart(6, '0')
  }

  // Sends a new code. A new request replaces the previous code for the same person and operation.
  async request({identity, phone, operation}) {
    checkIdentity(identity)
    checkOperation(operation, this.#operations)
    const number = normalizePhone(phone)
    if (!number) throw new TypeError('Geçersiz telefon numarası')
    const slot = this.#slot(identity, operation)
    const code = this.#code()
    const expiresAt = this.#now() + this.#ttl
    const entry = {digest: await this.#digest(identity, operation, number, code), expiresAt, attempts: 0}
    this.#pending.set(slot, entry)
    try {
      await this.#sender.send({phone: number, code, operation})
    } catch {
      if (this.#pending.get(slot) === entry) this.#pending.delete(slot)
      throw new Error('Doğrulama kodu gönderilemedi')
    }
    return Object.freeze({expiresAt})
  }

  // Verifies only when the code was sent to this number for this person and this operation.
  async confirm({identity, phone, operation, code}) {
    checkIdentity(identity)
    checkOperation(operation, this.#operations)
    const slot = this.#slot(identity, operation)
    const entry = this.#pending.get(slot)
    if (!entry) return FAILED
    if (this.#now() >= entry.expiresAt) {
      this.#pending.delete(slot)
      return FAILED
    }
    const number = normalizePhone(phone)
    const input = typeof code === 'string' ? code.trim() : ''
    const match = number !== null && CODE.test(input) &&
      sameBytes(await this.#digest(identity, operation, number, input), entry.digest)
    if (this.#pending.get(slot) !== entry) return FAILED
    if (!match) {
      entry.attempts++
      if (entry.attempts >= this.#maxAttempts) this.#pending.delete(slot)
      return FAILED
    }
    this.#pending.delete(slot)
    await this.#directory.setVerifiedPhone(identity, number)
    return Object.freeze({verified: true, phone: number, operation})
  }
}

// Records the verified number as Keycloak user attributes through the Admin REST API.
// accessToken() returns a service account token with manage-users rights. The token is not stored.
export class KeycloakPhoneDirectory {
  #base
  #realm
  #issuer
  #accessToken
  #fetch

  constructor({url, realm, accessToken, fetch = globalThis.fetch}) {
    const base = new URL(url)
    if (base.username || base.password || base.hash || base.search ||
        !(base.protocol === 'https:' || (base.protocol === 'http:' && base.hostname === 'localhost'))) {
      throw new TypeError('Geçersiz Keycloak adresi')
    }
    if (typeof realm !== 'string' || !realm) throw new TypeError('Geçersiz kimlik alanı')
    if (typeof accessToken !== 'function' || typeof fetch !== 'function') throw new TypeError('Geçersiz bağlantı')
    this.#base = base.href.replace(/\/+$/, '')
    this.#realm = realm
    this.#issuer = this.#base + '/realms/' + encodeURIComponent(realm)
    this.#accessToken = accessToken
    this.#fetch = fetch
  }

  async setVerifiedPhone(identity, phone) {
    checkIdentity(identity)
    if (identity.issuer !== this.#issuer) throw new Error('Kimlik bu sağlayıcıya ait değil')
    const user = this.#base + '/admin/realms/' + encodeURIComponent(this.#realm) + '/users/' + encodeURIComponent(identity.subject)
    const headers = {authorization: 'Bearer ' + await this.#accessToken(), 'content-type': 'application/json'}
    const current = await this.#fetch(user, {redirect: 'error', headers})
    if (!current.ok) throw new Error('Kullanıcı okunamadı')
    const representation = await current.json()
    const attributes = {...(representation.attributes ?? {}), phone_number: [phone], phone_number_verified: ['true']}
    const saved = await this.#fetch(user, {redirect: 'error', method: 'PUT', headers, body: JSON.stringify({attributes})})
    if (!saved.ok) throw new Error('Telefon numarası kaydedilemedi')
  }
}
