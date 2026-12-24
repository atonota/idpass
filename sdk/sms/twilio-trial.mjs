// Server only. Construct once per explicitly approved trial, never per incoming request.
// This adapter deliberately provides no automatic retry after an uncertain delivery.
import {createHmac, randomBytes} from 'node:crypto'
import {closeSync, existsSync, lstatSync, openSync} from 'node:fs'
import {dirname, isAbsolute} from 'node:path'
import {DatabaseSync} from 'node:sqlite'
import {PhoneVerification, normalizePhone} from '../../phone.mjs'

const operation = 'verify-phone'
const accepted = new Set(['queued', 'sending', 'sent', 'delivered'])
const validPhone = number => typeof number === 'string' && normalizePhone(number) === number
const failed = Object.freeze({verified: false})

// Keep the random grant secret outside SQLite. The database never contains raw identifiers.
function binding(id, {issuer, subject}, phone) {
  return createHmac('sha256', Buffer.from(id, 'hex'))
    .update(JSON.stringify([operation, issuer, subject, phone])).digest('hex')
}

function privateDatabase(path, initialize = false) {
  const folder = lstatSync(dirname(path))
  if (!folder.isDirectory() || folder.uid !== process.getuid() || (folder.mode & 0o077)) {
    throw new Error('İzin klasörü yalnızca sunucu hesabına açık olmalı')
  }
  if (initialize && !existsSync(path)) closeSync(openSync(path, 'wx', 0o600))
  const file = lstatSync(path)
  if (!file.isFile() || (file.mode & 0o077) || file.uid !== process.getuid()) {
    throw new Error('İzin dosyası yalnızca sunucu hesabına açık olmalı')
  }
  return new DatabaseSync(path)
}

// Only the trusted approval step may call this. Never issue a grant from a send request.
export function issueTwilioApproval({approvalDatabase, approvedIdentity, approvedPhone}) {
  const {issuer, subject} = approvedIdentity ?? {}
  const phone = normalizePhone(approvedPhone)
  if (!isAbsolute(approvalDatabase) || !phone || typeof issuer !== 'string' || !issuer ||
      typeof subject !== 'string' || !subject) throw new TypeError('SMS izni geçersiz')
  const db = privateDatabase(approvalDatabase, true)
  try {
    const id = randomBytes(32).toString('hex')
    db.exec('CREATE TABLE IF NOT EXISTS sms_bound_approvals (binding TEXT PRIMARY KEY, used INTEGER NOT NULL DEFAULT 0)')
    db.prepare('INSERT INTO sms_bound_approvals (binding) VALUES (?)').run(binding(id, {issuer, subject}, phone))
    return id
  } finally { db.close() }
}

// A private connection in autocommit mode keeps the claim outside callers' transactions.
// No grant is created by a request. A lost, locked or uninitialized database fails closed.
function consumeApproval(path, id, {identity, phone}) {
  try {
    const db = privateDatabase(path)
    try {
      db.exec('PRAGMA synchronous = FULL')
      return db.prepare('UPDATE sms_bound_approvals SET used = 1 WHERE binding = ? AND used = 0')
        .run(binding(id, identity, phone)).changes === 1
    } finally { db.close() }
  } catch { return false }
}

export function createTwilioTrial({
  approvalId, approvalDatabase,
  approvedPhone, approvedIdentity, from, accountSid, keySid, keySecret, directory,
  fetch = globalThis.fetch, timeoutMs = 5000, now = Date.now,
}) {
  const {issuer, subject} = approvedIdentity ?? {}
  if (typeof approvalDatabase !== 'string' || !isAbsolute(approvalDatabase) ||
      typeof approvalId !== 'string' || !/^[a-f0-9]{64}$/.test(approvalId) ||
      !validPhone(approvedPhone) || !validPhone(from) || approvedPhone === from ||
      typeof issuer !== 'string' || !issuer || typeof subject !== 'string' || !subject ||
      typeof accountSid !== 'string' || !/^AC[a-f0-9]{32}$/i.test(accountSid) ||
      typeof keySid !== 'string' || !/^SK[a-f0-9]{32}$/i.test(keySid) ||
      typeof keySecret !== 'string' || !keySecret.trim() || typeof fetch !== 'function' ||
      !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 15000) {
    throw new TypeError('SMS deneme ayarları geçersiz')
  }

  const authorized = ({identity, phone}) => identity?.issuer === issuer &&
    identity.subject === subject && normalizePhone(phone) === approvedPhone
  const target = {identity: Object.freeze({issuer, subject}), phone: approvedPhone, operation}
  const sender = {
    async send({code}) {
      const response = await fetch('https://api.twilio.com/2010-04-01/Accounts/' + accountSid + '/Messages.json', {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
        headers: {authorization: 'Basic ' + Buffer.from(keySid + ':' + keySecret).toString('base64')},
        body: new URLSearchParams({From: from, To: approvedPhone, Body: 'idpass kodunuz ' + code}),
      })
      if (response.status !== 201 || response.redirected) {
        await response.body?.cancel()
        throw new Error('SMS isteği reddedildi')
      }
      const result = await response.json()
      // A returned sender must be the fixed sender. The provider must never swap it silently.
      if (result.account_sid !== accountSid || result.to !== approvedPhone || !/^SM[a-f0-9]{32}$/i.test(result.sid) ||
          (Object.hasOwn(result, 'from') && result.from !== from) ||
          result.error_code != null || !accepted.has(result.status)) throw new Error('SMS yanıtı geçersiz')
    },
  }
  const verification = new PhoneVerification({sender, directory, now})
  let attempted = false
  let ready = false
  return Object.freeze({
    async request(input) {
      if (attempted || !authorized(input) || !consumeApproval(approvalDatabase, approvalId, target)) {
        throw new Error('SMS denemesine izin verilmedi')
      }
      // Claim before the first await, so concurrent requests cannot replace a pending code.
      attempted = true
      const result = await verification.request(target)
      ready = true
      return result
    },
    async confirm(input) {
      if (!ready || !authorized(input)) return failed
      try {
        const result = await verification.confirm({...target, code: input.code})
        return result.verified ? Object.freeze({verified: true}) : failed
      } catch {
        throw new Error('Doğrulama sonucu kaydedilemedi')
      }
    },
  })
}
