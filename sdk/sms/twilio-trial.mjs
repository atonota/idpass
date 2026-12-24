// Server only. Construct once per explicitly approved trial, never per incoming request.
// This adapter deliberately provides no automatic retry after an uncertain delivery.
import {statSync} from 'node:fs'
import {isAbsolute} from 'node:path'
import {DatabaseSync} from 'node:sqlite'
import {PhoneVerification, normalizePhone} from '../../phone.mjs'

const operation = 'verify-phone'
const accepted = new Set(['queued', 'sending', 'sent', 'delivered'])
const validPhone = number => typeof number === 'string' && normalizePhone(number) === number
const failed = Object.freeze({verified: false})

// A private connection in autocommit mode keeps the claim outside callers' transactions.
// No grant is created by a request. A lost, locked or uninitialized database fails closed.
function consumeApproval(path, id) {
  try {
    if (!statSync(path).isFile()) return false
    const db = new DatabaseSync(path)
    try {
      db.exec('PRAGMA synchronous = FULL')
      return db.prepare('UPDATE sms_approvals SET used = 1 WHERE id = ? AND used = 0').run(id).changes === 1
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
      typeof approvalId !== 'string' || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(approvalId) ||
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
      if (result.account_sid !== accountSid || result.to !== approvedPhone || !/^SM[a-f0-9]{32}$/i.test(result.sid) ||
          result.error_code != null || !accepted.has(result.status)) throw new Error('SMS yanıtı geçersiz')
    },
  }
  const verification = new PhoneVerification({sender, directory, now})
  let attempted = false
  let ready = false
  return Object.freeze({
    async request(input) {
      if (attempted || !authorized(input) || !consumeApproval(approvalDatabase, approvalId)) {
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
