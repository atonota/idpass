// Mail queue between Keycloak and the real mail server.
// Keycloak sends every message to this relay instead of the mail server. Set smtpServer.host to the relay.
// A message can wait in the queue, for example while the mail server is down.
// Keycloak links carry an action token that expires. The queue reads that time again just before
// each delivery attempt. A message whose link already expired is dropped and never reaches the person.
// Keycloak still checks every token when the link is opened. This queue only stops dead links early.
// The queue never logs or returns a message body, a link or a token.
import {createServer} from 'node:net'

const ACTION_LINK = /\/login-actions\/action-token\?[^\s"'<>]*/g
const KEY = /(?:^|[?&]|&amp;)key=([A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*)/
const ADDRESS = /^[^\s<>@",;]+@[^\s<>@",;]+$/

function headerBlock(raw) {
  const split = raw.search(/\r?\n\r?\n/)
  const head = split < 0 ? raw : raw.slice(0, split)
  const body = split < 0 ? '' : raw.slice(split).replace(/^\r?\n\r?\n/, '')
  const headers = new Map()
  for (const line of head.replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/)) {
    const colon = line.indexOf(':')
    if (colon > 0) headers.set(line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim())
  }
  return {headers, body}
}

function decode(body, encoding) {
  if (/^base64$/i.test(encoding)) return Buffer.from(body.replace(/\s+/g, ''), 'base64').toString('utf8')
  if (/^quoted-printable$/i.test(encoding)) {
    const bytes = Buffer.from(body.replace(/=\r?\n/g, ''), 'latin1').toString('latin1')
      .replace(/=([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    return Buffer.from(bytes, 'latin1').toString('utf8')
  }
  return body
}

// Returns every readable text of a MIME message, with each part decoded.
function texts(raw, depth = 0) {
  const {headers, body} = headerBlock(raw)
  const type = headers.get('content-type') ?? 'text/plain'
  const boundary = /boundary="?([^";]+)"?/i.exec(type)?.[1]
  if (/^multipart\//i.test(type) && boundary && depth < 8) {
    const parts = body.split('--' + boundary)
    return parts.slice(1).filter(part => !part.startsWith('--')).flatMap(part => texts(part.replace(/^\r?\n/, ''), depth + 1))
  }
  return [decode(body, headers.get('content-transfer-encoding') ?? '')]
}

// The earliest expiry of the Keycloak links in a message, in milliseconds.
// Returns null when the message has no Keycloak link. Returns 0 when a link has no readable expiry,
// so a link that cannot be checked is treated as expired.
export function linkDeadline(raw) {
  if (typeof raw !== 'string') return 0
  let deadline = null
  for (const text of texts(raw)) {
    for (const [link] of text.matchAll(ACTION_LINK)) {
      let exp
      try {
        const payload = KEY.exec(link)?.[2]
        exp = payload ? JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')).exp : undefined
      } catch {
        exp = undefined
      }
      const time = Number.isFinite(exp) && exp > 0 ? exp * 1000 : 0
      deadline = deadline === null ? time : Math.min(deadline, time)
    }
  }
  return deadline
}

// Holds messages until the mail server accepts them. Keep one queue per relay.
export class MailQueue {
  #transport
  #now
  #items = []
  #maxBytes
  #maxMessages
  #bytes = 0
  #flushing = null

  // transport.relay({to, data}) forwards one message. SmtpMailer from '@atonota/idpass/alerts' fits.
  constructor({transport, now = Date.now, maxMessages = 100, maxBytes = 8 * 1024 * 1024}) {
    if (![maxMessages, maxBytes].every(value => Number.isSafeInteger(value) && value > 0)) {
      throw new TypeError('Geçersiz kuyruk sınırı')
    }
    this.#maxBytes = maxBytes
    this.#maxMessages = maxMessages
    if (typeof transport?.relay !== 'function') throw new TypeError('Geçersiz posta aktarıcı')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#transport = transport
    this.#now = now
  }

  get size() { return this.#items.length }

  // Accepts one recipient per message. A message whose link already expired is not queued.
  add({to, data}) {
    if (typeof to !== 'string' || !ADDRESS.test(to)) throw new TypeError('Tek alıcı gerekir')
    if (typeof data !== 'string' || !data) throw new TypeError('Geçersiz ileti')
    const bytes = Buffer.byteLength(data)
    if (this.#items.length >= this.#maxMessages || this.#bytes + bytes > this.#maxBytes) {
      throw Object.assign(new Error('Posta kuyruğu dolu'), {code: 'QUEUE_FULL'})
    }
    const deadline = linkDeadline(data)
    if (deadline !== null && deadline <= this.#now()) return {queued: 0, expired: 1}
    this.#items.push({to, data, bytes, deadline})
    this.#bytes += bytes
    return {queued: 1, expired: 0}
  }

  // Tries every waiting message once, oldest first. The link time is checked again right before sending.
  // A failed delivery stays in the queue for the next attempt. Returns only counts.
  flush() {
    this.#flushing ??= Promise.resolve().then(() => this.#run())
    return this.#flushing
  }

  async #run() {
    const result = {sent: 0, expired: 0, failed: 0}
    try {
      let index = 0
      while (index < this.#items.length) {
        const item = this.#items[index]
        if (item.deadline !== null && item.deadline <= this.#now()) {
          this.#remove(item)
          result.expired++
          continue
        }
        try {
          await this.#transport.relay({to: item.to, data: item.data})
          this.#remove(item)
          result.sent++
        } catch {
          result.failed++
          index++
        }
      }
    } finally {
      this.#flushing = null
    }
    return result
  }

  #remove(item) {
    const index = this.#items.indexOf(item)
    if (index >= 0) {
      this.#items.splice(index, 1)
      this.#bytes -= item.bytes
    }
  }
}

// A small SMTP server that Keycloak uses as its mail server. It accepts messages into a MailQueue
// and starts a delivery attempt after each one. Only numeric loopback addresses are allowed.
export class MailRelay {
  #queue
  #server
  #limit
  #retry
  #timer = null
  #closed = false

  constructor({queue, maxBytes = 1024 * 1024, retryMs = 60000}) {
    if (!(queue instanceof MailQueue)) throw new TypeError('Geçersiz posta kuyruğu')
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || !Number.isSafeInteger(retryMs) || retryMs < 0 || retryMs > 2147483647) {
      throw new TypeError('Geçersiz posta sınırı')
    }
    this.#queue = queue
    this.#limit = maxBytes
    this.#retry = retryMs
    this.#server = createServer(socket => this.#session(socket))
    this.#server.maxConnections = 16
  }

  async listen(port = 1025, host = '127.0.0.1') {
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new TypeError('Geçersiz bağlantı noktası')
    if (host !== '127.0.0.1' && host !== '::1') throw new Error('Yalnız yerel bağlantı kabul edilir')
    return new Promise((resolve, reject) => {
      this.#server.once('error', reject)
      this.#server.listen(port, host, () => { this.#server.off('error', reject); resolve(this.#server.address()) })
    })
  }

  async close() {
    this.#closed = true
    clearTimeout(this.#timer)
    await new Promise(resolve => this.#server.close(() => resolve()))
  }

  // Runs one delivery attempt. If messages remain, one later attempt is planned while the relay runs.
  async deliver() {
    clearTimeout(this.#timer)
    this.#timer = null
    const result = await this.#queue.flush()
    if (!this.#timer && this.#queue.size && !this.#closed && this.#retry > 0) {
      this.#timer = setTimeout(() => this.deliver().catch(() => {}), this.#retry)
      this.#timer.unref()
    }
    return result
  }

  #session(socket) {
    socket.setEncoding('utf8')
    socket.setTimeout(30000, () => socket.destroy())
    socket.on('error', () => {})
    let buffer = '', reading = false, body = '', size = 0, to = [], from = null
    const reset = () => { reading = false; body = ''; size = 0; to = []; from = null }
    socket.write('220 idpass posta kuyruğu\r\n')
    socket.on('data', chunk => {
      buffer += chunk
      let index
      while ((index = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, index)
        buffer = buffer.slice(index + 2)
        if (reading) {
          if (line !== '.') {
            size += Buffer.byteLength(line) + 2
            if (size <= this.#limit) body += (line.startsWith('.') ? line.slice(1) : line) + '\r\n'
            continue
          }
          if (size > this.#limit) socket.write('552 ileti çok büyük\r\n')
          else {
            try {
              this.#queue.add({to: to[0], data: body})
              socket.write('250 kuyruğa alındı\r\n')
              this.deliver().catch(() => {})
            } catch (error) {
              socket.write(error.code === 'QUEUE_FULL' ? '452 kuyruk dolu\r\n' : '554 ileti alınamadı\r\n')
            }
          }
          reset()
          continue
        }
        const command = line.slice(0, 4).toUpperCase()
        const argument = /<([^<>]*)>/.exec(line)?.[1]
        if (command === 'EHLO' || command === 'HELO') socket.write('250 idpass\r\n')
        else if (command === 'MAIL') { from = argument ?? null; to = []; socket.write(from === null ? '501 gönderen eksik\r\n' : '250 tamam\r\n') }
        else if (command === 'RCPT') {
          if (from === null) socket.write('503 önce gönderen\r\n')
          else if (to.length) socket.write('452 tek alıcı gerekir\r\n')
          else if (!argument || !ADDRESS.test(argument)) socket.write('501 alıcı geçersiz\r\n')
          else { to.push(argument); socket.write('250 tamam\r\n') }
        }
        else if (command === 'DATA') {
          if (!to.length) socket.write('503 alıcı yok\r\n')
          else { reading = true; socket.write('354 iletiyi gönderin\r\n') }
        }
        else if (command === 'RSET') { reset(); socket.write('250 tamam\r\n') }
        else if (command === 'NOOP') socket.write('250 tamam\r\n')
        else if (command === 'QUIT') { socket.end('221 güle güle\r\n'); return }
        else socket.write('502 desteklenmiyor\r\n')
      }
      if (buffer.length > (reading ? this.#limit : 4096)) socket.destroy()
    })
  }
}
