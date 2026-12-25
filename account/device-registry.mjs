// Persistent device registry for NewDeviceAlerts and AlertDeviceForgetting.
// Runs on the server next to Keycloak, never in the browser.
// Stores only domain-separated SHA-256 hashes of accounts, account-bound devices
// and processed event ids in a private (0600) SQLite file. No raw user ids, emails,
// device headers, IP addresses, session ids or tokens are written to disk.
import {createHash} from 'node:crypto'
import {closeSync, existsSync, lstatSync, openSync} from 'node:fs'
import {resolve} from 'node:path'
import {DatabaseSync} from 'node:sqlite'

function requiredText(value, message) {
  if (typeof value !== 'string' || value.length === 0) throw new TypeError(message)
  return value
}

function accountKey(account) {
  return createHash('sha256')
    .update('idpass-alert-account\0')
    .update(requiredText(account, 'Geçersiz hesap anahtarı'))
    .digest('hex')
}

function deviceBinding(account, device) {
  return createHash('sha256')
    .update('idpass-alert-device\0')
    .update(requiredText(account, 'Geçersiz hesap anahtarı'))
    .update('\0')
    .update(requiredText(device, 'Geçersiz cihaz anahtarı'))
    .digest('hex')
}

function eventKey(event) {
  return createHash('sha256')
    .update('idpass-alert-event\0')
    .update(requiredText(event, 'Geçersiz olay anahtarı'))
    .digest('hex')
}

function resolveDatabasePath(input) {
  const raw = typeof input === 'string' ? input : (input && typeof input === 'object' ? input.path : undefined)
  if (typeof raw !== 'string' || raw.trim() === '' || raw.includes('\0')) {
    throw new TypeError('Geçersiz cihaz kayıt dosyası')
  }
  const trimmed = raw.trim()
  if (trimmed === ':memory:' || /^file:/i.test(trimmed)) {
    throw new TypeError('Kalıcı cihaz kaydı dosya yolu gerektirir')
  }
  return resolve(raw)
}

function openPrivateDatabase(path) {
  if (!existsSync(path)) {
    try {
      closeSync(openSync(path, 'wx', 0o600))
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error
    }
  }
  const file = lstatSync(path)
  const uid = typeof process.getuid === 'function' ? process.getuid() : file.uid
  if (!file.isFile() || file.uid !== uid || (file.mode & 0o077) !== 0) {
    throw new Error('Cihaz kayıt dosyası yalnızca sunucu hesabına açık olmalı')
  }
  const db = new DatabaseSync(path)
  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = DELETE;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS alert_devices (
        account_hash TEXT NOT NULL,
        binding_hash TEXT NOT NULL,
        active INTEGER NOT NULL,
        PRIMARY KEY (account_hash, binding_hash)
      );
      CREATE TABLE IF NOT EXISTS alert_seen_events (
        event_hash TEXT PRIMARY KEY
      );
    `)
    return db
  } catch (error) {
    db.close()
    throw error
  }
}

export class PersistentDeviceRegistry {
  #db
  #hasDevices
  #knows
  #remember
  #forget
  #seen
  #markSeen

  constructor(input) {
    const path = resolveDatabasePath(input)
    this.#db = openPrivateDatabase(path)
    this.#hasDevices = this.#db.prepare('SELECT 1 AS ok FROM alert_devices WHERE account_hash = ? LIMIT 1')
    this.#knows = this.#db.prepare('SELECT 1 AS ok FROM alert_devices WHERE account_hash = ? AND binding_hash = ? AND active = 1')
    this.#remember = this.#db.prepare(`
      INSERT INTO alert_devices (account_hash, binding_hash, active)
      VALUES (?, ?, 1)
      ON CONFLICT(account_hash, binding_hash) DO UPDATE SET active = 1
    `)
    this.#forget = this.#db.prepare('UPDATE alert_devices SET active = 0 WHERE account_hash = ? AND binding_hash = ?')
    this.#seen = this.#db.prepare('SELECT 1 AS ok FROM alert_seen_events WHERE event_hash = ?')
    this.#markSeen = this.#db.prepare('INSERT OR IGNORE INTO alert_seen_events (event_hash) VALUES (?)')
  }

  #ensureOpen() {
    if (!this.#db) throw new Error('Cihaz kaydı kapalı')
  }

  async hasDevices(account) {
    this.#ensureOpen()
    return this.#hasDevices.get(accountKey(account)) !== undefined
  }

  async knows(account, device) {
    this.#ensureOpen()
    return this.#knows.get(accountKey(account), deviceBinding(account, device)) !== undefined
  }

  async remember(account, device) {
    this.#ensureOpen()
    this.#remember.run(accountKey(account), deviceBinding(account, device))
  }

  async forget(account, device) {
    this.#ensureOpen()
    this.#forget.run(accountKey(account), deviceBinding(account, device))
  }

  async seen(event) {
    this.#ensureOpen()
    return this.#seen.get(eventKey(event)) !== undefined
  }

  async markSeen(event) {
    this.#ensureOpen()
    this.#markSeen.run(eventKey(event))
  }

  close() {
    if (!this.#db) return
    this.#db.close()
    this.#db = null
  }

  [Symbol.dispose]() {
    this.close()
  }
}
