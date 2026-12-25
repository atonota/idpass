// Persistent settings store for ControlOutageLogin.
// Runs on the server, never in the browser.
// Stores only domain-separated SHA-256 hashes of organization/application keys,
// atomic revision numbers, panel versions, discrete state codes and expiry instants
// in a private (0600) SQLite file. No tokens, secrets, user ids or raw tenant names
// are ever written to disk, and reads never extend an active grant's expiry time.
import {createHash} from 'node:crypto'
import {closeSync, existsSync, lstatSync, openSync} from 'node:fs'
import {resolve} from 'node:path'
import {DatabaseSync} from 'node:sqlite'

const STATE_ACTIVE = 0
const STATE_REMOVED = 1
const STATE_REFUSED = 2
const ALLOWED_FIELDS = new Set(['version', 'removed', 'refused', 'expiresAt'])

function keyDigest(key) {
  if (typeof key !== 'string' || key.length === 0 || key.length > 256 || key.includes('\0')) {
    throw new TypeError('Geçersiz ayar anahtarı')
  }
  return createHash('sha256')
    .update('idpass-control-outage-setting\0')
    .update(key)
    .digest('hex')
}

function resolveStorePath(input) {
  const raw = typeof input === 'string' ? input : (input && typeof input === 'object' ? input.path : undefined)
  if (typeof raw !== 'string' || raw.trim() === '' || raw.includes('\0')) {
    throw new TypeError('Geçersiz ayar kayıt dosyası')
  }
  const trimmed = raw.trim()
  if (trimmed === ':memory:' || /^file:/i.test(trimmed)) {
    throw new TypeError('Kalıcı ayar kaydı dosya yolu gerektirir')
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
    throw new Error('Ayar kayıt dosyası yalnızca sunucu hesabına açık olmalı')
  }
  const db = new DatabaseSync(path)
  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA synchronous = FULL;
      BEGIN IMMEDIATE;
      CREATE TABLE IF NOT EXISTS control_outage_settings (
        key_hash TEXT PRIMARY KEY,
        revision INTEGER NOT NULL CHECK (revision >= 1),
        state INTEGER NOT NULL CHECK (state IN (0, 1, 2)),
        version INTEGER NOT NULL CHECK (version >= 0),
        expires_at REAL
      );
      COMMIT;
    `)
    return db
  } catch (error) {
    db.close()
    throw error
  }
}

function encodeValue(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError('Geçersiz ayar kaydı')
  }
  for (const field of Object.keys(value)) {
    if (!ALLOWED_FIELDS.has(field)) {
      throw new TypeError('Ayar kaydı yalnızca durum ve süre tutar')
    }
  }
  if (!Number.isSafeInteger(value.version) || value.version < 0) {
    throw new TypeError('Geçersiz ayar kaydı')
  }
  if (value.removed === true && (value.refused === undefined || value.refused === false) &&
      value.expiresAt === undefined) {
    return {state: STATE_REMOVED, version: value.version, expiresAt: null}
  }
  if (value.refused === true && (value.removed === undefined || value.removed === false) &&
      value.expiresAt === undefined) {
    return {state: STATE_REFUSED, version: value.version, expiresAt: null}
  }
  if (value.removed === false && (value.refused === undefined || value.refused === false) &&
      value.version > 0 && typeof value.expiresAt === 'number' && Number.isFinite(value.expiresAt)) {
    return {state: STATE_ACTIVE, version: value.version, expiresAt: value.expiresAt}
  }
  throw new TypeError('Geçersiz ayar kaydı')
}

function decodeRow(row) {
  if (!row) return undefined
  if (!Number.isSafeInteger(row.revision) || row.revision < 1 ||
      !Number.isSafeInteger(row.version) || row.version < 0) {
    throw new Error('Bozuk ayar kaydı')
  }
  if (row.state === STATE_REMOVED && row.expires_at === null) {
    return {removed: true, version: row.version, revision: row.revision}
  }
  if (row.state === STATE_REFUSED && row.expires_at === null) {
    return {refused: true, version: row.version, revision: row.revision}
  }
  if (row.state === STATE_ACTIVE && row.version > 0 &&
      typeof row.expires_at === 'number' && Number.isFinite(row.expires_at)) {
    return {removed: false, version: row.version, expiresAt: row.expires_at, revision: row.revision}
  }
  throw new Error('Bozuk ayar kaydı')
}

export class PersistentSettingsStore {
  #db
  #select
  #insert
  #update

  constructor(input) {
    const path = resolveStorePath(input)
    this.#db = openPrivateDatabase(path)
    this.#select = this.#db.prepare(
      'SELECT revision, state, version, expires_at FROM control_outage_settings WHERE key_hash = ?',
    )
    this.#insert = this.#db.prepare(`
      INSERT OR IGNORE INTO control_outage_settings (key_hash, revision, state, version, expires_at)
      VALUES (?, 1, ?, ?, ?)
    `)
    this.#update = this.#db.prepare(`
      UPDATE control_outage_settings
      SET revision = ? + 1, state = ?, version = ?, expires_at = ?
      WHERE key_hash = ? AND revision = ?
    `)
  }

  #ensureOpen() {
    if (!this.#db) throw new Error('Ayar kaydı kapalı')
  }

  async get(key) {
    this.#ensureOpen()
    return decodeRow(this.#select.get(keyDigest(key)))
  }

  async compareAndSet(key, expectedRevision, value) {
    this.#ensureOpen()
    const hash = keyDigest(key)
    const encoded = encodeValue(value)
    if (expectedRevision === null) {
      return this.#insert.run(hash, encoded.state, encoded.version, encoded.expiresAt).changes === 1
    }
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1) {
      throw new TypeError('Geçersiz ayar revizyonu')
    }
    if (expectedRevision === Number.MAX_SAFE_INTEGER) {
      throw new RangeError('Ayar revizyon sınırı aşıldı')
    }
    return this.#update.run(
      expectedRevision,
      encoded.state,
      encoded.version,
      encoded.expiresAt,
      hash,
      expectedRevision,
    ).changes === 1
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
