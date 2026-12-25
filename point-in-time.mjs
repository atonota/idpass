import {TrialResources} from './trial-resources.mjs'
import {DockerRuntime} from './trial-runtime.mjs'
import {ClusterNode, TrialBrowser, localClient} from './failover.mjs'
import {createCipheriv, createDecipheriv, randomBytes} from 'node:crypto'
import {chmod, mkdir, mkdtemp, open, readFile, readdir, rename, rm, stat, unlink, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {performance} from 'node:perf_hooks'
import {gunzipSync, gzipSync} from 'node:zlib'

// ID-P353: point-in-time recovery for the Keycloak PostgreSQL database.
// PostgreSQL hands every finished WAL file to a spool folder. `WalArchive` encrypts each file
// into the archive. `PointInTimeRestore` takes a base backup and the archived WAL files and
// brings an isolated copy of the database back to a chosen time. Live servers are never touched.
// Results hold names, counts and statuses, never passwords, keys, tokens or user numbers.

const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/
const SEGMENT = /^[0-9A-F]{24}$/
const HISTORY = /^[0-9A-F]{8}\.history$/
const BACKUP_HISTORY = /^[0-9A-F]{24}\.[0-9A-F]{8}\.backup$/
const MAGIC = Buffer.from('idpass-wal/1\n')
const HEADER_LIMIT = 4096

// A clear stop. `code` is stable for scripts, `message` is for people.
export class PointInTimeError extends Error {
  constructor(code, message, details = {}) {
    super(message)
    this.name = 'PointInTimeError'
    this.code = code
    this.details = Object.freeze({...details})
  }
}

function archiveKey(key) {
  const bytes = Buffer.isBuffer(key) || key instanceof Uint8Array ? Buffer.from(key) : null
  if (!bytes || bytes.length !== 32) throw new TypeError('Arşiv anahtarı 32 bayt olmalı')
  return bytes
}

// Layout: magic, one JSON line with the plain facts, 12 byte nonce, 16 byte tag, encrypted gzip data.
// The magic and the JSON line are authenticated, so a renamed or redated file fails to open.
function seal(meta, bytes, key) {
  const head = Buffer.concat([MAGIC, Buffer.from(`${JSON.stringify(meta)}\n`)])
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', archiveKey(key), nonce)
  cipher.setAAD(head)
  const data = Buffer.concat([cipher.update(gzipSync(bytes)), cipher.final()])
  return Buffer.concat([head, nonce, cipher.getAuthTag(), data])
}

function headerEnd(buffer) {
  if (!buffer.subarray(0, MAGIC.length).equals(MAGIC)) return -1
  return buffer.indexOf(0x0a, MAGIC.length)
}

function unseal(buffer, key) {
  const end = headerEnd(buffer)
  if (end < 0) throw new PointInTimeError('archive-damaged', 'Arşiv dosyası okunamadı')
  const head = buffer.subarray(0, end + 1)
  const nonce = buffer.subarray(end + 1, end + 13)
  const tag = buffer.subarray(end + 13, end + 29)
  try {
    const decipher = createDecipheriv('aes-256-gcm', archiveKey(key), nonce)
    decipher.setAAD(head)
    decipher.setAuthTag(tag)
    const meta = JSON.parse(head.subarray(MAGIC.length).toString('utf8'))
    return {meta, bytes: gunzipSync(Buffer.concat([decipher.update(buffer.subarray(end + 29)), decipher.final()]))}
  } catch (error) {
    if (error instanceof TypeError) throw error
    throw new PointInTimeError('archive-damaged', 'Arşiv dosyası açılmadı. Anahtar yanlış ya da dosya bozuk.')
  }
}

async function readMeta(file) {
  const handle = await open(file, 'r')
  try {
    const buffer = Buffer.alloc(HEADER_LIMIT)
    const {bytesRead} = await handle.read(buffer, 0, HEADER_LIMIT, 0)
    const end = headerEnd(buffer.subarray(0, bytesRead))
    if (end < 0) return null
    try { return JSON.parse(buffer.subarray(MAGIC.length, end).toString('utf8')) } catch { return null }
  } finally {
    await handle.close()
  }
}

// WAL file names: timeline, log and segment, each 8 hex digits. The default 16 MB segment size
// gives 256 segments per log number. Only segment names follow each other.
export function nextSegment(name) {
  if (!SEGMENT.test(name)) throw new TypeError('Geçersiz WAL adı')
  const hex = value => value.toString(16).toUpperCase().padStart(8, '0')
  let log = parseInt(name.slice(8, 16), 16)
  let segment = parseInt(name.slice(16, 24), 16) + 1
  if (segment > 0xff) { log += 1; segment = 0 }
  return name.slice(0, 8) + hex(log) + hex(segment)
}

// Reads one file from a tar archive in memory. Extension headers and other files are skipped.
export function tarFile(tar, wanted) {
  for (let at = 0; at + 512 <= tar.length;) {
    const header = tar.subarray(at, at + 512)
    if (header.every(byte => byte === 0)) break
    const text = (from, to) => header.subarray(from, to).toString('utf8').replace(/\0.*$/s, '')
    const prefix = text(345, 500)
    const name = (prefix ? `${prefix}/` : '') + text(0, 100)
    const size = parseInt(text(124, 136).trim() || '0', 8)
    const type = text(156, 157)
    const start = at + 512
    if ((type === '' || type === '0') && name.replace(/^\.\//, '') === wanted) return tar.subarray(start, start + size)
    at = start + Math.ceil(size / 512) * 512
  }
  return null
}

// The base backup names the WAL file where replay starts, for example
// `START WAL LOCATION: 0/2000028 (file 000000010000000000000002)`.
export function baseStart(tar) {
  const label = tarFile(Buffer.from(tar), 'backup_label')
  const match = label?.toString('utf8').match(/^START WAL LOCATION: .*\(file ([0-9A-F]{24})\)$/m)
  if (!match) throw new PointInTimeError('base-unreadable', 'Temel yedekte backup_label bulunamadı')
  return match[1]
}

function validTime(value) {
  const time = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(time.getTime())) throw new TypeError('Geçersiz zaman')
  return time
}

// The encrypted archive in one folder: `base/` holds base backups, `wal/` holds WAL files.
export class WalArchive {
  #key

  constructor(folder, key) {
    if (typeof folder !== 'string' || !folder) throw new TypeError('Geçersiz arşiv klasörü')
    this.folder = folder
    this.#key = archiveKey(key)
  }

  async #write(file, bytes) {
    await mkdir(join(this.folder, 'base'), {recursive: true, mode: 0o700})
    await mkdir(join(this.folder, 'wal'), {recursive: true, mode: 0o700})
    const temporary = `${file}.${randomBytes(6).toString('hex')}.tmp`
    await writeFile(temporary, bytes, {mode: 0o600, flag: 'wx'})
    await rename(temporary, file)
  }

  // Stores one WAL file. A second copy with the same content is accepted, as PostgreSQL expects.
  // A different file under a used name is refused, so an archived file is never replaced.
  async putWal(name, bytes, {closedAt = new Date()} = {}) {
    if (!SEGMENT.test(name) && !HISTORY.test(name) && !BACKUP_HISTORY.test(name)) throw new TypeError('Geçersiz WAL adı')
    const file = join(this.folder, 'wal', name)
    const existing = await readFile(file).catch(error => error.code === 'ENOENT' ? null : Promise.reject(error))
    if (existing) {
      if (unseal(existing, this.#key).bytes.equals(Buffer.from(bytes))) return false
      throw new PointInTimeError('wal-conflict', `Arşivde aynı adla farklı bir WAL dosyası var: ${name}`, {name})
    }
    await this.#write(file, seal({kind: 'wal', name, closedAt: validTime(closedAt).toISOString()}, bytes, this.#key))
    return true
  }

  // Stores a base backup made with `pg_basebackup -Ft -X none`. `takenAt` is when the backup finished.
  async putBase(tar, {takenAt = new Date()} = {}) {
    const time = validTime(takenAt)
    const startSegment = baseStart(tar)
    const label = `base-${time.toISOString().replace(/[-:.]/g, '')}`
    await this.#write(join(this.folder, 'base', label), seal({kind: 'base', label, startSegment, takenAt: time.toISOString()}, tar, this.#key))
    return Object.freeze({label, startSegment, takenAt: time.toISOString()})
  }

  // Moves every finished file from the spool folder into the archive.
  // Files starting with a dot are still being written by PostgreSQL and wait for the next round.
  async ship(spool) {
    let shipped = 0
    for (const name of (await readdir(spool)).sort()) {
      if (!SEGMENT.test(name) && !HISTORY.test(name) && !BACKUP_HISTORY.test(name)) continue
      const file = join(spool, name)
      const {mtime} = await stat(file)
      if (await this.putWal(name, await readFile(file), {closedAt: mtime})) shipped += 1
      await unlink(file)
    }
    return shipped
  }

  async #list(kind) {
    const folder = join(this.folder, kind)
    const names = await readdir(folder).catch(error => error.code === 'ENOENT' ? [] : Promise.reject(error))
    const entries = []
    for (const name of names.sort()) {
      if (name.endsWith('.tmp')) continue
      const meta = await readMeta(join(folder, name))
      if (meta?.kind === (kind === 'base' ? 'base' : 'wal')) entries.push({...meta, file: join(folder, name)})
    }
    return entries
  }

  // What a return to `target` needs: the newest base backup finished before the target and
  // every WAL file from its start without a hole. A hole before the target stops the plan.
  async plan(target) {
    const time = validTime(target)
    const bases = (await this.#list('base')).filter(base => Date.parse(base.takenAt) <= time.getTime())
    const base = bases.sort((a, b) => Date.parse(a.takenAt) - Date.parse(b.takenAt)).at(-1)
    if (!base) throw new PointInTimeError('no-base', 'Bu saatten önce alınmış temel yedek yok')
    const wal = new Map((await this.#list('wal')).map(entry => [entry.name, entry]))
    const timeline = base.startSegment.slice(0, 8)
    const segments = []
    let reached = false
    for (let name = base.startSegment; wal.has(name); name = nextSegment(name)) {
      segments.push(wal.get(name))
      if (Date.parse(wal.get(name).closedAt) >= time.getTime()) reached = true
    }
    if (!reached) {
      const last = segments.at(-1)?.name
      const later = [...wal.keys()].filter(name => SEGMENT.test(name) && name.startsWith(timeline) && name > (last ?? base.startSegment)).sort()
      if (later.length || !segments.length) {
        const missing = []
        for (let name = segments.length ? nextSegment(last) : base.startSegment; missing.length < 20 && !wal.has(name); name = nextSegment(name)) {
          missing.push(name)
          if (!later.length) break
        }
        throw new PointInTimeError('wal-missing', `Arşivde eksik WAL parçası var: ${missing.join(', ')}. Geri dönüş durdu.`, {missing})
      }
      throw new PointInTimeError('archive-short', 'Arşiv bu saate kadar ulaşmıyor. Son WAL parçası daha önce kapandı.', {last})
    }
    const history = [...wal.values()].filter(entry => HISTORY.test(entry.name))
    return Object.freeze({base, segments: Object.freeze(segments), history: Object.freeze(history)})
  }

  async open(entry) {
    return unseal(await readFile(entry.file), this.#key).bytes
  }
}

// PostgreSQL time format with a UTC offset, for `recovery_target_time`.
function pgTime(time) {
  return time.toISOString().replace('T', ' ').replace('Z', '+00')
}

// Runs inside the restored database container. Only fixed text, the target comes from the environment.
// The copy is reachable only on its own internal network, so it trusts local connections.
const RECOVERY_SCRIPT = [
  'set -e',
  'mkdir -p "$PGDATA"',
  'if [ ! -s "$PGDATA/PG_VERSION" ]; then',
  '  tar -xf /restore/base.tar -C "$PGDATA"',
  '  printf "local all all trust\\nhost all all samenet trust\\n" > "$PGDATA/pg_hba.conf"',
  '  touch "$PGDATA/recovery.signal"',
  'fi',
  'exec docker-entrypoint.sh postgres -c archive_mode=off -c listen_addresses="*" ' +
    '-c "restore_command=cp /restore/wal/%f %p" -c "recovery_target_time=$IDPASS_RECOVERY_TARGET" ' +
    '-c recovery_target_action=promote -c recovery_target_inclusive=false',
].join('\n')

const NOT_REACHED = /recovery ended before configured recovery target was reached/

// Brings an isolated copy of the Keycloak database back to a chosen time, starts Keycloak on it
// and signs in the sample accounts. Nothing starts when the archive has a hole.
export class PointInTimeRestore {
  #runtime
  #archive
  #fetch
  #sleep
  #now
  #client
  #browser
  #dbPassword = randomBytes(24).toString('hex')

  constructor(runtime, archive, {
    databaseImage = 'postgres:17-alpine',
    keycloakImage = 'idpass-keycloak:trial',
    network = 'idpass-pitr-trial',
    database = 'idpass-pitr-db',
    keycloak = 'idpass-pitr-kc',
    databaseUser = 'keycloak',
    databaseName = 'keycloak',
    port = 18390,
    client = localClient(),
    browser,
    fetch = globalThis.fetch,
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
    now = () => performance.now(),
    workdir = tmpdir(),
  } = {}) {
    if (typeof runtime?.exec !== 'function' || typeof runtime?.forwardKeycloak !== 'function') throw new TypeError('Geçersiz deneme ortamı')
    if (!(archive instanceof WalArchive)) throw new TypeError('Geçersiz arşiv')
    for (const value of [network, database, keycloak, databaseUser, databaseName]) {
      if (!NAME.test(value)) throw new Error(`Geçersiz deneme adı: ${value}`)
    }
    if (['bridge', 'host', 'none', 'default'].includes(network)) throw new Error('Deneme kendi ağını kullanır')
    if (database === keycloak) throw new Error('Veritabanı ve Keycloak ayrı sunucudur')
    for (const image of [databaseImage, keycloakImage]) {
      if (typeof image !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$/.test(image)) throw new Error('Geçersiz imaj')
    }
    if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Geçersiz deneme kapısı')
    this.#runtime = runtime
    this.#archive = archive
    this.#fetch = fetch
    this.#sleep = sleep
    this.#now = now
    this.#client = client
    this.#browser = browser ?? (node => new TrialBrowser({origin: node.url, ...client, fetch}))
    Object.assign(this, {databaseImage, keycloakImage, network, database, keycloak, databaseUser, databaseName, workdir})
    this.node = new ClusterNode({name: keycloak, url: `http://127.0.0.1:${port}`})
  }

  // Docker arguments in launch order. No container publishes a port.
  plan() {
    return [
      ['network', 'create', '--internal', this.network],
      ['run', '-d', '--pull=never', '--name', this.database, '--hostname', this.database, '--network', this.network,
        '-e', 'IDPASS_RECOVERY_TARGET', '--entrypoint', '/bin/sh', this.databaseImage, '-c', RECOVERY_SCRIPT],
      ['run', '-d', '--pull=never', '--name', this.keycloak, '--hostname', this.keycloak, '--network', this.network,
        '-e', 'KC_DB=postgres', '-e', `KC_DB_URL=jdbc:postgresql://${this.database}:5432/${this.databaseName}`,
        '-e', `KC_DB_USERNAME=${this.databaseUser}`, '-e', 'KC_DB_PASSWORD',
        this.keycloakImage, 'start-dev', '--features=update-email,recovery-codes'],
    ]
  }

  // Waits until PostgreSQL has replayed to the target and left recovery.
  async #recovered(resources, timeoutMs) {
    const id = resources.container(this.database)
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      try {
        const {stdout} = await this.#runtime.exec(['exec', id, 'psql', '-U', this.databaseUser, '-d', this.databaseName,
          '-tAc', 'select pg_is_in_recovery()'])
        if (stdout.trim() === 'f') return
      } catch {
        const running = await this.#runtime.exec(['inspect', '-f', '{{.State.Running}}', id]).then(out => out.stdout.trim(), () => 'false')
        if (running !== 'true') {
          // Only the reason is read from the log. The log text never leaves this function.
          const logs = await this.#runtime.exec(['logs', id]).catch(() => ({stdout: '', stderr: ''}))
          if (NOT_REACHED.test(`${logs.stdout}\n${logs.stderr}`)) {
            throw new PointInTimeError('target-not-reached', 'Veritabanı hedef saate ulaşamadı. Arşivdeki WAL dosyaları yetmedi.')
          }
          throw new PointInTimeError('database-failed', 'Geri dönen veritabanı açılmadı')
        }
      }
      await this.#sleep(1000)
    }
    throw new PointInTimeError('database-failed', 'Geri dönen veritabanı zamanında açılmadı')
  }

  async #ready(timeoutMs) {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      try {
        const response = await this.#fetch(`${this.node.url}/realms/${encodeURIComponent(this.#client.realm)}/.well-known/openid-configuration`, {redirect: 'error'})
        await response.body?.cancel?.()
        if (response.ok) return
      } catch {}
      await this.#sleep(2000)
    }
    throw new PointInTimeError('keycloak-failed', 'Keycloak geri dönen veritabanıyla açılmadı')
  }

  // Writes the decrypted base backup and WAL files into a private folder for one copy into the container.
  async #stage(plan) {
    const folder = await mkdtemp(join(this.workdir, 'idpass-pitr-'))
    try {
      const restore = join(folder, 'restore')
      await mkdir(join(restore, 'wal'), {recursive: true})
      await writeFile(join(restore, 'base.tar'), await this.#archive.open(plan.base), {mode: 0o644})
      for (const entry of [...plan.history, ...plan.segments]) {
        await writeFile(join(restore, 'wal', entry.name), await this.#archive.open(entry), {mode: 0o644})
      }
      // The parent folder stays 0700. The database user inside the container must read the copy.
      await chmod(restore, 0o755)
      await chmod(join(restore, 'wal'), 0o755)
      return folder
    } catch (error) {
      await rm(folder, {recursive: true, force: true})
      throw error
    }
  }

  // `accounts` are sample accounts as {username, password}. Passwords stay in memory.
  async run({target, accounts = [], timeoutMs = 240_000} = {}) {
    let started
    const timed = () => started === undefined ? {} : {durationMs: Math.max(0, Math.round(this.#now() - started))}
    const fail = error => {
      if (!(error instanceof PointInTimeError)) throw error
      return Object.freeze({ok: false, reason: error.code, message: error.message, ...error.details, ...timed()})
    }
    let time
    try { time = validTime(target) } catch { return fail(new PointInTimeError('target-invalid', 'Hedef saat okunamadı')) }

    let plan
    let folder
    try {
      // ID-P353-B: a hole in the archive stops here, before any server starts.
      plan = await this.#archive.plan(time)
      folder = await this.#stage(plan)
    } catch (error) {
      return fail(error)
    }

    const resources = new TrialResources(this.#runtime)
    let stopForward
    started = this.#now()
    try {
      const [network, database, keycloak] = this.plan()
      await resources.create(network)
      await resources.create(database, {
        env: {IDPASS_RECOVERY_TARGET: pgTime(time)},
        beforeStart: async id => {
          await this.#runtime.exec(['cp', join(folder, 'restore'), `${id}:/restore`])
          await rm(folder, {recursive: true, force: true})
          folder = undefined
        },
      })
      await this.#recovered(resources, timeoutMs)
      await resources.create(keycloak, {env: {KC_DB_PASSWORD: this.#dbPassword}})
      stopForward = await this.#runtime.forwardKeycloak(resources.container(this.keycloak), Number(new URL(this.node.url).port))
      await this.#ready(timeoutMs)

      // ID-P353-A: each sample account tries to sign in on the restored server.
      const signIns = []
      for (const account of accounts) signIns.push((await this.#browser(this.node).signIn(this.node, account)).status)
      return Object.freeze({
        ok: true,
        target: time.toISOString(),
        base: plan.base.label,
        segments: plan.segments.length,
        accounts: Object.freeze(signIns),
        ...timed(),
      })
    } catch (error) {
      return fail(error)
    } finally {
      try {
        try { await stopForward?.() } finally { await resources.remove() }
      } finally {
        if (folder) await rm(folder, {recursive: true, force: true})
      }
    }
  }
}

// The live local trial: a source database with WAL archiving, a Keycloak on it, sample accounts
// made before and after a chosen time. Only made-up accounts on an isolated network are used.
export class LocalArchiveSource {
  #runtime
  #resources
  #fetch
  #sleep
  #secrets = {db: randomBytes(24).toString('hex'), admin: randomBytes(24).toString('hex')}

  constructor(runtime, {
    databaseImage = 'postgres:17-alpine',
    keycloakImage = 'idpass-keycloak:trial',
    network = 'idpass-pitr-source',
    database = 'idpass-pitr-source-db',
    keycloak = 'idpass-pitr-source-kc',
    port = 18391,
    realm = localClient().realm,
    fetch = globalThis.fetch,
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
    workdir = tmpdir(),
  } = {}) {
    for (const value of [network, database, keycloak]) if (!NAME.test(value)) throw new Error(`Geçersiz deneme adı: ${value}`)
    this.#runtime = runtime
    this.#resources = new TrialResources(runtime)
    this.#fetch = fetch
    this.#sleep = sleep
    Object.assign(this, {databaseImage, keycloakImage, network, database, keycloak, realm, workdir})
    this.node = new ClusterNode({name: keycloak, url: `http://127.0.0.1:${port}`})
  }

  // archive_command writes under a dot name first, so the shipper never reads half a file.
  plan() {
    const archive = 'test ! -f /spool/%f && cp %p /spool/.%f.tmp && mv /spool/.%f.tmp /spool/%f'
    const script = 'mkdir -p /spool && chown postgres /spool && exec docker-entrypoint.sh postgres ' +
      '-c wal_level=replica -c archive_mode=on -c archive_timeout=60 -c "archive_command=$IDPASS_ARCHIVE_COMMAND"'
    return [
      ['network', 'create', '--internal', this.network],
      ['run', '-d', '--pull=never', '--name', this.database, '--hostname', this.database, '--network', this.network,
        '-e', 'POSTGRES_DB=keycloak', '-e', 'POSTGRES_USER=keycloak', '-e', 'POSTGRES_PASSWORD',
        '-e', `IDPASS_ARCHIVE_COMMAND=${archive}`, '--entrypoint', '/bin/sh', this.databaseImage, '-c', script],
      ['run', '-d', '--pull=never', '--name', this.keycloak, '--hostname', this.keycloak, '--network', this.network,
        '-e', 'KC_DB=postgres', '-e', `KC_DB_URL=jdbc:postgresql://${this.database}:5432/keycloak`,
        '-e', 'KC_DB_USERNAME=keycloak', '-e', 'KC_DB_PASSWORD',
        '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
        this.keycloakImage, 'start-dev', '--import-realm', '--features=update-email,recovery-codes'],
    ]
  }

  #psql(sql) {
    return this.#runtime.exec(['exec', this.#resources.container(this.database), 'psql', '-U', 'keycloak', '-d', 'keycloak', '-tAc', sql])
  }

  async start({timeoutMs = 240_000} = {}) {
    const [network, database, keycloak] = this.plan()
    const env = {POSTGRES_PASSWORD: this.#secrets.db, KC_DB_PASSWORD: this.#secrets.db, KC_BOOTSTRAP_ADMIN_PASSWORD: this.#secrets.admin}
    await this.#resources.create(network)
    await this.#resources.create(database, {env})
    const deadline = Date.now() + timeoutMs
    for (;;) {
      try { if ((await this.#psql('select 1')).stdout.trim() === '1') break } catch {}
      if (Date.now() > deadline) throw new Error('Kaynak veritabanı açılmadı')
      await this.#sleep(1000)
    }
    await this.#resources.create(keycloak, {env})
    this.stopForward = await this.#runtime.forwardKeycloak(this.#resources.container(this.keycloak), Number(new URL(this.node.url).port))
    for (;;) {
      try {
        const response = await this.#fetch(`${this.node.url}/realms/${this.realm}/.well-known/openid-configuration`)
        await response.body?.cancel?.()
        if (response.ok) break
      } catch {}
      if (Date.now() > deadline) throw new Error('Kaynak Keycloak açılmadı')
      await this.#sleep(2000)
    }
  }

  // Takes a base backup inside the source container and stores it encrypted in the archive.
  async baseBackup(archive) {
    const id = this.#resources.container(this.database)
    await this.#runtime.exec(['exec', id, 'rm', '-rf', '/tmp/idpass-base'])
    await this.#runtime.exec(['exec', id, 'pg_basebackup', '-U', 'keycloak', '-D', '/tmp/idpass-base', '-Ft', '-X', 'none', '-c', 'fast'])
    const folder = await mkdtemp(join(this.workdir, 'idpass-pitr-base-'))
    try {
      await this.#runtime.exec(['cp', `${id}:/tmp/idpass-base/base.tar`, join(folder, 'base.tar')])
      return await archive.putBase(await readFile(join(folder, 'base.tar')))
    } finally {
      await rm(folder, {recursive: true, force: true})
      await this.#runtime.exec(['exec', id, 'rm', '-rf', '/tmp/idpass-base'])
    }
  }

  // Closes the current WAL file, waits until PostgreSQL archived it and ships the spool.
  async shipWal(archive, {timeoutMs = 60_000} = {}) {
    const closed = (await this.#psql('select pg_walfile_name(pg_switch_wal())')).stdout.trim()
    const deadline = Date.now() + timeoutMs
    while ((await this.#psql('select coalesce(last_archived_wal, \'\') from pg_stat_archiver')).stdout.trim() < closed) {
      if (Date.now() > deadline) throw new Error('WAL arşivi zamanında yazılmadı')
      await this.#sleep(500)
    }
    const id = this.#resources.container(this.database)
    const folder = await mkdtemp(join(this.workdir, 'idpass-pitr-spool-'))
    try {
      await this.#runtime.exec(['cp', `${id}:/spool`, join(folder, 'spool')])
      return await archive.ship(join(folder, 'spool'))
    } finally {
      await rm(folder, {recursive: true, force: true})
    }
  }

  // Creates one made-up account and returns its sign-in data in memory only.
  async createAccount() {
    const tokenResponse = await this.#fetch(`${this.node.url}/realms/master/protocol/openid-connect/token`, {
      method: 'POST', headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'trial-admin', password: this.#secrets.admin}).toString(),
    })
    if (!tokenResponse.ok) throw new Error('Yönetici girişi olmadı')
    const {access_token: admin} = await tokenResponse.json()
    const username = `pitr-${randomBytes(4).toString('hex')}@example.test`
    const password = randomBytes(18).toString('base64url') + 'aA1!'
    const created = await this.#fetch(`${this.node.url}/admin/realms/${this.realm}/users`, {
      method: 'POST', headers: {authorization: `Bearer ${admin}`, 'content-type': 'application/json'},
      body: JSON.stringify({
        username, email: username, emailVerified: true, enabled: true, firstName: 'Deneme', lastName: 'Kullanici',
        requiredActions: [], credentials: [{type: 'password', value: password, temporary: false}],
      }),
    })
    if (created.status !== 201) throw new Error(`Deneme hesabı açılmadı, kod ${created.status}`)
    return {username, password}
  }

  async remove() {
    try { await this.stopForward?.() } finally { await this.#resources.remove() }
  }
}

// ID-P353 live local trial. Account one is made before the target time, account two after it.
export async function runLocalTrial({runtime = new DockerRuntime(), databaseImage, keycloakImage, sleep} = {}) {
  const wait = sleep ?? (ms => new Promise(resolve => setTimeout(resolve, ms)))
  const folder = await mkdtemp(join(tmpdir(), 'idpass-pitr-archive-'))
  const archive = new WalArchive(folder, randomBytes(32))
  const images = {...(databaseImage ? {databaseImage} : {}), ...(keycloakImage ? {keycloakImage} : {})}
  const source = new LocalArchiveSource(runtime, images)
  try {
    let accounts
    let target
    try {
      await source.start({timeoutMs: 600_000})
      await source.baseBackup(archive)
      const first = await source.createAccount()
      await wait(2000)
      target = new Date()
      await wait(2000)
      const second = await source.createAccount()
      await source.shipWal(archive)
      // One more WAL file after the target, so the B check can take one out of the middle.
      await source.createAccount()
      await source.shipWal(archive)
      accounts = [first, second]
    } finally {
      await source.remove()
    }
    const restore = () => new PointInTimeRestore(runtime, archive, images).run({target, accounts, timeoutMs: 600_000})
    const a = await restore()
    // ID-P353-B: remove one WAL file after the base backup start and try again.
    const plan = await archive.plan(target)
    if (plan.segments.length < 3) throw new Error('B denemesi için en az üç WAL parçası gerekli')
    await unlink(plan.segments[1].file)
    const b = await restore()
    return {a, b}
  } finally {
    await rm(folder, {recursive: true, force: true})
  }
}

async function keyFromEnv() {
  const file = process.env.IDPASS_BACKUP_KEY_FILE
  if (!file) throw new Error('IDPASS_BACKUP_KEY_FILE gerekli')
  return readFile(file)
}

async function readStdin() {
  const chunks = []
  for await (const chunk of process.stdin) chunks.push(chunk)
  return Buffer.concat(chunks)
}

// node point-in-time.mjs base <archive>                 base backup tar from stdin
// node point-in-time.mjs ship <spool> <archive> [--follow]  encrypts finished WAL files
// node point-in-time.mjs restore <archive> <time>       isolated return to <time>
// node point-in-time.mjs trial                          live local trial with made-up accounts
export async function main(argv, {print = line => console.log(line)} = {}) {
  const [command, ...args] = argv
  if (command === 'base') {
    const archive = new WalArchive(args[0], await keyFromEnv())
    print(JSON.stringify(await archive.putBase(await readStdin())))
    return 0
  }
  if (command === 'ship') {
    const archive = new WalArchive(args[1], await keyFromEnv())
    for (;;) {
      const shipped = await archive.ship(args[0])
      if (shipped) print(JSON.stringify({shipped}))
      if (!args.includes('--follow')) return 0
      await new Promise(resolve => setTimeout(resolve, 10_000))
    }
  }
  if (command === 'restore') {
    const archive = new WalArchive(args[0], await keyFromEnv())
    const accountsFile = process.env.IDPASS_SAMPLE_ACCOUNTS_FILE
    const accounts = accountsFile ? JSON.parse(await readFile(accountsFile, 'utf8')) : []
    const result = await new PointInTimeRestore(new DockerRuntime(), archive, {
      ...(process.env.IDPASS_PG_IMAGE ? {databaseImage: process.env.IDPASS_PG_IMAGE} : {}),
      ...(process.env.IDPASS_KEYCLOAK_IMAGE ? {keycloakImage: process.env.IDPASS_KEYCLOAK_IMAGE} : {}),
    }).run({target: args[1], accounts})
    print(JSON.stringify(result))
    return result.ok ? 0 : 1
  }
  if (command === 'trial') {
    const result = await runLocalTrial({databaseImage: process.env.IDPASS_PG_IMAGE, keycloakImage: process.env.IDPASS_KEYCLOAK_IMAGE})
    print(JSON.stringify(result))
    const passed = result.a.ok && result.a.accounts.join() === 'page,rejected' && result.b.reason === 'wal-missing'
    return passed ? 0 : 1
  }
  throw new Error('Komut: base, ship, restore ya da trial')
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exitCode = await main(process.argv.slice(2))
  } catch (error) {
    console.error(error.message)
    process.exitCode = 2
  }
}
