import {TrialResources} from './trial-resources.mjs'
import {DockerRuntime} from './trial-runtime.mjs'
import {ClusterNode, TrialBrowser, localClient} from './failover.mjs'
export {DockerRuntime}
import {createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID} from 'node:crypto'
import {chmod, mkdtemp, readFile, readdir, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {performance} from 'node:perf_hooks'

// Checks a realm backup by restoring it on an isolated Keycloak server and signing in a sample account.
// The backup file itself is never changed. Live servers and live users are never touched.
// Results hold names and setting paths, never passwords, cookies, tokens or user numbers.

const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/

// Settings a provider needs before Keycloak can send anyone to it.
const PROVIDER_SETTINGS = Object.freeze({
  oidc: ['clientId', 'clientSecret', 'authorizationUrl', 'tokenUrl', 'issuer'],
  'keycloak-oidc': ['clientId', 'clientSecret', 'authorizationUrl', 'tokenUrl', 'issuer'],
  apple: ['clientId', 'clientSecret', 'teamId', 'keyId'],
  saml: ['entityId', 'idpEntityId', 'singleSignOnServiceUrl', 'signingCertificate'],
})
const SOCIAL_SETTINGS = Object.freeze(['clientId', 'clientSecret'])
const BUILT_IN_FLOWS = new Set(['first broker login', 'browser'])

// ID-P247: a sealed backup is the realm export encrypted with AES-256-GCM.
// Layout: header, 12 byte nonce, 16 byte tag, then the encrypted JSON. The header is authenticated too.
const SEALED = Buffer.from('idpass-backup/1\n')

function backupKey(key) {
  const bytes = Buffer.isBuffer(key) || key instanceof Uint8Array ? Buffer.from(key) : null
  if (!bytes || bytes.length !== 32) throw new TypeError('Yedek anahtarı 32 bayt olmalı')
  return bytes
}

// Encrypts a realm export. The key stays with the caller and never enters the file.
export function sealBackup(realm, key) {
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', backupKey(key), nonce)
  cipher.setAAD(SEALED)
  const data = Buffer.concat([cipher.update(JSON.stringify(realm), 'utf8'), cipher.final()])
  return Buffer.concat([SEALED, nonce, cipher.getAuthTag(), data])
}

// Reads a backup in memory. A sealed backup needs its key. A plain realm export is read as it is.
// A wrong key or a changed byte throws, so a damaged backup never counts as restored.
export function openBackup(bytes, key) {
  const buffer = Buffer.from(bytes)
  if (!buffer.subarray(0, SEALED.length).equals(SEALED)) {
    if (key !== undefined) throw new TypeError('Şifreli yedek gerekli')
    return JSON.parse(buffer.toString('utf8'))
  }
  const nonce = buffer.subarray(SEALED.length, SEALED.length + 12)
  const tag = buffer.subarray(SEALED.length + 12, SEALED.length + 28)
  const decipher = createDecipheriv('aes-256-gcm', backupKey(key), nonce)
  decipher.setAAD(SEALED)
  decipher.setAuthTag(tag)
  const text = Buffer.concat([decipher.update(buffer.subarray(SEALED.length + 28)), decipher.final()]).toString('utf8')
  return JSON.parse(text)
}

// People in the backup, without the service accounts that Keycloak makes for clients.
function members(realm) {
  return (Array.isArray(realm?.users) ? realm.users : [])
    .map((user, index) => ({user, index}))
    .filter(({user}) => filled(user?.username) && !filled(user?.serviceAccountClientId))
}

function filled(value) {
  return typeof value === 'string' ? value.trim() !== '' : value !== undefined && value !== null
}

// Decides whether a backup holds everything sign-in needs.
export class BackupCheck {
  static requiredSettings(providerId) {
    return Object.hasOwn(PROVIDER_SETTINGS, providerId) ? PROVIDER_SETTINGS[providerId] : SOCIAL_SETTINGS
  }

  // Missing parts as setting paths, for example `identityProviders.google.config.clientSecret`.
  static missing(realm, {clientId} = {}) {
    if (!realm || typeof realm !== 'object' || Array.isArray(realm)) return ['realm']
    const missing = []
    if (!filled(realm.realm)) missing.push('realm')
    const clients = Array.isArray(realm.clients) ? realm.clients : null
    if (!clients) missing.push('clients')
    else if (clientId && !clients.some(client => client?.clientId === clientId)) missing.push(`clients.${clientId}`)
    const flows = new Set((Array.isArray(realm.authenticationFlows) ? realm.authenticationFlows : []).map(flow => flow?.alias))
    const providers = Array.isArray(realm.identityProviders) ? realm.identityProviders : null
    if (!providers) {
      missing.push('identityProviders')
      return missing
    }
    const aliases = new Set()
    providers.forEach((provider, index) => {
      if (!filled(provider?.alias) || !filled(provider?.providerId)) {
        missing.push(`identityProviders.${index}`)
        return
      }
      aliases.add(provider.alias)
      const config = provider.config ?? {}
      for (const key of BackupCheck.requiredSettings(provider.providerId)) {
        if (!filled(config[key]) || /^\*+$/.test(String(config[key]).trim())) missing.push(`identityProviders.${provider.alias}.config.${key}`)
      }
      const flow = provider.firstBrokerLoginFlowAlias
      if (filled(flow) && !BUILT_IN_FLOWS.has(flow) && !flows.has(flow)) {
        missing.push(`identityProviders.${provider.alias}.firstBrokerLoginFlowAlias`)
      }
    })
    for (const mapper of Array.isArray(realm.identityProviderMappers) ? realm.identityProviderMappers : []) {
      if (!aliases.has(mapper?.identityProviderAlias)) missing.push(`identityProviderMappers.${mapper?.name ?? '?'}`)
    }
    return missing
  }

  // Compares what the restored server reports with the backup.
  // `restored` is {clients: [clientId], providers: [{alias, providerId, config}]}.
  static lost(backup, restored, {clientId} = {}) {
    const lost = []
    const clients = new Set(restored?.clients ?? [])
    for (const client of backup.clients ?? []) {
      if (!clients.has(client.clientId)) lost.push(`clients.${client.clientId}`)
    }
    if (clientId && !clients.has(clientId) && !lost.includes(`clients.${clientId}`)) lost.push(`clients.${clientId}`)
    const providers = new Map((restored?.providers ?? []).map(provider => [provider.alias, provider]))
    for (const provider of backup.identityProviders ?? []) {
      const found = providers.get(provider.alias)
      if (!found || found.providerId !== provider.providerId) {
        lost.push(`identityProviders.${provider.alias}`)
        continue
      }
      for (const key of BackupCheck.requiredSettings(provider.providerId)) {
        if (!filled(found.config?.[key])) lost.push(`identityProviders.${provider.alias}.config.${key}`)
      }
    }
    // ID-P247: every person comes back with the same groups and the same access.
    // Paths use the place in the backup, never the user name. A revoked account must stay revoked.
    const users = new Map((restored?.users ?? []).map(user => [String(user.username).toLowerCase(), user]))
    for (const {user, index} of members(backup)) {
      const found = users.get(user.username.toLowerCase())
      if (!found) {
        lost.push(`users.${index}`)
        continue
      }
      if ((user.enabled !== false) !== (found.enabled !== false)) lost.push(`users.${index}.enabled`)
      const want = [...new Set(user.groups ?? [])].sort()
      const got = [...new Set(found.groups ?? [])].sort()
      if (want.join('\n') !== got.join('\n')) lost.push(`users.${index}.groups`)
    }
    return lost
  }
}

// Adds one sample account to a copy of the backup. The account has no password in the file.
export function withSampleAccount(backup, sample) {
  const copy = structuredClone(backup)
  copy.users = [...(Array.isArray(copy.users) ? copy.users : []), {
    id: sample.id, username: sample.username, email: sample.username, emailVerified: true, enabled: true,
    firstName: 'Deneme', lastName: 'Kullanici', requiredActions: [],
  }]
  return copy
}

// The restore check. `server` restores a backup on an isolated server and removes it again.
// `browser(node)` makes a browser with an empty cookie store for that server.
const activeServers = new WeakSet()

export class RestoreTrial {
  #server
  #browser
  #clientId
  #now

  constructor(server, browser, {clientId = localClient().clientId, now = () => performance.now()} = {}) {
    for (const step of ['restore', 'inspect', 'prepareAccount', 'remove']) {
      if (typeof server?.[step] !== 'function') throw new TypeError('Geçersiz deneme sunucusu')
    }
    if (typeof browser !== 'function') throw new TypeError('Geçersiz tarayıcı')
    this.#server = server
    this.#browser = browser
    this.#clientId = clientId
    this.#now = now
  }

  async run(backup) {
    let started
    // ID-P247: every result after the server starts carries the restore time in milliseconds.
    const timed = () => started === undefined ? {} : {durationMs: Math.max(0, Math.round(this.#now() - started))}
    const fail = (reason, extra = {}) => Object.freeze({ok: false, reason, ...extra, ...timed()})

    // ID-128-B: an incomplete backup never counts as restored. No server starts for it.
    const missing = BackupCheck.missing(backup, {clientId: this.#clientId})
    if (missing.length) return fail('backup-incomplete', {missing: Object.freeze(missing)})

    if (activeServers.has(this.#server)) return fail('restore-busy')
    const sample = {id: randomUUID(), username: `restore-${randomBytes(4).toString('hex')}@example.test`}
    activeServers.add(this.#server)
    const people = members(backup)
    started = this.#now()
    try {
      // 1. Restore a copy of the backup on the isolated server.
      const node = await this.#server.restore(withSampleAccount(backup, sample))
      if (!(node instanceof ClusterNode)) return fail('restore-failed')

      // 2. The server must hold every client and provider of the backup.
      const restored = await this.#server.inspect({users: people.length > 0})
      const lost = BackupCheck.lost(backup, restored, {clientId: this.#clientId})
      if (lost.length) return fail('restore-incomplete', {server: node.name, missing: Object.freeze(lost)})

      // ID-128-A: the sample account from the backup signs in again with the same user number.
      const credentials = await this.#server.prepareAccount(sample)
      const signed = await this.#browser(node).signIn(node, credentials)
      const sameUser = signed.status === 'page' && signed.subject === sample.id
      const account = Object.freeze({status: signed.status, sameUser})
      if (!sameUser) return fail('sign-in', {server: node.name, account})

      // ID-P247: a revoked account gets a valid fresh password and must still be turned away.
      const revoked = people.filter(({user}) => user.enabled === false)
      for (const {user} of revoked) {
        const found = restored.users.find(item => String(item.username).toLowerCase() === user.username.toLowerCase())
        const tried = await this.#browser(node).signIn(node, await this.#server.prepareAccount({id: found.id, username: user.username}))
        if (tried.status === 'page') return fail('revoked-reopened', {server: node.name})
        if (tried.status !== 'rejected') return fail('revoked-unverified', {server: node.name})
      }
      return Object.freeze({
        ok: true,
        realm: backup.realm,
        server: node.name,
        providers: Object.freeze((backup.identityProviders ?? []).map(provider => provider.alias)),
        account,
        members: people.length,
        revoked: Object.freeze({checked: revoked.length, reopened: false}),
        ...timed(),
      })
    } finally {
      try { await this.#server.remove() } finally { activeServers.delete(this.#server) }
    }
  }
}

// One idpass Keycloak server on its own network with its own in-container database.
// The backup is written to a private temporary folder, copied into the container and then deleted.
export class LocalRestoreServer {
  #runtime
  #resources
  #fetch
  #sleep
  #admin
  #realm
  #folder

  constructor(runtime, {
    image = 'idpass-keycloak:trial',
    network = 'idpass-restore-trial',
    name = 'idpass-restore-kc',
    port = 18290,
    fetch = globalThis.fetch,
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
    workdir = tmpdir(),
  } = {}) {
    for (const value of [network, name]) {
      if (!NAME.test(value)) throw new Error(`Geçersiz deneme adı: ${value}`)
    }
    if (['bridge', 'host', 'none', 'default'].includes(network)) throw new Error('Deneme kendi ağını kullanır')
    if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Geçersiz deneme kapısı')
    this.#runtime = runtime
    this.#resources = new TrialResources(runtime)
    this.#fetch = fetch
    this.#sleep = sleep
    this.#admin = randomBytes(24).toString('hex')
    if (typeof image !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$/.test(image)) throw new Error('Geçersiz imaj')
    this.image = image
    this.network = network
    this.workdir = workdir
    this.node = new ClusterNode({name, url: `http://127.0.0.1:${port}`})
  }

  #stopForward

  // The container has no published ports. Only the local trial opens a listener.
  plan() {
    const server = ['run', '-d', '--pull=never', '--name', this.node.name, '--hostname', this.node.name, '--network', this.network,
      '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
      this.image, 'start-dev', '--import-realm', '--features=update-email,recovery-codes']
    return [['network', 'create', '--internal', this.network], server]
  }

  async #ready(timeoutMs) {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      try {
        const response = await this.#fetch(`${this.node.url}/realms/${encodeURIComponent(this.#realm)}/.well-known/openid-configuration`, {redirect: 'error'})
        await response.body?.cancel?.()
        if (response.ok) return
      } catch {}
      await this.#sleep(2000)
    }
    throw new Error(`${this.node.name} hazır olmadı`)
  }

  // Restores the backup copy. The server imports only this file, not the realm built into the image.
  async restore(backup, {timeoutMs = 240_000} = {}) {
    this.#realm = backup.realm
    this.#folder = await mkdtemp(join(this.workdir, 'idpass-restore-'))
    const file = join(this.#folder, 'realm.json')
    await writeFile(file, JSON.stringify(backup), {mode: 0o600})
    // The parent stays 0700. Engines can preserve the host uid and gid on copy.
    // Allow uid 1000 to read this fixture inside its single-use container.
    await chmod(file, 0o644)
    const [network, server] = this.plan()
    await this.#resources.create(network)
    await this.#resources.create(server, {
      env: {KC_BOOTSTRAP_ADMIN_PASSWORD: this.#admin},
      beforeStart: async id => {
        await this.#runtime.exec(['cp', file, `${id}:/opt/keycloak/data/import/idpass-local-realm.json`])
        await rm(this.#folder, {recursive: true, force: true})
        this.#folder = undefined
      },
    })
    this.#stopForward = await this.#runtime.forwardKeycloak(
      this.#resources.container(this.node.name), Number(new URL(this.node.url).port),
    )
    await this.#ready(timeoutMs)
    return this.node
  }

  async #token() {
    const response = await this.#fetch(`${this.node.url}/realms/master/protocol/openid-connect/token`, {
      redirect: 'error', method: 'POST', headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'trial-admin', password: this.#admin}).toString(),
    })
    if (!response.ok) throw new Error('Yönetici girişi olmadı')
    return (await response.json()).access_token
  }

  async #request(path, {method = 'GET', body} = {}) {
    const token = await this.#token()
    const response = await this.#fetch(`${this.node.url}/admin/realms/${encodeURIComponent(this.#realm)}${path}`, {
      redirect: 'error', method,
      headers: {authorization: `Bearer ${token}`, ...(body ? {'content-type': 'application/json'} : {})},
      body: body ? JSON.stringify(body) : undefined,
    })
    if (!response.ok) throw new Error(`Yönetim isteği olmadı, kod ${response.status}`)
    return response.status === 204 ? null : response.json()
  }

  // What the restored server holds. Keycloak hides secret values but reports that they are set.
  // With `users`, it also lists every account with its access and group paths. This stays in memory.
  async inspect({users = false} = {}) {
    const clients = await this.#request('/clients?max=1000')
    const providers = await this.#request('/identity-provider/instances')
    const result = {
      clients: clients.map(client => client.clientId),
      providers: providers.map(({alias, providerId, config}) => ({alias, providerId, config})),
    }
    if (users) {
      result.users = []
      for (let first = 0; ; first += 100) {
        const page = await this.#request(`/users?first=${first}&max=100&briefRepresentation=false`)
        for (const {id, username, enabled} of page) {
          const groups = await this.#request(`/users/${encodeURIComponent(id)}/groups?max=1000`)
          result.users.push({id, username, enabled, groups: groups.map(group => group.path)})
        }
        if (page.length < 100) break
      }
    }
    return result
  }

  // Gives the restored sample account a fresh password, held in memory only.
  async prepareAccount(sample) {
    const password = randomBytes(18).toString('base64url') + 'aA1!'
    await this.#request(`/users/${encodeURIComponent(sample.id)}/reset-password`, {
      method: 'PUT', body: {type: 'password', value: password, temporary: false},
    })
    return {username: sample.username, password}
  }

  // Removes only what this trial created, including the temporary folder.
  async remove() {
    try {
      try { await this.#stopForward?.() } finally {
        this.#stopForward = undefined
        await this.#resources.remove()
      }
    } finally {
      if (this.#folder) await rm(this.#folder, {recursive: true, force: true})
      this.#folder = undefined
    }
  }
}

// ID-P354: a sealed database dump is a `pg_dump -Fc` file encrypted with AES-256-GCM.
// Layout: header, 8 byte key id, 12 byte nonce, 16 byte tag, then the encrypted dump.
// The key id is a short SHA-256 fingerprint. It names the key without revealing it,
// so after a key change an old dump still finds its old key in the key ring.
const SEALED_DUMP = Buffer.from('idpass-dump/1\n')
const PG_CUSTOM = Buffer.from('PGDMP')
const DUMP_HEAD = SEALED_DUMP.length + 8

export class DumpError extends Error {
  constructor(code) {
    super(code)
    this.code = code
  }
}

export function dumpKeyId(key) {
  return createHash('sha256').update(backupKey(key)).digest().subarray(0, 8).toString('hex')
}

// Encrypts a `pg_dump -Fc` dump. The key stays with the caller and never enters the file.
export function sealDump(dump, key) {
  const bytes = Buffer.from(dump)
  if (!bytes.subarray(0, PG_CUSTOM.length).equals(PG_CUSTOM)) throw new DumpError('dump-format')
  const head = Buffer.concat([SEALED_DUMP, Buffer.from(dumpKeyId(key), 'hex')])
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', backupKey(key), nonce)
  cipher.setAAD(head)
  const data = Buffer.concat([cipher.update(bytes), cipher.final()])
  return Buffer.concat([head, nonce, cipher.getAuthTag(), data])
}

// Opens a sealed dump in memory with the matching key of the ring.
// A plain dump is refused: a restore trial only accepts what the backup job may store.
export function openDump(bytes, keys = []) {
  const buffer = Buffer.from(bytes)
  if (!buffer.subarray(0, SEALED_DUMP.length).equals(SEALED_DUMP)) throw new DumpError('dump-unencrypted')
  if (buffer.length < DUMP_HEAD + 28) throw new DumpError('dump-unreadable')
  const id = buffer.subarray(SEALED_DUMP.length, DUMP_HEAD).toString('hex')
  const key = keys.find(item => dumpKeyId(item) === id)
  if (!key) throw new DumpError('dump-key-missing')
  try {
    const decipher = createDecipheriv('aes-256-gcm', backupKey(key), buffer.subarray(DUMP_HEAD, DUMP_HEAD + 12))
    decipher.setAAD(buffer.subarray(0, DUMP_HEAD))
    decipher.setAuthTag(buffer.subarray(DUMP_HEAD + 12, DUMP_HEAD + 28))
    const dump = Buffer.concat([decipher.update(buffer.subarray(DUMP_HEAD + 28)), decipher.final()])
    if (!dump.subarray(0, PG_CUSTOM.length).equals(PG_CUSTOM)) throw new DumpError('dump-format')
    return {dump, keyId: id}
  } catch (error) {
    throw error instanceof DumpError ? error : new DumpError('dump-unreadable')
  }
}

// Reads every `*.key` file of the trial key folder. Each file holds 32 raw bytes.
export async function readKeyRing(folder) {
  const keys = []
  for (const name of (await readdir(folder)).filter(item => item.endsWith('.key')).sort()) {
    keys.push(backupKey(await readFile(join(folder, name))))
  }
  if (!keys.length) throw new DumpError('dump-key-missing')
  return keys
}

// The dump check. `server.restore(dump)` loads the dump into an empty isolated database
// and starts Keycloak on it. The sample account then signs in with its own, unchanged password.
export class DumpRestoreTrial {
  #server
  #browser
  #now

  constructor(server, browser, {now = () => performance.now()} = {}) {
    for (const step of ['restore', 'remove']) {
      if (typeof server?.[step] !== 'function') throw new TypeError('Geçersiz deneme sunucusu')
    }
    if (typeof browser !== 'function') throw new TypeError('Geçersiz tarayıcı')
    this.#server = server
    this.#browser = browser
    this.#now = now
  }

  // `sample` is {username, password, id?}. With `id`, the signed-in user number must match it.
  async run(bytes, {keys = [], sample, realm} = {}) {
    let started
    const timed = () => started === undefined ? {} : {durationMs: Math.max(0, Math.round(this.#now() - started))}
    const fail = (reason, extra = {}) => Object.freeze({ok: false, reason, ...extra, ...timed()})
    if (!filled(sample?.username) || !filled(sample?.password)) return fail('sample-missing')

    let opened
    try {
      opened = openDump(bytes, keys)
    } catch (error) {
      // ID-P354-C: a plain or unreadable dump never reaches a server.
      return fail(error instanceof DumpError ? error.code : 'dump-unreadable')
    }
    if (activeServers.has(this.#server)) {
      opened.dump.fill(0)
      return fail('restore-busy')
    }
    activeServers.add(this.#server)
    started = this.#now()
    try {
      let node
      try {
        node = await this.#server.restore(opened.dump, {realm})
      } catch {
        return fail('restore-failed', {keyId: opened.keyId})
      } finally {
        opened.dump.fill(0)
      }
      if (!(node instanceof ClusterNode)) return fail('restore-failed', {keyId: opened.keyId})
      // ID-P354-A: the account from the dump signs in with the password it had before the dump.
      const signed = await this.#browser(node).signIn(node, {username: sample.username, password: sample.password})
      const sameUser = signed.status === 'page' && filled(signed.subject) && (!filled(sample.id) || signed.subject === sample.id)
      const account = Object.freeze({status: signed.status, sameUser})
      if (!sameUser) return fail('sign-in', {server: node.name, keyId: opened.keyId, account})
      return Object.freeze({ok: true, server: node.name, keyId: opened.keyId, account, ...timed()})
    } finally {
      try { await this.#server.remove() } finally { activeServers.delete(this.#server) }
    }
  }
}

// An empty PostgreSQL 17 and one idpass Keycloak on their own closed network.
// The decrypted dump lives in a private temporary folder only until it is copied into the database container.
export class LocalDumpRestoreServer {
  #runtime
  #resources
  #fetch
  #sleep
  #secret
  #folder
  #stopForward

  constructor(runtime, {
    image = 'idpass-keycloak:trial',
    databaseImage = 'postgres:17-alpine',
    network = 'idpass-dump-trial',
    name = 'idpass-dump-kc',
    database = 'idpass-dump-db',
    realm = localClient().realm,
    port = 18291,
    fetch = globalThis.fetch,
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
    workdir = tmpdir(),
  } = {}) {
    for (const value of [network, name, database]) {
      if (!NAME.test(value)) throw new Error(`Geçersiz deneme adı: ${value}`)
    }
    if (name === database) throw new Error('Deneme iki ayrı kap kullanır')
    if (['bridge', 'host', 'none', 'default'].includes(network)) throw new Error('Deneme kendi ağını kullanır')
    if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Geçersiz deneme kapısı')
    for (const value of [image, databaseImage]) {
      if (typeof value !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$/.test(value)) throw new Error('Geçersiz imaj')
    }
    this.#runtime = runtime
    this.#resources = new TrialResources(runtime)
    this.#fetch = fetch
    this.#sleep = sleep
    this.#secret = randomBytes(24).toString('hex')
    this.image = image
    this.databaseImage = databaseImage
    this.network = network
    this.database = database
    this.realm = realm
    this.workdir = workdir
    this.node = new ClusterNode({name, url: `http://127.0.0.1:${port}`})
  }

  // No container publishes a port. Keycloak reads only the restored database, never the realm file in the image.
  plan() {
    const db = ['run', '-d', '--pull=never', '--name', this.database, '--hostname', this.database, '--network', this.network,
      '-e', 'POSTGRES_DB=keycloak', '-e', 'POSTGRES_USER=keycloak', '-e', 'POSTGRES_PASSWORD', this.databaseImage]
    const server = ['run', '-d', '--pull=never', '--name', this.node.name, '--hostname', this.node.name, '--network', this.network,
      '-e', 'KC_DB=postgres', '-e', `KC_DB_URL=jdbc:postgresql://${this.database}:5432/keycloak`,
      '-e', 'KC_DB_USERNAME=keycloak', '-e', 'KC_DB_PASSWORD',
      this.image, 'start-dev', '--features=update-email,recovery-codes']
    return [['network', 'create', '--internal', this.network], db, server]
  }

  // The image's first-run server listens on its socket only, so a TCP answer means the final server is up.
  async #databaseReady(id, deadline) {
    while (Date.now() < deadline) {
      try {
        await this.#runtime.exec(['exec', id, 'pg_isready', '-h', '127.0.0.1', '-U', 'keycloak', '-d', 'keycloak'])
        return
      } catch {}
      await this.#sleep(1000)
    }
    throw new Error(`${this.database} hazır olmadı`)
  }

  async #ready(deadline) {
    while (Date.now() < deadline) {
      try {
        const response = await this.#fetch(`${this.node.url}/realms/${encodeURIComponent(this.realm)}/.well-known/openid-configuration`, {redirect: 'error'})
        await response.body?.cancel?.()
        if (response.ok) return
      } catch {}
      await this.#sleep(2000)
    }
    throw new Error(`${this.node.name} hazır olmadı`)
  }

  async restore(dump, {realm, timeoutMs = 240_000} = {}) {
    if (realm !== undefined) {
      if (!filled(realm)) throw new Error('Geçersiz realm')
      this.realm = realm
    }
    const deadline = Date.now() + timeoutMs
    this.#folder = await mkdtemp(join(this.workdir, 'idpass-dump-'))
    const file = join(this.#folder, 'keycloak.dump')
    await writeFile(file, dump, {mode: 0o600})
    // The parent stays 0700. The container user must read the copy inside its single-use container.
    await chmod(file, 0o644)
    const [network, db, server] = this.plan()
    const env = {POSTGRES_PASSWORD: this.#secret, KC_DB_PASSWORD: this.#secret}
    await this.#resources.create(network)
    await this.#resources.create(db, {
      env,
      beforeStart: async id => {
        try {
          await this.#runtime.exec(['cp', file, `${id}:/tmp/keycloak.dump`])
        } finally {
          await rm(this.#folder, {recursive: true, force: true})
          this.#folder = undefined
        }
      },
    })
    const dbId = this.#resources.container(this.database)
    await this.#databaseReady(dbId, deadline)
    try {
      await this.#runtime.exec(['exec', dbId, 'pg_restore', '--no-owner', '--no-privileges', '--exit-on-error',
        '-U', 'keycloak', '-d', 'keycloak', '/tmp/keycloak.dump'])
    } finally {
      await this.#runtime.exec(['exec', dbId, 'rm', '-f', '/tmp/keycloak.dump']).catch(() => {})
    }
    await this.#resources.create(server, {env})
    this.#stopForward = await this.#runtime.forwardKeycloak(
      this.#resources.container(this.node.name), Number(new URL(this.node.url).port),
    )
    await this.#ready(deadline)
    return this.node
  }

  // Removes only what this trial created: both containers with their volumes, the network and the folder.
  async remove() {
    try {
      try { await this.#stopForward?.() } finally {
        this.#stopForward = undefined
        await this.#resources.remove()
      }
    } finally {
      if (this.#folder) await rm(this.#folder, {recursive: true, force: true})
      this.#folder = undefined
    }
  }
}

// Reads a sealed dump file and runs the dump check. Used by `node restore.mjs --dump`.
export async function checkDumpFile(file, {server, browser, client = localClient(), keys = [], sample} = {}) {
  let bytes
  try {
    bytes = await readFile(file)
  } catch {
    return Object.freeze({ok: false, reason: 'dump-unreadable'})
  }
  const trial = new DumpRestoreTrial(server, browser ?? (node => new TrialBrowser({origin: node.url, ...client})))
  return trial.run(bytes, {keys, sample, realm: client.realm})
}

// Reads a backup file and runs the restore check. Used by `node restore.mjs`.
// A sealed backup needs `key`. The decrypted backup stays in memory until the isolated copy.
export async function checkBackupFile(file, {server, browser, client = localClient(), key} = {}) {
  let backup
  try {
    backup = openBackup(await readFile(file), key)
  } catch {
    return Object.freeze({ok: false, reason: 'backup-unreadable'})
  }
  const trial = new RestoreTrial(server, browser ?? (node => new TrialBrowser({origin: node.url, ...client})), {clientId: client.clientId})
  return trial.run(backup)
}

// node restore.mjs [backup] [image]: restores the backup on a local isolated server and prints the result.
// A sealed backup reads its 32 byte key from the file named in IDPASS_BACKUP_KEY_FILE.
// node restore.mjs --dump <file> [image]: restores a sealed `pg_dump -Fc` dump on an isolated database.
// IDPASS_DUMP_KEY_DIR names the trial key folder with one `*.key` file per key, old keys included.
// IDPASS_RESTORE_SAMPLE_FILE names a JSON file in the trial folder: {"username", "password", "id"?}.
// The result never holds the keys, the password or the dump.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv[2] === '--dump') {
    const file = process.argv[3]
    let keys = []
    let sample
    try {
      keys = await readKeyRing(process.env.IDPASS_DUMP_KEY_DIR ?? '')
    } catch {}
    try {
      sample = JSON.parse(await readFile(process.env.IDPASS_RESTORE_SAMPLE_FILE ?? '', 'utf8'))
    } catch {}
    const server = new LocalDumpRestoreServer(new DockerRuntime(), {image: process.argv[4] ?? 'idpass-keycloak:trial'})
    const result = file ? await checkDumpFile(file, {server, keys, sample}) : Object.freeze({ok: false, reason: 'dump-unreadable'})
    console.log(JSON.stringify(result))
    process.exitCode = result.ok ? 0 : 1
  } else {
    const file = process.argv[2] ?? new URL('./keycloak.json', import.meta.url)
    const keyFile = process.env.IDPASS_BACKUP_KEY_FILE
    const key = keyFile ? await readFile(keyFile) : undefined
    const server = new LocalRestoreServer(new DockerRuntime(), {image: process.argv[3] ?? 'idpass-keycloak:trial'})
    const result = await checkBackupFile(file, {server, key})
    console.log(JSON.stringify(result))
    process.exitCode = result.ok ? 0 : 1
  }
}
