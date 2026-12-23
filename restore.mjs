import {TrialResources} from './trial-resources.mjs'
import {DockerRuntime} from './trial-runtime.mjs'
import {ClusterNode, TrialBrowser, localClient} from './failover.mjs'
export {DockerRuntime}
import {randomBytes, randomUUID} from 'node:crypto'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'

// Checks a realm backup by restoring it on an isolated Keycloak server and signing in a sample account.
// The backup file itself is never changed. Live servers and live users are never touched.
// Results hold names and setting paths, never passwords, cookies, tokens or user numbers.

const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/

// Settings a provider needs before Keycloak can send anyone to it.
const PROVIDER_SETTINGS = Object.freeze({
  oidc: ['clientId', 'clientSecret', 'authorizationUrl', 'tokenUrl', 'issuer'],
  'keycloak-oidc': ['clientId', 'clientSecret', 'authorizationUrl', 'tokenUrl', 'issuer'],
  apple: ['clientId', 'clientSecret', 'teamId', 'keyId'],
})
const SOCIAL_SETTINGS = Object.freeze(['clientId', 'clientSecret'])
const BUILT_IN_FLOWS = new Set(['first broker login', 'browser'])

function filled(value) {
  return typeof value === 'string' ? value.trim() !== '' : value !== undefined && value !== null
}

// Decides whether a backup holds everything sign-in needs.
export class BackupCheck {
  static requiredSettings(providerId) {
    return PROVIDER_SETTINGS[providerId] ?? SOCIAL_SETTINGS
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
        if (!filled(config[key])) missing.push(`identityProviders.${provider.alias}.config.${key}`)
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
export class RestoreTrial {
  #server
  #browser
  #clientId

  constructor(server, browser, {clientId = localClient().clientId} = {}) {
    for (const step of ['restore', 'inspect', 'prepareAccount', 'remove']) {
      if (typeof server?.[step] !== 'function') throw new TypeError('Geçersiz deneme sunucusu')
    }
    if (typeof browser !== 'function') throw new TypeError('Geçersiz tarayıcı')
    this.#server = server
    this.#browser = browser
    this.#clientId = clientId
  }

  async run(backup) {
    const fail = (reason, extra = {}) => Object.freeze({ok: false, reason, ...extra})

    // ID-128-B: an incomplete backup never counts as restored. No server starts for it.
    const missing = BackupCheck.missing(backup, {clientId: this.#clientId})
    if (missing.length) return fail('backup-incomplete', {missing: Object.freeze(missing)})

    const sample = {id: randomUUID(), username: `restore-${randomBytes(4).toString('hex')}@example.test`}
    let step = 'restore'
    try {
      // 1. Restore a copy of the backup on the isolated server.
      const node = await this.#server.restore(withSampleAccount(backup, sample))
      if (!(node instanceof ClusterNode)) return fail('restore-failed', {step})

      // 2. The server must hold every client and provider of the backup.
      step = 'inspect'
      const lost = BackupCheck.lost(backup, await this.#server.inspect(), {clientId: this.#clientId})
      if (lost.length) return fail('restore-incomplete', {server: node.name, missing: Object.freeze(lost)})

      // ID-128-A: the sample account from the backup signs in again with the same user number.
      step = 'account'
      const credentials = await this.#server.prepareAccount(sample)
      step = 'sign-in'
      const signed = await this.#browser(node).signIn(node, credentials)
      const sameUser = signed.status === 'page' && signed.subject === sample.id
      const account = Object.freeze({status: signed.status, sameUser})
      if (!sameUser) return fail('sign-in', {server: node.name, account})
      return Object.freeze({
        ok: true,
        realm: backup.realm,
        server: node.name,
        providers: Object.freeze((backup.identityProviders ?? []).map(provider => provider.alias)),
        account,
      })
    } catch {
      // A server that does not start or answer means the backup was not restored. Error text may hold
      // server output, so the result names only the step.
      return fail('restore-failed', {step})
    } finally {
      await this.#server.remove()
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
    this.image = image
    this.network = network
    this.workdir = workdir
    this.node = new ClusterNode({name, url: `http://127.0.0.1:${port}`})
  }

  // Docker arguments in launch order. The port listens only on this machine.
  plan() {
    const server = ['run', '-d', '--name', this.node.name, '--hostname', this.node.name, '--network', this.network,
      '-p', `127.0.0.1:${new URL(this.node.url).port}:8080`,
      '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
      this.image, 'start-dev', '--import-realm', '--features=update-email,recovery-codes']
    return [['network', 'create', this.network], server]
  }

  async #ready(timeoutMs) {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      try {
        const response = await this.#fetch(`${this.node.url}/realms/${encodeURIComponent(this.#realm)}/.well-known/openid-configuration`)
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
    // The folder is private to this user. The file must stay readable for the Keycloak user in the container.
    await writeFile(file, JSON.stringify(backup), {mode: 0o644})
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
    await this.#ready(timeoutMs)
    return this.node
  }

  async #token() {
    const response = await this.#fetch(`${this.node.url}/realms/master/protocol/openid-connect/token`, {
      method: 'POST', headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'trial-admin', password: this.#admin}).toString(),
    })
    if (!response.ok) throw new Error('Yönetici girişi olmadı')
    return (await response.json()).access_token
  }

  async #request(path, {method = 'GET', body} = {}) {
    const token = await this.#token()
    const response = await this.#fetch(`${this.node.url}/admin/realms/${encodeURIComponent(this.#realm)}${path}`, {
      method,
      headers: {authorization: `Bearer ${token}`, ...(body ? {'content-type': 'application/json'} : {})},
      body: body ? JSON.stringify(body) : undefined,
    })
    if (!response.ok) throw new Error(`Yönetim isteği olmadı, kod ${response.status}`)
    return response.status === 204 ? null : response.json()
  }

  // What the restored server holds. Keycloak hides secret values but reports that they are set.
  async inspect() {
    const clients = await this.#request('/clients?max=1000')
    const providers = await this.#request('/identity-provider/instances')
    return {
      clients: clients.map(client => client.clientId),
      providers: providers.map(({alias, providerId, config}) => ({alias, providerId, config})),
    }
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
      await this.#resources.remove()
    } finally {
      if (this.#folder) await rm(this.#folder, {recursive: true, force: true})
      this.#folder = undefined
    }
  }
}

// Reads a backup file and runs the restore check. Used by `node restore.mjs`.
export async function checkBackupFile(file, {server, browser, client = localClient()} = {}) {
  let backup
  try {
    backup = JSON.parse(await readFile(file, 'utf8'))
  } catch {
    return Object.freeze({ok: false, reason: 'backup-unreadable'})
  }
  const trial = new RestoreTrial(server, browser ?? (node => new TrialBrowser({origin: node.url, ...client})), {clientId: client.clientId})
  return trial.run(backup)
}

// node restore.mjs [backup.json] [image]: restores the backup on a local isolated server and prints the result.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const file = process.argv[2] ?? new URL('./keycloak.json', import.meta.url)
  const server = new LocalRestoreServer(new DockerRuntime(), {image: process.argv[3] ?? 'idpass-keycloak:trial'})
  const result = await checkBackupFile(file, {server})
  console.log(JSON.stringify(result))
  process.exitCode = result.ok ? 0 : 1
}
