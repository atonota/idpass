import {randomBytes} from 'node:crypto'
import {pathToFileURL} from 'node:url'
import {TrialResources} from '../trial-resources.mjs'
import {DockerRuntime} from '../trial-runtime.mjs'
import {ClusterNode, TrialBrowser, localClient} from '../failover.mjs'
export {DockerRuntime}

// ID-173: checks that a sign-in outlives a restart of its Keycloak server.
// The trial server is isolated and keeps its own database during the restart.
// A session closed before the restart must stay closed after it.
// Results hold the server name and yes or no answers. They never hold passwords, cookies, tokens or user numbers.

const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/
const REALM = /^[A-Za-z0-9_.-]{1,64}$/
const USER_ID = /^[A-Za-z0-9-]{1,64}$/
const SESSION_ID = /^[A-Za-z0-9._:-]{1,128}$/
const STEPS = ['start', 'stop', 'resume', 'createUser', 'revoke', 'sessions', 'remove']

// The server answered with sessions that do not belong to the asked user.
class SessionMismatch extends Error {}

function fail(reason, extra = {}) {
  return Object.freeze({ok: false, reason, ...extra})
}

// A trial user as the trusted server reports it. The password stays in memory only.
function trialUser(user) {
  if (!user || typeof user !== 'object' || typeof user.id !== 'string' || !USER_ID.test(user.id) ||
      typeof user.username !== 'string' || user.username === '' ||
      typeof user.password !== 'string' || user.password === '') {
    return null
  }
  return {id: user.id, username: user.username, password: user.password}
}

// One restart check may run on a server at a time.
const activeServers = new WeakSet()

export class SessionRestartTrial {
  #server
  #browser
  #clientId

  // `server` gives one isolated Keycloak server with its own database.
  // `browser(node)` makes a browser with an empty cookie store for that server.
  constructor(server, browser, {clientId = localClient().clientId} = {}) {
    for (const step of STEPS) {
      if (typeof server?.[step] !== 'function') throw new TypeError('Geçersiz deneme sunucusu')
    }
    if (typeof browser !== 'function') throw new TypeError('Geçersiz tarayıcı')
    if (typeof clientId !== 'string' || clientId === '') throw new TypeError('Geçersiz istemci')
    this.#server = server
    this.#browser = browser
    this.#clientId = clientId
  }

  // Session numbers of one user for this application, as the trusted server reports them.
  // A session of another user ends the check. Sessions of other applications are not counted.
  async #active(userId) {
    const list = await this.#server.sessions(userId)
    if (!Array.isArray(list)) throw new SessionMismatch()
    const ids = []
    for (const entry of list) {
      if (!entry || typeof entry !== 'object' || entry.userId !== userId ||
          typeof entry.id !== 'string' || !SESSION_ID.test(entry.id)) {
        throw new SessionMismatch()
      }
      const clients = entry.clients && typeof entry.clients === 'object' ? Object.values(entry.clients) : []
      if (clients.includes(this.#clientId)) ids.push(entry.id)
    }
    return ids
  }

  async run() {
    if (activeServers.has(this.#server)) return fail('restart-busy')
    activeServers.add(this.#server)
    try {
      let result
      try {
        result = await this.#check()
      } catch (error) {
        result = fail(error instanceof SessionMismatch ? 'session-mismatch' : 'server-error')
      }
      try {
        await this.#server.remove()
      } catch {
        result = fail('cleanup-failed')
      }
      return result
    } finally {
      activeServers.delete(this.#server)
    }
  }

  async #check() {
    // 1. Start the isolated server.
    const node = await this.#server.start()
    if (!(node instanceof ClusterNode)) return fail('start-failed')

    // 2. Two users sign in. The first session stays open. The second session is closed before the restart.
    const kept = trialUser(await this.#server.createUser())
    const revoked = trialUser(await this.#server.createUser())
    if (!kept || !revoked || kept.id === revoked.id) return fail('user-invalid')
    const keptBrowser = this.#browser(node)
    const revokedBrowser = this.#browser(node)
    for (const [browser, user] of [[keptBrowser, kept], [revokedBrowser, revoked]]) {
      const signed = await browser.signIn(node, {username: user.username, password: user.password})
      if (signed.status !== 'page' || signed.subject !== user.id) {
        return fail('sign-in', {server: node.name, signIn: signed.status})
      }
    }
    const before = await this.#active(kept.id)
    if (before.length === 0 || (await this.#active(revoked.id)).length === 0) return fail('session-missing', {server: node.name})

    // 3. Close the second session on the server. Its browser still carries the old cookie.
    await this.#server.revoke(revoked.id)
    if ((await this.#active(revoked.id)).length > 0) return fail('revoke-failed', {server: node.name})

    // 4. Stop the server. It must really be down before it starts again.
    await this.#server.stop()
    const probe = await this.#browser(node).openProtected(node).then(() => 'up', () => 'down')
    if (probe !== 'down') return fail('still-up', {server: node.name})
    const resumed = await this.#server.resume()
    if (!(resumed instanceof ClusterNode) || resumed.url !== node.url) return fail('start-failed', {server: node.name})

    // ID-173-A: the same browser opens the page as the same user, with the same session.
    const again = await keptBrowser.openProtected(node)
    const after = await this.#active(kept.id)
    const sameUser = again.status === 'page' && again.subject === kept.id
    const sameSession = before.some(id => after.includes(id))

    // ID-173-B: the closed session does not come back.
    const carriedCookie = revokedBrowser.signedIn
    if (carriedCookie !== true) return fail('cookie-missing', {server: node.name})
    const back = await revokedBrowser.openProtected(node)
    const returned = await this.#active(revoked.id)

    const result = {
      server: node.name,
      returning: Object.freeze({status: again.status, sameUser, sameSession}),
      revoked: Object.freeze({status: back.status, carriedCookie}),
    }
    if (back.status !== 'login' || returned.length > 0) return fail('revoked-returned', result)
    if (!sameUser || !sameSession) return fail('session-lost', result)
    return Object.freeze({ok: true, ...result})
  }
}

// One idpass Keycloak server and one Postgres database on their own closed network.
// The database keeps running while the server restarts.
// Keycloak 26 keeps user sessions in the database with the persistent-user-sessions feature.
export class LocalRestartServer {
  #runtime
  #resources
  #fetch
  #sleep
  #timeoutMs
  #secrets
  #stopForward

  constructor(runtime, {
    image = 'idpass-keycloak:trial',
    network = 'idpass-restart-trial',
    database = 'idpass-restart-db',
    name = 'idpass-restart-kc',
    port = 18390,
    realm = localClient().realm,
    fetch = globalThis.fetch,
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
    timeoutMs = 240_000,
  } = {}) {
    for (const value of [network, database, name]) {
      if (typeof value !== 'string' || !NAME.test(value)) throw new Error(`Geçersiz deneme adı: ${value}`)
    }
    if (['bridge', 'host', 'none', 'default'].includes(network)) throw new Error('Deneme kendi ağını kullanır')
    if (database === name) throw new Error('Veritabanı ve sunucu ayrı adla açılır')
    if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Geçersiz deneme kapısı')
    if (typeof realm !== 'string' || !REALM.test(realm)) throw new Error('Geçersiz kimlik alanı')
    if (typeof image !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$/.test(image)) throw new Error('Geçersiz imaj')
    if (!runtime || typeof runtime.exec !== 'function' || typeof runtime.forwardKeycloak !== 'function') {
      throw new TypeError('Geçersiz çalışma ortamı')
    }
    if (typeof fetch !== 'function' || typeof sleep !== 'function') throw new TypeError('Geçersiz istek işlevi')
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new Error('Geçersiz bekleme süresi')
    this.#runtime = runtime
    this.#resources = new TrialResources(runtime)
    this.#fetch = fetch
    this.#sleep = sleep
    this.#timeoutMs = timeoutMs
    this.#secrets = {db: randomBytes(24).toString('hex'), admin: randomBytes(24).toString('hex')}
    this.image = image
    this.network = network
    this.database = database
    this.realm = realm
    this.node = new ClusterNode({name, url: `http://127.0.0.1:${port}`})
  }

  // Docker arguments in launch order. Secrets are passed by name only.
  // The network is internal, so no container port is published.
  plan() {
    const db = ['run', '-d', '--name', this.database, '--hostname', this.database, '--network', this.network,
      '-e', 'POSTGRES_DB=keycloak', '-e', 'POSTGRES_USER=keycloak', '-e', 'POSTGRES_PASSWORD', 'postgres:16-alpine']
    const server = ['run', '-d', '--pull=never', '--name', this.node.name, '--hostname', this.node.name, '--network', this.network,
      '-e', 'KC_DB=postgres', '-e', `KC_DB_URL=jdbc:postgresql://${this.database}:5432/keycloak`,
      '-e', 'KC_DB_USERNAME=keycloak', '-e', 'KC_DB_PASSWORD',
      '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
      this.image, 'start-dev', '--import-realm', '--features=update-email,recovery-codes,persistent-user-sessions']
    return [['network', 'create', '--internal', this.network], db, server]
  }

  #env() {
    return {POSTGRES_PASSWORD: this.#secrets.db, KC_DB_PASSWORD: this.#secrets.db, KC_BOOTSTRAP_ADMIN_PASSWORD: this.#secrets.admin}
  }

  async #ready() {
    const deadline = Date.now() + this.#timeoutMs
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

  async start() {
    const [network, db, server] = this.plan()
    const env = this.#env()
    await this.#resources.create(network)
    await this.#resources.create(db, {env})
    await this.#resources.create(server, {env})
    this.#stopForward = await this.#runtime.forwardKeycloak(
      this.#resources.container(this.node.name), Number(new URL(this.node.url).port),
    )
    await this.#ready()
    return this.node
  }

  // Stops only the Keycloak container. The database keeps running.
  async stop() {
    await this.#runtime.exec(['stop', '-t', '10', this.#resources.container(this.node.name)])
  }

  // Starts the same Keycloak container again on the same database.
  async resume() {
    await this.#runtime.exec(['start', this.#resources.container(this.node.name)])
    await this.#ready()
    return this.node
  }

  async #token() {
    const response = await this.#fetch(`${this.node.url}/realms/master/protocol/openid-connect/token`, {
      redirect: 'error', method: 'POST', headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'trial-admin', password: this.#secrets.admin}).toString(),
    })
    if (!response.ok) {
      await response.body?.cancel?.()
      throw new Error('Yönetici girişi olmadı')
    }
    const token = (await response.json())?.access_token
    if (typeof token !== 'string' || token === '' || /\s/.test(token)) throw new Error('Yönetici girişi olmadı')
    return token
  }

  async #admin(path, {method = 'GET', body} = {}) {
    const token = await this.#token()
    const response = await this.#fetch(`${this.node.url}/admin/realms/${encodeURIComponent(this.realm)}${path}`, {
      redirect: 'error', method,
      headers: {authorization: `Bearer ${token}`, accept: 'application/json', ...(body ? {'content-type': 'application/json'} : {})},
      body: body ? JSON.stringify(body) : undefined,
    })
    if (!response.ok) {
      await response.body?.cancel?.()
      throw new Error(`Yönetim isteği olmadı, kod ${response.status}`)
    }
    return response
  }

  static #userPath(id) {
    if (typeof id !== 'string' || !USER_ID.test(id)) throw new TypeError('Geçersiz kullanıcı numarası')
    return `/users/${encodeURIComponent(id)}`
  }

  // Creates one verified trial user. The password is made here and stays in memory only.
  async createUser() {
    const username = `restart-${randomBytes(4).toString('hex')}@example.test`
    const password = randomBytes(18).toString('base64url') + 'aA1!'
    const response = await this.#admin('/users', {
      method: 'POST',
      body: {
        username, email: username, emailVerified: true, enabled: true, firstName: 'Deneme', lastName: 'Kullanici',
        requiredActions: [], credentials: [{type: 'password', value: password, temporary: false}],
      },
    })
    await response.body?.cancel?.()
    if (response.status !== 201) throw new Error(`Deneme kullanıcısı açılmadı, kod ${response.status}`)
    const location = response.headers.get('location') ?? ''
    const prefix = `${this.node.url}/admin/realms/${encodeURIComponent(this.realm)}/users/`
    const id = location.startsWith(prefix) ? decodeURIComponent(location.slice(prefix.length)) : ''
    if (!USER_ID.test(id)) throw new Error('Deneme kullanıcısının numarası alınamadı')
    return {id, username, password}
  }

  // Closes every session of one user on the server.
  async revoke(id) {
    const response = await this.#admin(`${LocalRestartServer.#userPath(id)}/logout`, {method: 'POST'})
    await response.body?.cancel?.()
  }

  // Active sessions of one user, as Keycloak reports them.
  async sessions(id) {
    const response = await this.#admin(`${LocalRestartServer.#userPath(id)}/sessions`)
    return response.json()
  }

  // Removes only what this trial created.
  async remove() {
    try { await this.#stopForward?.() } finally {
      this.#stopForward = undefined
      await this.#resources.remove()
    }
  }
}

// node cloud/session-restart.mjs [image]: runs the local restart trial and prints the result without secrets.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const client = localClient()
  const server = new LocalRestartServer(new DockerRuntime(), {image: process.argv[2] ?? 'idpass-keycloak:trial', realm: client.realm})
  const trial = new SessionRestartTrial(server, node => new TrialBrowser({origin: node.url, ...client}), {clientId: client.clientId})
  const result = await trial.run()
  console.log(JSON.stringify(result))
  process.exitCode = result.ok ? 0 : 1
}
