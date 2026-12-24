import {TrialResources} from './trial-resources.mjs'
import {DockerRuntime} from './trial-runtime.mjs'
export {DockerRuntime}
import {createHash, randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {pathToFileURL} from 'node:url'

// Checks that a sign-in outlives the Keycloak node that created it.
// Only Keycloak sees the password. Results hold node names and a user number, never cookies or tokens.

const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/
const MAX_REDIRECTS = 5

function base64url(bytes) {
  return Buffer.from(bytes).toString('base64url')
}

function decodePayload(jwt) {
  const part = typeof jwt === 'string' ? jwt.split('.')[1] : undefined
  if (!part) return null
  try { return JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) } catch { return null }
}

function htmlDecode(text) {
  return text.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
}

// The sign-in form of the login theme: the form that holds a password field.
function passwordForm(html) {
  for (const match of String(html).matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    if (!/name=["']password["']/i.test(match[2])) continue
    const action = match[1].match(/\baction=["']([^"']+)["']/i)?.[1]
    if (action) return htmlDecode(action)
  }
  return null
}

// One Keycloak node of the trial cluster. `url` is where this node is reached directly.
export class ClusterNode {
  constructor({name, url}) {
    if (typeof name !== 'string' || !NAME.test(name)) throw new TypeError('Geçersiz sunucu adı')
    const address = new URL(url)
    if (!['http:', 'https:'].includes(address.protocol) || address.username || address.password) {
      throw new TypeError('Geçersiz sunucu adresi')
    }
    this.name = name
    this.url = address.origin
    Object.freeze(this)
  }
}

// A browser with its own cookie store. It can send the same public addresses to a chosen node,
// as a load balancer would after a node failure. It never prints or returns cookies.
export class TrialBrowser {
  #cookies = new Map()
  #fetch
  #origin
  #realm
  #client
  #form = null
  #idToken = null
  #settings

  constructor({origin, realm, clientId, redirectUri, fetch = globalThis.fetch}) {
    const public_ = new URL(origin)
    if (typeof realm !== 'string' || !realm || typeof clientId !== 'string' || !clientId) {
      throw new TypeError('Geçersiz istemci')
    }
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#origin = public_.origin
    this.#realm = realm
    this.#client = {id: clientId, redirectUri: new URL(redirectUri).href}
    this.#fetch = fetch
    this.#settings = {origin, realm, clientId, redirectUri, fetch}
  }

  // A second browser with a copy of this cookie store. It lets the trial keep the cookie of a
  // session it then closes, so the check reaches the server even after the browser drops it.
  copy() {
    const twin = new TrialBrowser(this.#settings)
    for (const [name, value] of this.#cookies) twin.#cookies.set(name, value)
    return twin
  }

  // True while the browser still carries a Keycloak sign-in cookie.
  get signedIn() { return this.#cookies.has('KEYCLOAK_IDENTITY') || this.#cookies.has('KEYCLOAK_IDENTITY_LEGACY') }

  #issuer() { return `${this.#origin}/realms/${encodeURIComponent(this.#realm)}` }

  // Public address -> the same path on the chosen node. Other origins are refused.
  #route(node, url) {
    const target = new URL(url, this.#origin)
    if (target.origin !== this.#origin && target.origin !== node.url) throw new Error('Beklenmeyen adres')
    return node.url + target.pathname + target.search
  }

  #keep(response) {
    const list = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : []
    for (const line of list) {
      const [pair, ...attributes] = line.split(';')
      const at = pair.indexOf('=')
      if (at < 1) continue
      const name = pair.slice(0, at).trim()
      const value = pair.slice(at + 1).trim()
      const expired = attributes.some(attr => /^\s*max-age=0\s*$/i.test(attr)) ||
        attributes.some(attr => /^\s*expires=/i.test(attr) && Date.parse(attr.split('=').slice(1).join('=')) < Date.now())
      if (expired || value === '') this.#cookies.delete(name)
      else this.#cookies.set(name, value)
    }
  }

  async #send(node, url, {method = 'GET', form} = {}) {
    const headers = {}
    if (this.#cookies.size) headers.cookie = [...this.#cookies].map(([name, value]) => `${name}=${value}`).join('; ')
    if (form) headers['content-type'] = 'application/x-www-form-urlencoded'
    const response = await this.#fetch(this.#route(node, url), {
      method, headers, redirect: 'manual', body: form ? new URLSearchParams(form).toString() : undefined,
    })
    this.#keep(response)
    return response
  }

  // Follows Keycloak redirects until the browser lands on the application or on a page.
  async #follow(node, response, pkce) {
    for (let hops = 0; hops <= MAX_REDIRECTS; hops++) {
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location')
        if (!location) return Object.freeze({status: 'error', node: node.name, code: response.status})
        const next = new URL(location, this.#origin)
        if (next.href.startsWith(this.#client.redirectUri)) {
          await response.body?.cancel?.()
          return this.#arrive(node, next, pkce)
        }
        await response.body?.cancel?.()
        response = await this.#send(node, next.href)
        continue
      }
      const html = await response.text()
      if (response.status === 200) {
        const action = passwordForm(html)
        if (action) {
          this.#form = {action, pkce}
          return Object.freeze({status: 'login', node: node.name})
        }
      }
      return Object.freeze({status: 'error', node: node.name, code: response.status})
    }
    return Object.freeze({status: 'error', node: node.name, code: 'redirect-loop'})
  }

  // The application received a code. It trades the code for tokens on the same node.
  async #arrive(node, url, pkce) {
    const code = url.searchParams.get('code')
    if (!code || url.searchParams.get('state') !== pkce.state) {
      return Object.freeze({status: 'error', node: node.name, code: url.searchParams.get('error') ?? 'no-code'})
    }
    const response = await this.#fetch(this.#route(node, `${this.#issuer()}/protocol/openid-connect/token`), {
      method: 'POST',
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({
        grant_type: 'authorization_code', code, redirect_uri: this.#client.redirectUri,
        client_id: this.#client.id, code_verifier: pkce.verifier,
      }).toString(),
    })
    if (!response.ok) {
      await response.body?.cancel?.()
      return Object.freeze({status: 'error', node: node.name, code: response.status})
    }
    const tokens = await response.json()
    const claims = decodePayload(tokens.id_token)
    const audience = [claims?.aud].flat()
    if (!claims || claims.iss !== this.#issuer() || !audience.includes(this.#client.id) ||
        claims.nonce !== pkce.nonce || typeof claims.sub !== 'string') {
      return Object.freeze({status: 'error', node: node.name, code: 'token'})
    }
    // Kept in memory only, as the hint for a later sign-out.
    this.#idToken = tokens.id_token
    return Object.freeze({status: 'page', node: node.name, subject: claims.sub})
  }

  // Opens the protected application page through the chosen node.
  // Result: 'page' with the user number, or 'login' when Keycloak asks for a password.
  async openProtected(node) {
    this.#form = null
    const verifier = base64url(randomBytes(32))
    const pkce = {verifier, state: base64url(randomBytes(16)), nonce: base64url(randomBytes(16))}
    const query = new URLSearchParams({
      client_id: this.#client.id, redirect_uri: this.#client.redirectUri, response_type: 'code', scope: 'openid',
      state: pkce.state, nonce: pkce.nonce, code_challenge_method: 'S256',
      code_challenge: base64url(createHash('sha256').update(verifier).digest()),
    })
    const response = await this.#send(node, `${this.#issuer()}/protocol/openid-connect/auth?${query}`)
    return this.#follow(node, response, pkce)
  }

  // Signs in on the chosen node. The password goes only into Keycloak's own form.
  async signIn(node, {username, password}) {
    const opened = await this.openProtected(node)
    if (opened.status !== 'login') return opened
    const {action, pkce} = this.#form
    this.#form = null
    const response = await this.#send(node, action, {method: 'POST', form: {username, password, credentialId: ''}})
    const result = await this.#follow(node, response, pkce)
    return result.status === 'login' ? Object.freeze({status: 'rejected', node: node.name}) : result
  }

  // Ends the Keycloak session on the chosen node, as the application's sign-out button does.
  // Keycloak 26 skips its confirmation page when the request carries the ID token as a hint.
  async signOut(node) {
    if (!this.#idToken) return Object.freeze({status: 'error', node: node.name, code: 'no-session'})
    const query = new URLSearchParams({
      client_id: this.#client.id, id_token_hint: this.#idToken, post_logout_redirect_uri: this.#client.redirectUri,
    })
    let response = await this.#send(node, `${this.#issuer()}/protocol/openid-connect/logout?${query}`)
    for (let hops = 0; hops <= MAX_REDIRECTS; hops++) {
      const location = response.status >= 300 && response.status < 400 ? response.headers.get('location') : null
      await response.body?.cancel?.()
      if (!location) return Object.freeze({status: 'error', node: node.name, code: response.status})
      const next = new URL(location, this.#origin)
      if (next.href.startsWith(this.#client.redirectUri)) {
        this.#idToken = null
        return Object.freeze({status: this.signedIn ? 'error' : 'signed-out', node: node.name, ...(this.signedIn ? {code: 'cookie-kept'} : {})})
      }
      response = await this.#send(node, next.href)
    }
    return Object.freeze({status: 'error', node: node.name, code: 'redirect-loop'})
  }
}

// The failover check itself. `cluster` gives the nodes and stops one of them.
// `browser()` makes a browser with an empty cookie store.
export class SessionFailoverTrial {
  #cluster
  #browser
  #now
  #sleep
  #retryMs
  #maxLossMs

  // `retryMs` is the wait between tries on the ready node. `maxLossMs` is the longest loss the trial waits for.
  constructor(cluster, browser, {
    now = () => performance.now(), sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
    retryMs = 1000, maxLossMs = 60_000,
  } = {}) {
    if (!cluster || !Array.isArray(cluster.nodes) || cluster.nodes.length < 2 ||
        cluster.nodes.some(node => !(node instanceof ClusterNode)) || typeof cluster.stop !== 'function') {
      throw new TypeError('Deneme için en az iki sunucu gerekir')
    }
    if (new Set(cluster.nodes.map(node => node.name)).size !== cluster.nodes.length) throw new TypeError('Sunucu adları ayrı olmalıdır')
    if (typeof browser !== 'function') throw new TypeError('Geçersiz tarayıcı')
    if (!(retryMs > 0) || !(maxLossMs >= retryMs)) throw new TypeError('Geçersiz bekleme süresi')
    this.#cluster = cluster
    this.#browser = browser
    this.#now = now
    this.#sleep = sleep
    this.#retryMs = retryMs
    this.#maxLossMs = maxLossMs
  }

  // Opens the protected page on the ready node until it answers. A network error or a 5xx answer
  // counts as loss and is tried again. A sign-in form is an answer: the session is gone.
  async #reach(browser, node, since) {
    let attempts = 0
    for (;;) {
      attempts++
      const opened = await browser.openProtected(node).catch(() => null)
      const answered = opened && !(opened.status === 'error' && typeof opened.code === 'number' && opened.code >= 500)
      const lossMs = Math.round(this.#now() - since)
      if (answered) return {opened, lossMs, attempts}
      if (lossMs + this.#retryMs > this.#maxLossMs) return {opened: null, lossMs: this.#maxLossMs, attempts}
      await this.#sleep(this.#retryMs)
    }
  }

  // `checkClosed` also signs a second browser in and out before the loss.
  // That closed session must not come back on the ready node.
  async run(credentials, {home = this.#cluster.nodes[0].name, checkClosed = false} = {}) {
    const fail = (reason, extra = {}) => Object.freeze({ok: false, reason, ...extra})
    const origin = this.#cluster.nodes.find(node => node.name === home)
    if (!origin) return fail('home-unknown')
    const survivor = this.#cluster.nodes.find(node => node !== origin)

    // 1. One sign-in on one node. That node is recorded as the session's home.
    const returning = this.#browser()
    const signed = await returning.signIn(origin, credentials)
    if (signed.status !== 'page') return fail('sign-in', {home: origin.name, signIn: signed.status})

    let leaving = null
    if (checkClosed) {
      leaving = this.#browser()
      const opened = await leaving.signIn(origin, credentials)
      if (opened.status !== 'page') return fail('sign-in', {home: origin.name, signIn: opened.status})
      const old = leaving.copy()
      const closed = await leaving.signOut(origin)
      if (closed.status !== 'signed-out') return fail('sign-out', {home: origin.name, signOut: closed.code})
      // The old cookie must not reopen the closed session either.
      leaving = old
    }

    // 2. Only the home node goes away. The loss is counted from the stop request.
    const since = this.#now()
    await this.#cluster.stop(origin.name)
    const probe = await this.#browser().openProtected(origin).then(() => 'up', () => 'down')
    if (probe !== 'down') return fail('home-still-up', {home: origin.name})

    // ID-19-A: the same browser refreshes the protected page on the other node.
    const reached = await this.#reach(returning, survivor, since)
    if (!reached.opened) {
      return fail('survivor-unreachable', {home: origin.name, survivor: survivor.name, lossMs: reached.lossMs, attempts: reached.attempts})
    }
    const again = reached.opened
    const sameUser = again.status === 'page' && again.subject === signed.subject

    // ID-19-B: a browser without session data must sign in first.
    const fresh = await this.#browser().openProtected(survivor)

    const result = {
      home: origin.name,
      survivor: survivor.name,
      returning: Object.freeze({status: again.status, sameUser}),
      fresh: Object.freeze({status: fresh.status}),
      lossMs: reached.lossMs,
      attempts: reached.attempts,
    }
    // IP-S02: the session closed before the loss stays closed on the ready node.
    if (leaving) result.closed = Object.freeze({status: (await leaving.openProtected(survivor)).status})
    if (!sameUser) return fail('session-lost', result)
    if (fresh.status !== 'login') return fail('fresh-not-asked', result)
    if (leaving && result.closed.status !== 'login') return fail('closed-returned', result)
    return Object.freeze({ok: true, ...result})
  }
}

// Runs Docker commands. Secrets travel in the child environment, never in arguments.

// Two nodes of the idpass Keycloak image on a private network, one shared database,
// one embedded Infinispan cluster. Both nodes use the same public address, like behind a load balancer.
export class LocalSessionCluster {
  #runtime
  #resources
  #fetch
  #secrets
  #sleep

  constructor(runtime, {
    image = 'idpass-keycloak:trial',
    network = 'idpass-failover-trial',
    database = 'idpass-failover-db',
    names = ['idpass-fo-a', 'idpass-fo-b'],
    ports = [18191, 18192],
    publicPort = 18190,
    realm = 'idpass-local',
    fetch = globalThis.fetch,
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  } = {}) {
    for (const name of [network, database, ...names]) {
      if (!NAME.test(name)) throw new Error(`Geçersiz deneme adı: ${name}`)
    }
    if (['bridge', 'host', 'none', 'default'].includes(network)) throw new Error('Deneme kendi ağını kullanır')
    if (names.length !== 2 || ports.length !== 2 || new Set([...names, database]).size !== 3) {
      throw new Error('Deneme iki ayrı sunucu kullanır')
    }
    this.#runtime = runtime
    this.#resources = new TrialResources(runtime)
    this.#fetch = fetch
    this.#sleep = sleep
    this.#secrets = {db: randomBytes(24).toString('hex'), admin: randomBytes(24).toString('hex')}
    this.image = image
    this.network = network
    this.database = database
    this.realm = realm
    this.origin = `http://localhost:${publicPort}`
    this.nodes = Object.freeze(names.map((name, i) => new ClusterNode({name, url: `http://127.0.0.1:${ports[i]}`})))
  }

  // Docker arguments in launch order. Every node gets the same cluster name and public address.
  plan() {
    const db = ['run', '-d', '--name', this.database, '--network', this.network,
      '-e', 'POSTGRES_DB=keycloak', '-e', 'POSTGRES_USER=keycloak', '-e', 'POSTGRES_PASSWORD', 'postgres:16-alpine']
    const node = node => ['run', '-d', '--name', node.name, '--hostname', node.name, '--network', this.network,
      '-p', `127.0.0.1:${new URL(node.url).port}:8080`,
      '-e', 'KC_DB=postgres', '-e', `KC_DB_URL=jdbc:postgresql://${this.database}:5432/keycloak`,
      '-e', 'KC_DB_USERNAME=keycloak', '-e', 'KC_DB_PASSWORD',
      '-e', 'KC_CACHE=ispn', '-e', 'KC_CACHE_STACK=jdbc-ping', '-e', 'KC_CACHE_EMBEDDED_CLUSTER_NAME=idpass-failover',
      '-e', 'KC_HTTP_ENABLED=true', '-e', `KC_HOSTNAME=${this.origin}`,
      '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
      this.image, 'start', '--import-realm', '--features=update-email,recovery-codes']
    return [['network', 'create', this.network], db, ...this.nodes.map(node)]
  }

  #env() {
    return {POSTGRES_PASSWORD: this.#secrets.db, KC_DB_PASSWORD: this.#secrets.db, KC_BOOTSTRAP_ADMIN_PASSWORD: this.#secrets.admin}
  }

  async #ready(node, timeoutMs) {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      try {
        const response = await this.#fetch(`${node.url}/realms/${this.realm}/.well-known/openid-configuration`)
        await response.body?.cancel?.()
        if (response.ok) return
      } catch {}
      await this.#sleep(2000)
    }
    throw new Error(`${node.name} hazır olmadı`)
  }

  // The first node imports the realm. The second node starts after it and joins the same cluster.
  async start({timeoutMs = 240_000} = {}) {
    const [network, db, first, second] = this.plan()
    const env = this.#env()
    await this.#resources.create(network)
    await this.#resources.create(db, {env})
    await this.#resources.create(first, {env})
    await this.#ready(this.nodes[0], timeoutMs)
    await this.#resources.create(second, {env})
    await this.#ready(this.nodes[1], timeoutMs)
  }

  // Creates one verified trial user through the admin API and returns its sign-in data in memory only.
  async createUser(node = this.nodes[0]) {
    const tokenResponse = await this.#fetch(`${node.url}/realms/master/protocol/openid-connect/token`, {
      method: 'POST', headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'trial-admin', password: this.#secrets.admin}).toString(),
    })
    if (!tokenResponse.ok) throw new Error('Yönetici girişi olmadı')
    const {access_token: admin} = await tokenResponse.json()
    const username = `failover-${randomBytes(4).toString('hex')}@example.test`
    const password = randomBytes(18).toString('base64url') + 'aA1!'
    const created = await this.#fetch(`${node.url}/admin/realms/${this.realm}/users`, {
      method: 'POST', headers: {authorization: `Bearer ${admin}`, 'content-type': 'application/json'},
      body: JSON.stringify({
        username, email: username, emailVerified: true, enabled: true, firstName: 'Deneme', lastName: 'Kullanici',
        requiredActions: [], credentials: [{type: 'password', value: password, temporary: false}],
      }),
    })
    if (created.status !== 201) throw new Error(`Deneme kullanıcısı açılmadı, kod ${created.status}`)
    return {username, password}
  }

  stop(name) {
    if (!this.nodes.some(node => node.name === name)) return Promise.reject(new Error('Bilinmeyen sunucu'))
    return this.#runtime.exec(['stop', '-t', '10', this.#resources.container(name)])
  }

  // Removes only what this trial created.
  async remove() {
    await this.#resources.remove()
  }
}

// Reads the public client of the local realm from keycloak.json.
export function localClient(file = new URL('./keycloak.json', import.meta.url)) {
  const realm = JSON.parse(readFileSync(file, 'utf8'))
  const client = realm.clients.find(item => item.clientId === 'idpass-local')
  return {realm: realm.realm, clientId: client.clientId, redirectUri: client.redirectUris[0]}
}

// node failover.mjs [image]: runs the live local trial and prints the result without secrets.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const cluster = new LocalSessionCluster(new DockerRuntime(), {image: process.argv[2] ?? 'idpass-keycloak:trial'})
  const client = localClient()
  try {
    await cluster.start()
    const credentials = await cluster.createUser()
    const trial = new SessionFailoverTrial(cluster, () => new TrialBrowser({origin: cluster.origin, ...client}))
    const result = await trial.run(credentials, {checkClosed: true})
    console.log(JSON.stringify(result))
    process.exitCode = result.ok ? 0 : 1
  } finally {
    await cluster.remove()
  }
}
