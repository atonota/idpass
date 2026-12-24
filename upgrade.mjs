import {Idpass} from './headless.mjs'
import {ReadyServers} from './servers.mjs'
import {TrialBrowser, localClient} from './failover.mjs'
import {KEYCLOAK_IMAGE} from './cluster.mjs'
import {TrialResources} from './trial-resources.mjs'
import {DockerRuntime} from './trial-runtime.mjs'
export {DockerRuntime}
import {createHash, randomBytes} from 'node:crypto'
import {pathToFileURL} from 'node:url'
import {performance} from 'node:perf_hooks'

// Verifies zero-downtime rolling version upgrades across a two-node Keycloak cluster.
// One node is drained and upgraded first, then measured with a trial request before it receives
// live logins or before the second node is touched. Passwords go only to Keycloak's form,
// and results never carry passwords, authorization codes, cookies, tokens or user numbers.

const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/
const VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/
const IMAGE = /^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$/
const SHARED_NETWORKS = new Set(['bridge', 'host', 'none', 'default'])
const FORBIDDEN_LOGIN_KEYS = ['password', 'passcode', 'secret', 'username', 'code', 'otp']
const MAX_REDIRECTS = 5

function base64url(bytes) {
  return Buffer.from(bytes).toString('base64url')
}

function decodePayload(jwt) {
  const parts = typeof jwt === 'string' ? jwt.split('.') : []
  if (parts.length !== 3 || !parts[1]) return null
  try {
    const parsed = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null
  } catch {
    return null
  }
}

function htmlDecode(text) {
  return text.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
}

function passwordForm(html) {
  for (const match of String(html).matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    if (!/name=["']password["']/i.test(match[2])) continue
    const action = match[1].match(/\baction=["']([^"']+)["']/i)?.[1]
    if (action) return htmlDecode(action)
  }
  return null
}

function trustedAddress(value, {allowPath = false} = {}) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz sunucu adresi')
  const url = new URL(value)
  const local = url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)
  if (url.username || url.password || url.hash || url.search || !(url.protocol === 'https:' || local)) {
    throw new TypeError('Geçersiz sunucu adresi')
  }
  if (!allowPath && url.pathname !== '/' && url.pathname !== '') {
    throw new TypeError('Geçersiz sunucu adresi')
  }
  return allowPath ? url.href.replace(/\/+$/, '') : url.origin
}

export function imageVersion(image) {
  if (typeof image !== 'string' || !IMAGE.test(image)) throw new Error('Geçersiz imaj')
  const withoutDigest = image.split('@')[0]
  const slash = withoutDigest.lastIndexOf('/')
  const colon = withoutDigest.lastIndexOf(':')
  const tag = colon > slash ? withoutDigest.slice(colon + 1) : 'latest'
  if (!VERSION.test(tag)) throw new Error('Geçersiz sürüm bilgisi')
  return tag
}

// One Keycloak node participating in a rolling upgrade trial.
export class UpgradeNode {
  constructor({name, url, health, version}) {
    if (typeof name !== 'string' || !NAME.test(name)) throw new TypeError('Geçersiz sunucu adı')
    if (typeof version !== 'string' || !VERSION.test(version)) throw new TypeError('Geçersiz sürüm bilgisi')
    this.name = name
    this.url = trustedAddress(url)
    this.health = trustedAddress(health, {allowPath: true})
    this.version = version
    Object.freeze(this)
  }
}

// Executes one OIDC Authorization Code + PKCE redirect sign-in against the node url chosen by Idpass.
// The UI layer never sees the password; Keycloak alone checks it on its login form.
async function performOidcRedirectLogin({
  nodeUrl,
  origin,
  realm,
  clientId,
  redirectUri,
  scope = 'openid email',
  locale,
  prompt,
  credentials,
  fetch,
}) {
  const cookies = new Map()
  const issuer = `${origin}/realms/${encodeURIComponent(realm)}`
  const nodeOrigin = trustedAddress(nodeUrl)
  const expectedCallback = new URL(redirectUri)

  const route = url => {
    const target = new URL(url, origin)
    if (target.origin !== origin && target.origin !== nodeOrigin) throw new Error('Beklenmeyen adres')
    return nodeOrigin + target.pathname + target.search
  }

  const keepCookies = response => {
    const list = typeof response.headers?.getSetCookie === 'function' ? response.headers.getSetCookie() : []
    for (const line of list) {
      const [pair, ...attributes] = line.split(';')
      const at = pair.indexOf('=')
      if (at < 1) continue
      const name = pair.slice(0, at).trim()
      const value = pair.slice(at + 1).trim()
      const expired = attributes.some(attr => /^\s*max-age=0\s*$/i.test(attr)) ||
        attributes.some(attr => /^\s*expires=/i.test(attr) && Date.parse(attr.split('=').slice(1).join('=')) < Date.now())
      if (expired || value === '') cookies.delete(name)
      else cookies.set(name, value)
    }
  }

  const send = async (url, {method = 'GET', form} = {}) => {
    const headers = {}
    if (cookies.size) headers.cookie = [...cookies].map(([k, v]) => `${k}=${v}`).join('; ')
    if (form) headers['content-type'] = 'application/x-www-form-urlencoded'
    const response = await fetch(route(url), {
      method,
      headers,
      redirect: 'manual',
      body: form ? new URLSearchParams(form).toString() : undefined,
    })
    keepCookies(response)
    return response
  }

  const follow = async response => {
    for (let hops = 0; hops <= MAX_REDIRECTS; hops++) {
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location')
        await response.body?.cancel?.()
        if (!location) throw Object.assign(new Error('Yönlendirme adresi yok'), {status: response.status, error: 'server_error'})
        const next = new URL(location, origin)
        if (!next.username && !next.password &&
            next.origin === expectedCallback.origin && next.pathname === expectedCallback.pathname) {
          return {kind: 'callback', url: next}
        }
        response = await send(next.href)
        continue
      }
      const html = await response.text()
      if (response.status === 200) {
        const action = passwordForm(html)
        if (action) return {kind: 'form', action}
      }
      throw Object.assign(new Error('Giriş sayfası alınamadı'), {status: response.status, error: 'temporarily_unavailable'})
    }
    throw Object.assign(new Error('Yönlendirme döngüsü'), {error: 'server_error'})
  }

  const verifier = base64url(randomBytes(32))
  const state = base64url(randomBytes(16))
  const nonce = base64url(randomBytes(16))
  const query = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope,
    state,
    nonce,
    code_challenge_method: 'S256',
    code_challenge: base64url(createHash('sha256').update(verifier).digest()),
  })
  if (locale) query.set('ui_locales', locale)
  if (prompt) query.set('prompt', prompt)

  const initial = await follow(await send(`${issuer}/protocol/openid-connect/auth?${query}`))
  let callback = initial
  if (initial.kind === 'form') {
    const submitted = await send(initial.action, {
      method: 'POST',
      form: {username: credentials.username, password: credentials.password, credentialId: ''},
    })
    callback = await follow(submitted)
    if (callback.kind === 'form') {
      throw Object.assign(new Error('Kimlik doğrulanamadı'), {status: 401, error: 'invalid_grant'})
    }
  }

  const code = callback.url.searchParams.get('code')
  if (!code || callback.url.searchParams.get('state') !== state) {
    throw Object.assign(new Error('Yetki kodu doğrulanamadı'), {
      status: 400,
      error: callback.url.searchParams.get('error') ?? 'invalid_grant',
    })
  }

  const tokenRes = await fetch(route(`${issuer}/protocol/openid-connect/token`), {
    method: 'POST',
    redirect: 'error',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: verifier,
    }).toString(),
  })
  if (!tokenRes.ok) {
    await tokenRes.body?.cancel?.()
    throw Object.assign(new Error('Belirteç alınamadı'), {
      status: tokenRes.status,
      error: tokenRes.status >= 500 ? 'temporarily_unavailable' : 'invalid_grant',
    })
  }

  const tokens = await tokenRes.json()
  const idTokenParsed = decodePayload(tokens?.id_token)
  const accessTokenParsed = decodePayload(tokens?.access_token)
  if (!idTokenParsed || idTokenParsed.nonce !== nonce || !accessTokenParsed) {
    throw Object.assign(new Error('Geçersiz kimlik yanıtı'), {status: 400, error: 'invalid_token'})
  }
  const refreshTokenParsed = tokens?.refresh_token ? decodePayload(tokens.refresh_token) : undefined
  return {
    token: tokens.access_token,
    idToken: tokens.id_token,
    refreshToken: tokens.refresh_token,
    tokenParsed: accessTokenParsed,
    idTokenParsed,
    ...(refreshTokenParsed ? {refreshTokenParsed} : {}),
  }
}

// Bridges the headless Idpass product client to ready Keycloak nodes over OIDC redirects.
// Keeps UI state, Keycloak transport and application package rules strictly separated.
export class HeadlessUpgradeClient {
  #origin
  #realm
  #clientId
  #returnTo
  #servers
  #fetch
  #nodesByUrl
  #registration
  #authorizeApp

  constructor({
    origin,
    realm,
    clientId,
    redirectUri,
    servers,
    nodes = [],
    fetch = globalThis.fetch,
    registration = true,
    authorizeApp,
  }) {
    this.#origin = trustedAddress(origin)
    if (typeof realm !== 'string' || !realm.trim() || typeof clientId !== 'string' || !clientId.trim()) {
      throw new TypeError('Geçersiz istemci yapılandırması')
    }
    if (typeof servers?.pick !== 'function') throw new TypeError('Geçersiz sunucu seçici')
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    if (authorizeApp !== undefined && typeof authorizeApp !== 'function') {
      throw new TypeError('Geçersiz uygulama yetki denetimi')
    }
    this.#realm = realm
    this.#clientId = clientId
    this.#returnTo = new URL(redirectUri).href
    this.#servers = servers
    this.#fetch = fetch
    this.#registration = Boolean(registration)
    this.#authorizeApp = authorizeApp
    this.#nodesByUrl = new Map(nodes.map(node => [trustedAddress(node.url), node.name]))
  }

  updateNodes(nodes) {
    this.#nodesByUrl = new Map(nodes.map(node => [trustedAddress(node.url), node.name]))
  }

  // Runs one fresh user login through Idpass + AuthView + ReadyServers.
  async signIn(credentials, {theme = 'light'} = {}) {
    let pickedUrl = null
    const adapter = {
      authServerUrl: this.#origin,
      realm: this.#realm,
      clientId: this.#clientId,
      authenticated: false,
      init: async () => false,
      login: async (options = {}) => {
        for (const key of FORBIDDEN_LOGIN_KEYS) {
          if (key in options) throw new Error('Arayüz katmanı kimlik bilgisi gönderemez')
        }
        if (options.redirectUri !== this.#returnTo) throw new Error('Beklenmeyen dönüş adresi')
        pickedUrl = trustedAddress(adapter.authServerUrl)
        const issued = await performOidcRedirectLogin({
          nodeUrl: pickedUrl,
          origin: this.#origin,
          realm: this.#realm,
          clientId: this.#clientId,
          redirectUri: this.#returnTo,
          scope: options.scope ?? 'openid email',
          locale: options.locale,
          prompt: options.prompt,
          credentials,
          fetch: this.#fetch,
        })
        Object.assign(adapter, issued, {authenticated: true})
      },
      register: async () => {},
      clearToken() {
        for (const key of ['token', 'idToken', 'refreshToken', 'tokenParsed', 'idTokenParsed', 'refreshTokenParsed']) {
          adapter[key] = undefined
        }
        adapter.authenticated = false
      },
    }

    const auth = new Idpass(adapter, {
      returnTo: this.#returnTo,
      servers: this.#servers,
      registration: this.#registration,
      tabs: false,
    })
    const view = auth.view(theme)
    try {
      const state = await view.login()
      const identity = auth.identity
      const viewAligned = view.state.status === state.status && view.state.authenticated === state.authenticated
      const authorized = state.authenticated && identity && this.#authorizeApp
        ? Boolean(await this.#authorizeApp(identity))
        : Boolean(state.authenticated && identity)
      return Object.freeze({
        ok: Boolean(state.authenticated && identity && viewAligned),
        status: state.status,
        node: pickedUrl ? (this.#nodesByUrl.get(pickedUrl) ?? pickedUrl) : null,
        issuer: identity?.issuer ?? null,
        subject: identity?.subject ?? null,
        authorized,
      })
    } catch {
      return Object.freeze({
        ok: false,
        status: auth.state.status,
        node: pickedUrl ? (this.#nodesByUrl.get(pickedUrl) ?? pickedUrl) : null,
        issuer: null,
        subject: null,
        authorized: false,
      })
    } finally {
      view.close()
      auth.close()
    }
  }
}

// Measures whether a newly upgraded Keycloak node is ready and compatible before admitting traffic
// or proceeding to upgrade the remaining node.
export class CompatibilityProbe {
  #origin
  #realm
  #clientId
  #redirectUri
  #fetch
  #timeout
  #browser

  constructor({
    origin,
    realm,
    clientId,
    redirectUri,
    fetch = globalThis.fetch,
    timeout = 2000,
    browser,
  }) {
    this.#origin = trustedAddress(origin)
    if (typeof realm !== 'string' || !realm.trim() || typeof clientId !== 'string' || !clientId.trim()) {
      throw new TypeError('Geçersiz istemci yapılandırması')
    }
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    if (!Number.isInteger(timeout) || timeout < 1) throw new TypeError('Geçersiz bekleme süresi')
    this.#realm = realm
    this.#clientId = clientId
    this.#redirectUri = new URL(redirectUri).href
    this.#fetch = fetch
    this.#timeout = timeout
    this.#browser = browser ?? (() => new TrialBrowser({
      origin: this.#origin,
      realm: this.#realm,
      clientId: this.#clientId,
      redirectUri: this.#redirectUri,
      fetch: this.#fetch,
    }))
  }

  async measure(node, credentials, {expectedVersion, expectedSubject, existingSession} = {}) {
    if (!(node instanceof UpgradeNode)) throw new TypeError('Geçersiz yükseltme sunucusu')
    const fail = reason => Object.freeze({ok: false, node: node.name, version: node.version, reason})

    if (expectedVersion !== undefined && node.version !== expectedVersion) {
      return fail('version-mismatch')
    }

    // 1. Management readiness probe (/health/ready).
    try {
      const signal = typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(this.#timeout) : undefined
      const health = await this.#fetch(node.health, {
        method: 'GET',
        redirect: 'error',
        cache: 'no-store',
        headers: {Accept: 'application/json'},
        signal,
      })
      if (!health?.ok) {
        await health?.body?.cancel?.()
        return fail('not-ready')
      }
      const body = await health.json()
      if (body?.status !== 'UP') return fail('not-ready')
    } catch {
      return fail('not-ready')
    }

    // 2. OIDC discovery probe (.well-known/openid-configuration).
    const expectedIssuer = `${this.#origin}/realms/${encodeURIComponent(this.#realm)}`
    try {
      const signal = typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(this.#timeout) : undefined
      const discovery = await this.#fetch(
        `${node.url}/realms/${encodeURIComponent(this.#realm)}/.well-known/openid-configuration`,
        {method: 'GET', redirect: 'error', cache: 'no-store', headers: {Accept: 'application/json'}, signal},
      )
      if (!discovery?.ok) {
        await discovery?.body?.cancel?.()
        return fail('discovery-incompatible')
      }
      const metadata = await discovery.json()
      if (!metadata || metadata.issuer !== expectedIssuer ||
          typeof metadata.authorization_endpoint !== 'string' ||
          typeof metadata.token_endpoint !== 'string') {
        return fail('discovery-incompatible')
      }
    } catch {
      return fail('discovery-incompatible')
    }

    // 3. Direct trial sign-in request through Idpass against only this upgraded node.
    const singleServer = new ReadyServers([node], {fetch: this.#fetch, timeout: this.#timeout})
    const directClient = new HeadlessUpgradeClient({
      origin: this.#origin,
      realm: this.#realm,
      clientId: this.#clientId,
      redirectUri: this.#redirectUri,
      servers: singleServer,
      nodes: [node],
      fetch: this.#fetch,
    })
    const signed = await directClient.signIn(credentials)
    if (!signed.ok || signed.issuer !== expectedIssuer || !signed.subject ||
        (expectedSubject !== undefined && signed.subject !== expectedSubject)) {
      return fail('login-incompatible')
    }

    // 4. Cross-version session continuity request from a session opened before this node upgraded.
    if (existingSession) {
      try {
        const continued = await existingSession.openProtected(node)
        if (continued.status !== 'page' || continued.subject !== signed.subject) {
          return fail('session-incompatible')
        }
      } catch {
        return fail('session-incompatible')
      }
    }

    return Object.freeze({ok: true, node: node.name, version: node.version})
  }
}

const activeClusters = new WeakSet()

// ID-P333: approved recovery limits. Without limits the rollback is only measured.
function recoveryLimits(limits) {
  if (limits === undefined) return undefined
  if (!limits || typeof limits !== 'object' || Array.isArray(limits)) throw new TypeError('Geçersiz kurtarma sınırı')
  const {maxMs, maxFailedLogins = 0} = limits
  if (!Number.isSafeInteger(maxMs) || maxMs < 1) throw new TypeError('Geçersiz kurtarma süresi sınırı')
  if (!Number.isSafeInteger(maxFailedLogins) || maxFailedLogins < 0) throw new TypeError('Geçersiz başarısız giriş sınırı')
  return Object.freeze({maxMs, maxFailedLogins})
}

// ID-P333: background sign-in load during a rollback. Each worker signs in again and again.
// A sign-in fails when it does not open a session for the expected Keycloak user.
class SignInLoad {
  #workers
  #signIn
  #subject
  #running = false
  #loops = []
  #inFlight = new Set()
  #attempted = 0
  #failed = 0
  #identityMismatches = 0

  constructor(workers, signIn, subject) {
    this.#workers = workers
    this.#signIn = signIn
    this.#subject = subject
  }

  start() {
    this.#running = true
    for (let i = 0; i < this.#workers; i++) this.#loops.push(this.#loop())
  }

  async #loop() {
    while (this.#running) {
      const attempt = Promise.resolve().then(this.#signIn).then(
        check => {
          if (!check?.ok) return false
          if (check.subject === this.#subject()) return true
          this.#identityMismatches++
          return false
        },
        () => false,
      )
      this.#inFlight.add(attempt)
      const ok = await attempt
      this.#inFlight.delete(attempt)
      this.#attempted++
      if (!ok) this.#failed++
      await new Promise(resolve => setImmediate(resolve))
    }
  }

  // Waits for the sign-ins that are running now. New ones go only to nodes that are not drained.
  async settle() {
    await Promise.allSettled([...this.#inFlight])
  }

  async stop() {
    this.#running = false
    await Promise.allSettled(this.#loops)
  }

  summary() {
    return Object.freeze({
      workers: this.#workers, attempted: this.#attempted, failed: this.#failed,
      identityMismatches: this.#identityMismatches,
    })
  }
}

// Coordinates a rolling upgrade one node at a time, probing the first upgraded node before
// admitting traffic or touching the other node.
export class RollingUpgradeTrial {
  #cluster
  #servers
  #probe
  #headless
  #browser
  #onPhase
  #now

  constructor(cluster, {
    origin,
    client = localClient(),
    servers,
    probe,
    browser,
    fetch = globalThis.fetch,
    timeout = 2000,
    registration = true,
    authorizeApp,
    onPhase,
    now = () => performance.now(),
  } = {}) {
    if (!cluster || !Array.isArray(cluster.nodes) || cluster.nodes.length < 2 ||
        cluster.nodes.some(node => !(node instanceof UpgradeNode)) ||
        typeof cluster.stop !== 'function' || typeof cluster.upgrade !== 'function') {
      throw new TypeError('Geçiş denemesi için en az iki sunucu gerekir')
    }
    if (new Set(cluster.nodes.map(node => node.name)).size !== cluster.nodes.length ||
        new Set(cluster.nodes.map(node => node.url)).size !== cluster.nodes.length) {
      throw new TypeError('Sunucu adları ve adresleri ayrı olmalıdır')
    }
    if (onPhase !== undefined && typeof onPhase !== 'function') {
      throw new TypeError('Geçersiz aşama denetimi')
    }
    const publicOrigin = origin ?? cluster.origin
    if (!publicOrigin) throw new TypeError('Genel sunucu adresi gerekli')

    this.#cluster = cluster
    this.#servers = servers ?? new ReadyServers(cluster.nodes, {fetch, timeout})
    this.#browser = browser ?? (() => new TrialBrowser({
      origin: publicOrigin,
      realm: client.realm,
      clientId: client.clientId,
      redirectUri: client.redirectUri,
      fetch,
    }))
    this.#probe = probe ?? new CompatibilityProbe({
      origin: publicOrigin,
      realm: client.realm,
      clientId: client.clientId,
      redirectUri: client.redirectUri,
      fetch,
      timeout,
      browser: this.#browser,
    })
    this.#headless = new HeadlessUpgradeClient({
      origin: publicOrigin,
      realm: client.realm,
      clientId: client.clientId,
      redirectUri: client.redirectUri,
      servers: this.#servers,
      nodes: cluster.nodes,
      fetch,
      registration,
      authorizeApp,
    })
    this.#onPhase = onPhase
    this.#now = now
  }

  get servers() { return this.#servers }

  async run(credentials, {target, expectedVersion} = {}) {
    const fail = (reason, extra = {}) => Object.freeze({ok: false, reason, ...extra})
    if (typeof target !== 'string' || !target.trim()) throw new TypeError('Hedef sürüm gerekli')
    if (activeClusters.has(this.#cluster)) return fail('upgrade-busy')

    activeClusters.add(this.#cluster)
    try {
      const initialNodes = [...this.#cluster.nodes]
      const [first, ...rest] = initialNodes
      const second = rest[0]
      const fromVersion = first.version

      for (const node of initialNodes) this.#servers.release(node.name)
      const readyAtStart = await this.#servers.ready()
      if (readyAtStart.length !== initialNodes.length) {
        return fail('cluster-not-ready')
      }

      // Open a baseline session on the untouched second node to record the persistent user id
      // and check mixed-version session compatibility once the first node upgrades.
      const preUpgradeSession = this.#browser()
      const baseline = await preUpgradeSession.signIn(second, credentials)
      if (baseline.status !== 'page' || typeof baseline.subject !== 'string' || !baseline.subject) {
        return fail('baseline-sign-in', {node: second.name})
      }
      const expectedSubject = baseline.subject

      let attempted = 0
      let succeeded = 0
      const phases = []
      const verifyNewLogin = async (phase, theme = attempted % 2 === 0 ? 'light' : 'dark') => {
        attempted++
        const check = await this.#headless.signIn(credentials, {theme})
        const ok = check.ok && check.subject === expectedSubject
        if (ok) succeeded++
        phases.push(Object.freeze({phase, ok, node: check.node}))
        if (this.#onPhase) await this.#onPhase(Object.freeze({phase, node: check.node, ok}))
        return ok
      }
      const loginSummary = () => Object.freeze({
        attempted,
        succeeded,
        interrupted: attempted !== succeeded,
        phases: Object.freeze([...phases]),
      })

      if (!( await verifyNewLogin('before-upgrade'))) {
        return fail('baseline-sign-in', {newLogins: loginSummary()})
      }

      // 1. Update ONLY the first node first, keeping it drained out of live traffic until probed.
      this.#servers.drain(first.name)
      let upgradedFirst
      try {
        await this.#cluster.stop(first.name)
        await verifyNewLogin('during-first-stop')
        upgradedFirst = await this.#cluster.upgrade(first.name, target)
      } catch {
        await verifyNewLogin('after-first-upgrade-error')
        return Object.freeze({
          ok: false,
          reason: 'upgrade-failed',
          failedNode: first.name,
          fromVersion,
          upgraded: Object.freeze([first.name]),
          untouched: Object.freeze(rest.map(node => node.name)),
          secondUpgraded: false,
          newLogins: loginSummary(),
          nodes: Object.freeze([
            Object.freeze({name: first.name, version: first.version, upgraded: false, compatible: false, serving: false}),
            ...rest.map(node => Object.freeze({
              name: node.name,
              version: node.version,
              upgraded: false,
              compatible: true,
              serving: true,
            })),
          ]),
        })
      }
      if (!(upgradedFirst instanceof UpgradeNode)) {
        await verifyNewLogin('after-first-upgrade-error')
        return fail('upgrade-failed', {
          failedNode: first.name,
          untouched: Object.freeze(rest.map(node => node.name)),
          secondUpgraded: false,
          newLogins: loginSummary(),
        })
      }
      this.#headless.updateNodes([upgradedFirst, ...rest])

      // Even if the upgraded first node already answers UP on /health/ready, live logins stay on the second node.
      await verifyNewLogin('before-first-probe')

      // 2. Measure the first upgraded node's suitability with a trial request.
      const firstProbe = await this.#probe.measure(upgradedFirst, credentials, {
        expectedVersion,
        expectedSubject,
        existingSession: preUpgradeSession,
      })

      if (!firstProbe.ok) {
        // ID-129-B: incompatible first instance. Keep it quarantined and NEVER upgrade the other server.
        await verifyNewLogin('after-first-rejected')
        return Object.freeze({
          ok: false,
          reason: firstProbe.reason,
          failedNode: first.name,
          probe: firstProbe,
          fromVersion,
          toVersion: upgradedFirst.version,
          upgraded: Object.freeze([first.name]),
          untouched: Object.freeze(rest.map(node => node.name)),
          secondUpgraded: false,
          newLogins: loginSummary(),
          nodes: Object.freeze([
            Object.freeze({
              name: first.name,
              version: upgradedFirst.version,
              upgraded: true,
              compatible: false,
              serving: false,
            }),
            ...rest.map(node => Object.freeze({
              name: node.name,
              version: node.version,
              upgraded: false,
              compatible: true,
              serving: true,
            })),
          ]),
        })
      }

      // 3. First node passed compatibility probe. Admit it to ReadyServers, then upgrade remaining nodes one by one.
      this.#servers.release(first.name)

      const upgradedNodes = [upgradedFirst]
      for (let i = 0; i < rest.length; i++) {
        const current = rest[i]
        const peerSession = this.#browser()
        const peerSigned = await peerSession.signIn(upgradedFirst, credentials)
        if (peerSigned.status !== 'page' || peerSigned.subject !== expectedSubject) {
          return fail('peer-session-failed', {failedNode: upgradedFirst.name, newLogins: loginSummary()})
        }

        this.#servers.drain(current.name)
        await this.#cluster.stop(current.name)
        await verifyNewLogin(`during-node-${i + 2}-stop`)

        const upgradedCurrent = await this.#cluster.upgrade(current.name, target)
        if (!(upgradedCurrent instanceof UpgradeNode)) {
          return fail('upgrade-failed', {failedNode: current.name, newLogins: loginSummary()})
        }
        upgradedNodes.push(upgradedCurrent)
        this.#headless.updateNodes([...upgradedNodes, ...rest.slice(i + 1)])

        await verifyNewLogin(`before-node-${i + 2}-probe`)

        const currentProbe = await this.#probe.measure(upgradedCurrent, credentials, {
          expectedVersion,
          expectedSubject,
          existingSession: peerSession,
        })
        const preUpgradeStillValid = currentProbe.ok
          ? await preUpgradeSession.openProtected(upgradedCurrent).then(
              res => res.status === 'page' && res.subject === expectedSubject,
              () => false,
            )
          : true
        const effectiveProbe = currentProbe.ok && !preUpgradeStillValid
          ? Object.freeze({ok: false, node: upgradedCurrent.name, version: upgradedCurrent.version, reason: 'session-incompatible'})
          : currentProbe
        if (!effectiveProbe.ok) {
          await verifyNewLogin(`after-node-${i + 2}-rejected`)
          return Object.freeze({
            ok: false,
            reason: effectiveProbe.reason,
            failedNode: current.name,
            probe: effectiveProbe,
            fromVersion,
            toVersion: upgradedCurrent.version,
            upgraded: Object.freeze(upgradedNodes.map(node => node.name)),
            untouched: Object.freeze(rest.slice(i + 1).map(node => node.name)),
            secondUpgraded: true,
            newLogins: loginSummary(),
            nodes: Object.freeze([
              ...upgradedNodes.slice(0, -1).map(node => Object.freeze({
                name: node.name,
                version: node.version,
                upgraded: true,
                compatible: true,
                serving: true,
              })),
              Object.freeze({
                name: upgradedCurrent.name,
                version: upgradedCurrent.version,
                upgraded: true,
                compatible: false,
                serving: false,
              }),
              ...rest.slice(i + 1).map(node => Object.freeze({
                name: node.name,
                version: node.version,
                upgraded: false,
                compatible: true,
                serving: true,
              })),
            ]),
          })
        }

        this.#servers.release(current.name)
      }

      // Verify post-upgrade round-robin logins across all upgraded nodes.
      for (let step = 0; step < upgradedNodes.length; step++) {
        await verifyNewLogin(`after-upgrade-${step + 1}`)
      }

      const summary = loginSummary()
      if (summary.interrupted) {
        return fail('login-interrupted', {
          fromVersion,
          toVersion: upgradedNodes.at(-1).version,
          upgraded: Object.freeze(upgradedNodes.map(node => node.name)),
          untouched: Object.freeze([]),
          secondUpgraded: true,
          newLogins: summary,
        })
      }

      return Object.freeze({
        ok: true,
        fromVersion,
        toVersion: upgradedNodes.at(-1).version,
        upgraded: Object.freeze(upgradedNodes.map(node => node.name)),
        untouched: Object.freeze([]),
        secondUpgraded: true,
        newLogins: summary,
        nodes: Object.freeze(upgradedNodes.map(node => Object.freeze({
          name: node.name,
          version: node.version,
          upgraded: true,
          compatible: true,
          serving: true,
        }))),
      })
    } finally {
      activeClusters.delete(this.#cluster)
    }
  }

  // ID-P248: returns every node not on the previous image back to it, one node at a time.
  // Each restored node stays drained until a trial sign-in returns the same Keycloak identity.
  // A lost or changed account is data loss: the rollback stops and release approval is refused.
  // ID-P333: `load` workers keep signing in while the rollback runs. `limits` holds the approved
  // rollback time `maxMs` and the approved number of failed sign-ins `maxFailedLogins`.
  // The time runs from the first drained node to the last check. A limit that is exceeded refuses approval.
  async rollback(credentials, {previous, load = 0, limits} = {}) {
    if (typeof previous !== 'string' || !previous.trim()) throw new TypeError('Önceki sürüm gerekli')
    const toVersion = imageVersion(previous)
    if (!Number.isInteger(load) || load < 0 || load > 16) throw new TypeError('Geçersiz yük')
    const approved = recoveryLimits(limits)
    let started
    let expectedSubject
    let identityChanged = false
    const elapsed = () => started === undefined ? undefined : Math.max(0, this.#now() - started)
    const recovery = ms => ms === undefined ? {} : {
      durationMs: Math.ceil(ms), ...(approved ? {limits: approved} : {}),
    }
    const traffic = new SignInLoad(load, () => this.#headless.signIn(credentials), () => expectedSubject)
    const wrongIdentity = () => identityChanged || traffic.summary().identityMismatches > 0
    const fail = async (reason, extra = {}, measuredMs) => {
      await traffic.stop()
      const mismatch = wrongIdentity() ? {dataLoss: true, reason: 'data-loss'} : {}
      return Object.freeze({
        ok: false, reason, releaseApproved: false, ...extra, ...recovery(measuredMs ?? elapsed()),
        load: traffic.summary(), ...mismatch,
      })
    }
    if (activeClusters.has(this.#cluster)) return fail('upgrade-busy')

    activeClusters.add(this.#cluster)
    try {
      const targets = this.#cluster.nodes.filter(node => node.version !== toVersion)
      if (targets.length === 0) return fail('nothing-to-rollback', {toVersion})

      let attempted = 0
      let succeeded = 0
      const phases = []
      const verifyNewLogin = async phase => {
        attempted++
        const check = await this.#headless.signIn(credentials, {theme: attempted % 2 === 0 ? 'dark' : 'light'})
        expectedSubject ??= check.ok ? check.subject : undefined
        if (check.ok && check.subject !== expectedSubject) identityChanged = true
        const ok = check.ok && check.subject === expectedSubject
        if (ok) succeeded++
        phases.push(Object.freeze({phase, ok, node: check.node}))
        if (this.#onPhase) await this.#onPhase(Object.freeze({phase, node: check.node, ok}))
        return ok
      }
      const loginSummary = () => Object.freeze({
        attempted,
        succeeded,
        interrupted: attempted !== succeeded,
        phases: Object.freeze([...phases]),
      })

      if (!(await verifyNewLogin('before-rollback'))) {
        return fail('baseline-sign-in', {newLogins: loginSummary()})
      }

      const rolledBack = []
      started = this.#now()
      traffic.start()
      for (let i = 0; i < targets.length; i++) {
        const current = targets[i]
        const untouched = () => Object.freeze(targets.slice(i + 1).map(node => node.name))
        const failIdentity = () => fail('data-loss', {
          failedNode: current.name, toVersion, rolledBack: Object.freeze([...rolledBack]),
          untouched: untouched(), newLogins: loginSummary(),
        })
        this.#servers.drain(current.name)
        // Sign-ins that already reached the drained node finish before it stops.
        await traffic.settle()
        if (wrongIdentity()) return failIdentity()
        let restored
        try {
          await this.#cluster.stop(current.name)
          if (wrongIdentity()) return failIdentity()
          await verifyNewLogin(`during-rollback-${i + 1}-stop`)
          if (wrongIdentity()) return failIdentity()
          restored = await this.#cluster.upgrade(current.name, previous)
        } catch {}
        if (!(restored instanceof UpgradeNode)) {
          return fail('rollback-failed', {failedNode: current.name, untouched: untouched(), newLogins: loginSummary()})
        }
        this.#headless.updateNodes(this.#cluster.nodes)
        if (wrongIdentity()) return failIdentity()
        await verifyNewLogin(`before-rollback-${i + 1}-probe`)
        if (wrongIdentity()) return failIdentity()

        const probe = await this.#probe.measure(restored, credentials, {expectedVersion: toVersion, expectedSubject})
        if (!probe.ok) {
          const dataLoss = probe.reason === 'login-incompatible'
          return fail(dataLoss ? 'data-loss' : probe.reason, {
            dataLoss,
            failedNode: current.name,
            probe,
            toVersion,
            rolledBack: Object.freeze([...rolledBack]),
            untouched: untouched(),
            newLogins: loginSummary(),
          })
        }
        if (wrongIdentity()) return failIdentity()
        this.#servers.release(current.name)
        rolledBack.push(Object.freeze({name: current.name, from: current.version, to: restored.version}))
      }

      for (let step = 0; step < this.#cluster.nodes.length; step++) {
        await verifyNewLogin(`after-rollback-${step + 1}`)
        if (wrongIdentity()) break
      }
      await traffic.stop()
      const measuredMs = elapsed()
      const newLogins = loginSummary()
      if (wrongIdentity()) {
        return fail('data-loss', {toVersion, rolledBack: Object.freeze(rolledBack), newLogins}, measuredMs)
      }
      if (newLogins.interrupted) {
        return fail('login-interrupted', {dataLoss: false, toVersion, rolledBack: Object.freeze(rolledBack), newLogins}, measuredMs)
      }
      const loadResult = traffic.summary()
      const exceeded = []
      if (approved && measuredMs > approved.maxMs) exceeded.push('durationMs')
      if (approved && loadResult.failed > approved.maxFailedLogins) exceeded.push('failedLogins')
      const limitResult = approved ? {withinLimits: exceeded.length === 0, exceeded: Object.freeze(exceeded)} : {}
      if (exceeded.length) {
        return fail('recovery-limit-exceeded', {dataLoss: false, toVersion, rolledBack: Object.freeze(rolledBack), newLogins, ...limitResult}, measuredMs)
      }
      return Object.freeze({
        ok: true,
        // A plain compatibility rollback remains valid. A load run without a target is measurement only.
        releaseApproved: load === 0 || approved !== undefined,
        dataLoss: false,
        toVersion,
        rolledBack: Object.freeze(rolledBack),
        newLogins,
        ...recovery(measuredMs),
        ...limitResult,
        load: loadResult,
      })
    } finally {
      await traffic.stop()
      activeClusters.delete(this.#cluster)
    }
  }
}

// Isolated local Docker two-node Keycloak cluster for ID-129 rolling upgrade trials.
// Each trial space gets its own internal network, database, cluster name and localhost-only ports.
export class LocalUpgradeCluster {
  #runtime
  #resources
  #fetch
  #secrets
  #sleep
  #nodes

  constructor(runtime, {
    space = 'id-129',
    image = `idpass-keycloak:${KEYCLOAK_IMAGE.split(':')[1]}`,
    network,
    database,
    names,
    clusterName,
    ports = [18291, 18292],
    healthPorts = [19291, 19292],
    publicPort = 18290,
    realm = 'idpass-local',
    fetch = globalThis.fetch,
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  } = {}) {
    if (typeof space !== 'string' || !NAME.test(space)) throw new Error(`Geçersiz deneme alanı: ${space}`)
    const resolvedNetwork = network ?? `idpass-${space}-net`
    const resolvedDatabase = database ?? `idpass-${space}-db`
    const resolvedNames = names ?? [`idpass-${space}-a`, `idpass-${space}-b`]
    const resolvedCluster = clusterName ?? `idpass-${space}`

    for (const value of [resolvedNetwork, resolvedDatabase, resolvedCluster, ...resolvedNames]) {
      if (typeof value !== 'string' || !NAME.test(value)) throw new Error(`Geçersiz deneme adı: ${value}`)
    }
    if (SHARED_NETWORKS.has(resolvedNetwork)) throw new Error('Deneme kendi ağını kullanır')
    if (resolvedNames.length !== 2 || new Set([...resolvedNames, resolvedDatabase]).size !== 3) {
      throw new Error('Deneme iki ayrı sunucu kullanır')
    }
    const allPorts = [...ports, ...healthPorts, publicPort]
    if (ports.length !== 2 || healthPorts.length !== 2 ||
        allPorts.some(port => !Number.isInteger(port) || port < 1024 || port > 65535) ||
        new Set(allPorts).size !== 5) {
      throw new Error('Geçersiz deneme kapısı')
    }
    const version = imageVersion(image)
    this.#runtime = runtime
    this.#resources = new TrialResources(runtime)
    this.#fetch = fetch
    this.#sleep = sleep
    this.#secrets = {db: randomBytes(24).toString('hex'), admin: randomBytes(24).toString('hex')}
    this.space = space
    this.image = image
    this.version = version
    this.network = resolvedNetwork
    this.database = resolvedDatabase
    this.clusterName = resolvedCluster
    this.realm = realm
    this.origin = `http://localhost:${publicPort}`
    this.#nodes = resolvedNames.map((name, i) => new UpgradeNode({
      name,
      url: `http://127.0.0.1:${ports[i]}`,
      health: `http://127.0.0.1:${healthPorts[i]}/health/ready`,
      version,
    }))
  }

  get nodes() { return Object.freeze([...this.#nodes]) }

  nodeArgs(node, image = this.image) {
    imageVersion(image)
    return [
      'run', '-d', '--pull=never', '--name', node.name, '--hostname', node.name, '--network', this.network,
      '-p', `127.0.0.1:${new URL(node.url).port}:8080`,
      '-p', `127.0.0.1:${new URL(node.health).port}:9000`,
      '-e', 'KC_DB=postgres', '-e', `KC_DB_URL=jdbc:postgresql://${this.database}:5432/keycloak`,
      '-e', 'KC_DB_USERNAME=keycloak', '-e', 'KC_DB_PASSWORD',
      '-e', 'KC_CACHE=ispn', '-e', 'KC_CACHE_STACK=jdbc-ping',
      '-e', `KC_CACHE_EMBEDDED_CLUSTER_NAME=${this.clusterName}`,
      '-e', 'KC_HEALTH_ENABLED=true',
      '-e', 'KC_HTTP_ENABLED=true', '-e', `KC_HOSTNAME=${this.origin}`,
      '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
      image, 'start', '--import-realm', '--features=update-email,recovery-codes',
    ]
  }

  plan() {
    const db = [
      'run', '-d', '--pull=never', '--name', this.database, '--network', this.network,
      '-e', 'POSTGRES_DB=keycloak', '-e', 'POSTGRES_USER=keycloak', '-e', 'POSTGRES_PASSWORD',
      'postgres:16-alpine',
    ]
    return [['network', 'create', '--internal', this.network], db, ...this.#nodes.map(node => this.nodeArgs(node))]
  }

  #env() {
    return {
      POSTGRES_PASSWORD: this.#secrets.db,
      KC_DB_PASSWORD: this.#secrets.db,
      KC_BOOTSTRAP_ADMIN_PASSWORD: this.#secrets.admin,
    }
  }

  async #waitReady(node, timeoutMs, {strict = true} = {}) {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      try {
        const health = await this.#fetch(node.health, {redirect: 'error', headers: {Accept: 'application/json'}})
        let body = null
        if (health.ok) body = await health.json()
        else await health.body?.cancel?.()
        if (body?.status === 'UP') {
          const oidc = await this.#fetch(
            `${node.url}/realms/${encodeURIComponent(this.realm)}/.well-known/openid-configuration`,
            {redirect: 'error'},
          )
          await oidc.body?.cancel?.()
          if (oidc.ok) return true
        }
      } catch {}
      await this.#sleep(2000)
    }
    if (strict) throw new Error(`${node.name} hazır olmadı`)
    return false
  }

  async start({timeoutMs = 240_000} = {}) {
    const [network, db, first, second] = this.plan()
    const env = this.#env()
    await this.#resources.create(network)
    await this.#resources.create(db, {env})
    await this.#resources.create(first, {env})
    await this.#waitReady(this.#nodes[0], timeoutMs)
    await this.#resources.create(second, {env})
    await this.#waitReady(this.#nodes[1], timeoutMs)
  }

  async createUser(node = this.#nodes[0]) {
    const tokenResponse = await this.#fetch(`${node.url}/realms/master/protocol/openid-connect/token`, {
      redirect: 'error',
      method: 'POST',
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({
        grant_type: 'password',
        client_id: 'admin-cli',
        username: 'trial-admin',
        password: this.#secrets.admin,
      }).toString(),
    })
    if (!tokenResponse.ok) throw new Error('Yönetici girişi olmadı')
    const {access_token: admin} = await tokenResponse.json()
    const username = `upgrade-${randomBytes(4).toString('hex')}@example.test`
    const password = randomBytes(18).toString('base64url') + 'aA1!'
    const created = await this.#fetch(`${node.url}/admin/realms/${encodeURIComponent(this.realm)}/users`, {
      redirect: 'error',
      method: 'POST',
      headers: {authorization: `Bearer ${admin}`, 'content-type': 'application/json'},
      body: JSON.stringify({
        username,
        email: username,
        emailVerified: true,
        enabled: true,
        firstName: 'Deneme',
        lastName: 'Kullanici',
        requiredActions: [],
        credentials: [{type: 'password', value: password, temporary: false}],
      }),
    })
    if (created.status !== 201) throw new Error(`Deneme kullanıcısı açılmadı, kod ${created.status}`)
    return {username, password}
  }

  async stop(name) {
    if (!this.#nodes.some(node => node.name === name)) throw new Error('Bilinmeyen sunucu')
    await this.#runtime.exec(['stop', '-t', '10', this.#resources.container(name)])
  }

  // Replaces only the named node's container with targetImage. Does not touch the database or peer node.
  async upgrade(name, targetImage, {timeoutMs = 120_000} = {}) {
    const index = this.#nodes.findIndex(node => node.name === name)
    if (index === -1) throw new Error('Bilinmeyen sunucu')
    const nextVersion = imageVersion(targetImage)
    const current = this.#nodes[index]
    await this.#resources.removeContainer(name)
    await this.#resources.create(this.nodeArgs(current, targetImage), {env: this.#env()})
    const updated = new UpgradeNode({
      name: current.name,
      url: current.url,
      health: current.health,
      version: nextVersion,
    })
    this.#nodes[index] = updated
    await this.#waitReady(updated, timeoutMs, {strict: false})
    return updated
  }

  async remove() {
    await this.#resources.remove()
  }
}

// node upgrade.mjs [fromImage] [targetImage] [space] [--rollback]: runs an isolated local rolling upgrade trial.
// With --rollback the trial then returns every node to fromImage and checks that sign-in works again.
// ID-P333: --load=N keeps N sign-in workers busy during the rollback. --max-ms=N is the approved
// rollback time and --max-failed=N the approved number of failed sign-ins.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2).filter(arg => !arg.startsWith('--'))
  const withRollback = process.argv.includes('--rollback')
  const option = name => {
    const flags = process.argv.filter(arg => arg === `--${name}` || arg.startsWith(`--${name}=`))
    if (!flags.length) return undefined
    const value = flags[0].slice(name.length + 3)
    if (!withRollback || flags.length !== 1 || !/^\d+$/.test(value)) throw new TypeError(`Geçersiz --${name} seçeneği`)
    return Number(value)
  }
  const load = option('load') ?? 0
  const maxMs = option('max-ms')
  const maxFailedLogins = option('max-failed')
  if (maxFailedLogins !== undefined && maxMs === undefined) throw new TypeError('--max-failed için --max-ms gerekli')
  if (!Number.isSafeInteger(load) || load > 16) throw new TypeError('Geçersiz yük')
  const limits = maxMs === undefined ? undefined : recoveryLimits({maxMs, maxFailedLogins})
  const fromImage = args[0] ?? `idpass-keycloak:${KEYCLOAK_IMAGE.split(':')[1]}`
  const targetImage = args[1] ?? fromImage
  const space = args[2] ?? 'id-129'
  const cluster = new LocalUpgradeCluster(new DockerRuntime(), {space, image: fromImage})
  try {
    await cluster.start()
    const credentials = await cluster.createUser()
    const trial = new RollingUpgradeTrial(cluster)
    const result = await trial.run(credentials, {target: targetImage})
    console.log(JSON.stringify(result))
    process.exitCode = result.ok ? 0 : 1
    if (withRollback) {
      const rollback = await trial.rollback(credentials, {previous: fromImage, load, limits})
      console.log(JSON.stringify(rollback))
      process.exitCode = result.ok && rollback.ok && rollback.releaseApproved ? 0 : 1
    }
  } finally {
    await cluster.remove()
  }
}
