import {Idpass} from './headless.mjs'
import {ReadyServers} from './servers.mjs'
import {TrialBrowser} from './failover.mjs'
import {UpgradeNode, trustedAddress} from './upgrade-node.mjs'
import {HeadlessUpgradeClient} from './upgrade-client.mjs'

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
