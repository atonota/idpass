// Application consents of the current account. The view never sees tokens.
import {SensitiveActionGuard} from './headless.mjs'

// Talks to the Keycloak 26 Account REST API with the user's own access token.
export class KeycloakConsents {
  #client
  #fetch

  constructor(client, {fetch = globalThis.fetch} = {}) {
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch
  }

  #url(path) {
    const client = this.#client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm) throw new Error('Hesap hizmeti bulunamadı')
    const url = new URL(base)
    if (url.username || url.password || url.search || url.hash || client.realm === '.' || client.realm === '..' ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost','127.0.0.1'].includes(url.hostname)))) {
      throw new Error('Geçersiz hesap adresi')
    }
    return base + '/realms/' + encodeURIComponent(client.realm) + '/account' + path
  }

  async #request(method, path) {
    const token = this.#client.token
    if (typeof token !== 'string' || !token) throw new Error('Giriş gerekli')
    const response = await this.#fetch(this.#url(path), {
      method, redirect: 'error',
      headers: {Authorization: 'Bearer ' + token, Accept: 'application/json'},
      credentials: 'omit',
      cache: 'no-store',
    })
    if (method === 'DELETE' && response.status === 404) {
      throw Object.assign(new Error('Onay bulunamadı'), {code: 'CONSENT_NOT_FOUND'})
    }
    if (!response.ok) throw new Error('Hesap hizmeti isteği tamamlamadı')
    return method === 'GET' ? response.json() : null
  }

  // Only applications with a stored consent. Each entry is keyed by its client id.
  async list() {
    const applications = await this.#request('GET', '/applications')
    const consents = []
    for (const app of Array.isArray(applications) ? applications : []) {
      if (typeof app?.clientId !== 'string' || !app.clientId || !app.consent || typeof app.consent !== 'object') continue
      const scopes = (Array.isArray(app.consent.grantedScopes) ? app.consent.grantedScopes : [])
        .map(scope => scope?.name).filter(name => typeof name === 'string' && name)
      consents.push(Object.freeze({
        clientId: app.clientId,
        name: String(app.clientName || app.clientId),
        scopes: Object.freeze(scopes),
      }))
    }
    return consents
  }

  // Removes only this client's consent. Keycloak asks for consent again on the next sign-in there.
  // The application's own permissions and data stay with the application.
  revoke(clientId) {
    return this.#request('DELETE', '/applications/' + encodeURIComponent(clientId) + '/consent')
  }
}

// Headless view for the "connected applications" screen.
export class ConnectedApps {
  #auth
  #consents
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', apps: Object.freeze([])})
  #pending = null
  #guard = null
  #operation

  // With {verify: true} an old sign-in must prove itself again before a consent is revoked.
  constructor(auth, consents, {verify = false, operation = 'revoke-consent', policy, authorize} = {}) {
    this.#auth = auth
    this.#consents = consents
    this.#operation = operation
    if (verify === true || policy !== undefined || authorize !== undefined) {
      this.#guard = new SensitiveActionGuard(auth, {policy, authorize})
      this.#guard.levelFor(operation)
    }
    auth.subscribe(state => {
      if (state.status === 'reauthenticate') return
      if (!state.authenticated && this.#state.status !== 'idle') this.#publish('idle', [])
    })
  }

  get state() { return this.#state }

  subscribe(listener) {
    this.#listeners.add(listener)
    listener(this.#state)
    return () => this.#listeners.delete(listener)
  }

  #publish(status, apps = this.#state.apps) {
    this.#state = Object.freeze({status, apps: Object.freeze([...apps])})
    for (const listener of [...this.#listeners]) listener(this.#state)
  }

  #exclusive(task) {
    if (this.#pending) return Promise.reject(new Error('Başka işlem sürüyor'))
    const promise = task().finally(() => { this.#pending = null })
    this.#pending = promise
    return promise
  }

  async #fresh() {
    await this.#auth.authorize()
    const ticket = this.#auth.ticket()
    const apps = await this.#consents.list()
    if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    return {ticket, apps}
  }

  load() {
    return this.#exclusive(async () => {
      this.#publish('loading')
      try {
        const {ticket, apps} = await this.#fresh()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', apps)
        return this.#state
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  // Finds the consent by client id on the server, then revokes only that one.
  revoke(clientId) {
    if (arguments.length > 1) return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    return this.#exclusive(async () => {
      let verified
      if (this.#guard) {
        const before = this.#state
        this.#publish('verifying')
        try {
          verified = await this.#guard.verifySession(this.#operation)
          if (!this.#auth.isCurrent(verified.ticket)) throw new Error('Oturum değişti')
        } catch (error) {
          if ((error?.code === 'REAUTH_CANCELLED' || error?.code === 'FORBIDDEN') && this.#auth.state.authenticated) {
            this.#publish(before.status === 'ready' ? 'ready' : 'idle', before.status === 'ready' ? before.apps : [])
          } else {
            this.#fail()
          }
          throw error
        }
      }
      this.#publish('revoking')
      try {
        const {ticket, apps} = await this.#fresh()
        if (verified && verified.ticket !== ticket) throw new Error('Oturum değişti')
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        if (!apps.some(app => app.clientId === clientId)) {
          this.#publish('ready', apps)
          throw Object.assign(new Error('Onay bulunamadı'), {code: 'CONSENT_NOT_FOUND'})
        }
        await this.#consents.revoke(clientId)
        const after = await this.#consents.list()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', after)
        return this.#state
      } catch (error) {
        if (this.#state.status !== 'ready') this.#fail()
        throw error
      }
    })
  }

  #fail() {
    if (this.#auth.state.authenticated) this.#publish('error')
    else this.#publish('idle', [])
  }
}
