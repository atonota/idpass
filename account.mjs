// Sign-in methods of the current account. The view never sees tokens.

const SIGN_IN_CATEGORIES = new Set(['basic-authentication', 'passwordless'])

// Talks to the Keycloak 26 Account REST API with the user's own access token.
export class KeycloakAccount {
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
    if (!response.ok) throw new Error('Hesap hizmeti isteği tamamlamadı')
    return method === 'GET' ? response.json() : null
  }

  // Only methods that can sign the person in alone. Second factors such as OTP do not count.
  async methods() {
    const [credentials, links] = await Promise.all([
      this.#request('GET', '/credentials'),
      this.#request('GET', '/linked-accounts'),
    ])
    const methods = []
    for (const credential of Array.isArray(credentials) ? credentials : []) {
      if (SIGN_IN_CATEGORIES.has(credential?.category) && typeof credential.type === 'string' &&
          Array.isArray(credential.userCredentialMetadatas) && credential.userCredentialMetadatas.length > 0) {
        methods.push(Object.freeze({id: credential.type, kind: 'credential', label: String(credential.displayName ?? credential.type)}))
      }
    }
    for (const link of Array.isArray(links) ? links : []) {
      if (link?.connected === true && typeof link.providerAlias === 'string' && link.providerAlias &&
          typeof link.linkInfo?.userId === 'string' && link.linkInfo.userId) {
        methods.push(Object.freeze({id: link.providerAlias, kind: 'link', label: String(link.displayName ?? link.providerAlias)}))
      }
    }
    return methods
  }

  // Removes only the Keycloak link. The account at the external provider stays.
  unlink(providerAlias) {
    return this.#request('DELETE', '/linked-accounts/' + encodeURIComponent(providerAlias))
  }
}

// Headless view for the "sign-in methods" screen. It protects the last sign-in path.
export class SignInMethods {
  #auth
  #account
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', methods: Object.freeze([])})
  #pending = null

  constructor(auth, account) {
    this.#auth = auth
    this.#account = account
    auth.subscribe(state => {
      if (!state.authenticated && this.#state.status !== 'idle') this.#publish('idle', [])
    })
  }

  get state() { return this.#state }

  subscribe(listener) {
    this.#listeners.add(listener)
    listener(this.#state)
    return () => this.#listeners.delete(listener)
  }

  #publish(status, methods = this.#state.methods) {
    this.#state = Object.freeze({status, methods: Object.freeze([...methods])})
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
    const methods = await this.#account.methods()
    if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    return {ticket, methods}
  }

  load() {
    return this.#exclusive(async () => {
      this.#publish('loading')
      try {
        const {ticket, methods} = await this.#fresh()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', methods)
        return this.#state
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  unlink(providerAlias) {
    return this.#exclusive(async () => {
      this.#publish('unlinking')
      try {
        // Count again on the server right before removal. A cached list may be stale.
        const {ticket, methods} = await this.#fresh()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        const target = methods.find(method => method.kind === 'link' && method.id === providerAlias)
        if (!target) {
          this.#publish('ready', methods)
          throw new Error('Bağlantı bulunamadı')
        }
        if (methods.filter(method => method !== target).length === 0) {
          this.#publish('needsSecondMethod', methods)
          throw Object.assign(new Error('Son giriş yolu kaldırılamaz'), {code: 'LAST_SIGN_IN_METHOD'})
        }
        await this.#account.unlink(providerAlias)
        const after = await this.#account.methods()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', after)
        return this.#state
      } catch (error) {
        if (!['ready', 'needsSecondMethod'].includes(this.#state.status)) this.#fail()
        throw error
      }
    })
  }

  #fail() {
    if (this.#auth.state.authenticated) this.#publish('error')
    else this.#publish('idle', [])
  }
}
