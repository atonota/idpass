import {createHash, randomBytes} from 'node:crypto'
import {Idpass} from './headless.mjs'
import {ReadyServers} from './servers.mjs'
import {FORBIDDEN_LOGIN_KEYS, MAX_REDIRECTS, base64url, decodePayload, passwordForm, trustedAddress} from './upgrade-node.mjs'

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

