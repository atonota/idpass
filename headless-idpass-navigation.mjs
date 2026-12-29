import {RedirectUnavailable, RetryWait, SessionStoreUnavailable, SessionVerification} from './headless-errors.mjs'
import {IS_STALE_AUTH, REOPEN_PAGE, RETURN_TTL, RUN_FLOW, START_EXT, hidden, inner, owners, reconnectingClients, timedOutClients} from './headless-idpass-state.mjs'
import {isCancelled} from './headless-profile-rules.mjs'
import {isPlainObject} from './headless-theme.mjs'

// Idpass: in-app paths, redirects, mobile and desktop entry, and the action runner.
export class IdpassNavigation {
  // The OS delivered a link to this app. Accept it only on this app's own link and for the pending sign-in.
  async acceptReturn(link) {
    if (inner(this).closed) throw new Error('İstemci kapalı')
    const wrong = () => { throw new Error('Yanlış uygulama dönüşü') }
    if (!inner(this).app || !inner(this).appState || typeof link !== 'string') wrong()
    let url
    try { url = new URL(link) } catch { wrong() }
    if (url.username || url.password || url.origin + url.pathname !== inner(this).app.link) wrong()
    const params = new URLSearchParams(url.hash ? url.hash.slice(1) : url.search.slice(1))
    if (params.get('state') !== inner(this).appState || params.has('code') === params.has('error')) wrong()
    inner(this).appState = undefined
    await inner(this).app.resume(url.href)
  }

  [START_EXT](kind, initiator) {
    if (kind === 'register' && !inner(this).registration) return Promise.reject(new Error('Kayıt kapalı'))
    const missing = hidden.redirect.call(this, kind)
    if (missing) return missing
    return hidden.run.call(this, kind, async () => {
      await hidden.openExtension.call(this, kind)
      if (kind === 'login' && inner(this).client.authenticated) inner(this).reauth = false
    }, undefined, initiator)
  }

  // Ends a waiting desktop sign-in. Its listener closes and the state returns to guest.
  cancelLogin() { inner(this).desktop?.cancel() }

  get [IS_STALE_AUTH]() { return inner(this).staleAuth }

  [REOPEN_PAGE](returnPath) {
    if (inner(this).lastProvider && inner(this).providers.has(inner(this).lastProvider)) {
      hidden.remember.call(this, returnPath)
      return this.loginWith(inner(this).lastProvider)
    }
    return this.login(returnPath === undefined ? undefined : {returnPath})
  }
}

export class IdpassNavigationSteps {
  // Only a same-origin absolute path is in-app. "//host", "\\host" and full addresses are not.
  inApp(path) {
    if (typeof path !== 'string' || !/^\/(?![/\\])/.test(path) || /[\\\u0000-\u001f\u007f]/.test(path)) return null
    const base = new URL(inner(this).returnTo)
    const url = new URL(path, base)
    if (url.origin !== base.origin || url.username || url.password) return null
    return url.pathname
  }

  startPath() { return new URL(inner(this).returnTo).pathname }

  returnKey() { return 'idpass:return:' + hidden.providerKey.call(this) }

  // The screen the user asked for travels with this login, never in the redirect address.
  remember(path) {
    const storage = inner(this).storage
    if (!storage) return
    try {
      if (path === undefined) { storage.removeItem(hidden.returnKey.call(this)); return }
      const screen = hidden.inApp.call(this, path)
      const target = screen !== null && inner(this).screens.has(screen) ? screen : hidden.startPath.call(this)
      const transaction = globalThis.crypto?.randomUUID?.() ?? String(Math.random()).slice(2)
      storage.setItem(hidden.returnKey.call(this), JSON.stringify({transaction, target, expires: Date.now() + RETURN_TTL}))
    } catch {}
  }

  // Single use: the record is removed on the first return, whatever the outcome.
  resume() {
    const storage = inner(this).storage
    if (!storage) return
    let record
    try {
      record = JSON.parse(storage.getItem(hidden.returnKey.call(this)) ?? 'null')
      storage.removeItem(hidden.returnKey.call(this))
    } catch { return }
    if (!record || typeof record !== 'object' || typeof record.transaction !== 'string' || !record.transaction) return
    if (!inner(this).state.authenticated || inner(this).closed) return
    const screen = Number.isFinite(record.expires) && record.expires > Date.now() ? hidden.inApp.call(this, record.target) : null
    const target = screen !== null && inner(this).screens.has(screen) ? screen : hidden.startPath.call(this)
    hidden.open.call(this, target)
  }

  open(path) {
    if (inner(this).route) { inner(this).route(path); return }
    const location = inner(this).location ?? globalThis.location
    if (typeof location?.replace !== 'function') return
    const url = new URL(path, inner(this).returnTo)
    if (location.href !== url.href) location.replace(url.href)
  }

  mobileLoginUrl(loginUrl) {
    const fail = () => { throw new Error('Geçersiz giriş adresi') }
    if (typeof loginUrl !== 'string') fail()
    const url = new URL(loginUrl)
    const params = url.searchParams
    if (url.username || url.password || url.hash ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))) ||
        !/\/realms\/[^/]+\/protocol\/openid-connect\/(auth|registrations)\/?$/.test(url.pathname) ||
        params.get('redirect_uri') !== inner(this).app.link || params.get('response_type') !== 'code' ||
        params.get('code_challenge_method') !== 'S256' || !params.get('code_challenge') || !params.get('state')) fail()
    return url
  }

  // Opens Keycloak in the system browser, never in an embedded view that could read the password.
  async openMobile(kind, options = hidden.entryOptions.call(this, {kind})) {
    if (typeof inner(this).client.createLoginUrl !== 'function') throw new Error('Mobil giriş desteklenmiyor')
    const url = hidden.mobileLoginUrl.call(this, await (kind === 'register' && typeof inner(this).client.createRegisterUrl === 'function'
      ? inner(this).client.createRegisterUrl(options)
      : inner(this).client.createLoginUrl(kind === 'register' ? {...options, action: 'register'} : options)))
    if (inner(this).closed) return
    inner(this).appState = url.searchParams.get('state')
    try {
      await inner(this).app.openBrowser(url.href)
    } catch (error) {
      inner(this).appState = undefined
      throw error
    }
  }

  run(action, call, after, initiator) {
    if (action !== 'logout' && reconnectingClients.has(inner(this).client)) {
      return Promise.reject(new Error('Oturum denetimi sürüyor. Sayfayı yenileyin.'))
    }
    if (timedOutClients.has(inner(this).client)) return Promise.reject(new Error('Önceki giriş henüz bitmedi'))
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    if (inner(this).pending) {
      const sameVerify = inner(this).unknownSession !== null &&
        (action === 'authorize' || action === 'refresh') &&
        (inner(this).pending.action === 'authorize' || inner(this).pending.action === 'refresh')
      if ((inner(this).pending.action === action && inner(this).pending.initiator === initiator) || sameVerify) {
        return inner(this).pending.promise
      }
      if (action !== 'logout') return Promise.reject(new Error('Başka işlem sürüyor'))
    }
    const promise = this.start().then(async () => {
      if (inner(this).closed) return this.state
      if (inner(this).pending?.promise !== promise) throw new Error('Oturum değişti')
      // These actions keep the current sign-in. Only a changed session moves the state.
      const renewal = action === 'refresh' || action === 'authorize' || action === 'addPasskey' || action === 'registerPasskey' ||
        action === 'completePasskeyRemoval' || action === 'completeAuthenticatorChange' || action === 'checkEmail'
      const generation = inner(this).session
      if (!renewal) {
        if (action !== 'logout') inner(this).cancelled = false
        hidden.publish.call(this, action)
      }
      if (inner(this).closed) return this.state
      try {
        await call()
        if (inner(this).pending?.promise !== promise) {
          if (inner(this).signedOut && !inner(this).closed && owners.get(inner(this).client) === this) {
            try { inner(this).client.clearToken?.() } catch {}
          }
          throw new Error('Oturum değişti')
        }
        if (renewal && inner(this).signedOut) throw new Error('Oturum kapatıldı')
        if (renewal ? generation === inner(this).session : this.state.status === action) {
          if (action === 'logout' || action === 'logoutAll') hidden.publish.call(this, 'guest')
          else {
            try {
              hidden.settle.call(this, 'guest')
            } finally {
              if (action === 'login') inner(this).expectedOrganization = undefined
            }
            if (action === 'login' && this.state.authenticated) inner(this).signedOut = false
          }
        } else if (action === 'login') {
          inner(this).expectedOrganization = undefined
        }
        return this.state
      } catch (reason) {
        if (inner(this).pending?.promise !== promise || inner(this).closed) throw new Error('Oturum değişti')
        if (action === 'login') inner(this).expectedOrganization = undefined
        // The session ended while the request ran. A late answer from another node cannot restore it.
        if (renewal && inner(this).signedOut) {
          hidden.dropToken.call(this)
          throw new Error('Yeniden giriş gerekli')
        }
        // The waiting screen stays. The user can try again.
        if (action === 'checkEmail') throw new Error('E-posta durumu okunamadı')
        if (action === 'refresh' || action === 'authorize') {
          const expected = hidden.expectedOutageSession.call(this)
          if (SessionVerification.isTemporaryOutage(reason) &&
              inner(this).client.authenticated && expected && !inner(this).signedOut && !inner(this).reauth) {
            hidden.pauseForOutage.call(this, expected)
            throw new SessionStoreUnavailable()
          }
          inner(this).unknownSession = null
          hidden.end.call(this, 'session-expired')
          hidden.dropToken.call(this)
          throw new Error('Yeniden giriş gerekli')
        }
        if (action === 'registerPasskey') throw new Error('Geçiş anahtarı kaydedilemedi')
        if (action === 'addPasskey') throw new Error('Geçiş anahtarı eklenemedi')
        const wait = action === 'login' ? RetryWait.read(reason, inner(this).clock.now()) : undefined
        if (wait !== undefined) {
          hidden.throttle.call(this, wait)
          throw new Error('Yeniden denemeden önce bekleyin')
        }
        // Release the lock before publishing so a re-enabled login button can start a new attempt at once.
        inner(this).pending = undefined
        const cancelled = isCancelled(reason)
        if (cancelled && action === 'login') hidden.cancel.call(this)
        else hidden.fail.call(this, reason, cancelled ? 'cancelled' : 'error')
        throw new Error(cancelled ? (action === 'login' ? 'Giriş iptal edildi' : 'İşlem iptal edildi') : 'Kimlik işlemi tamamlanamadı')
      }
    }).then(state => {
      after?.(state)
      return this.state
    }).finally(() => {
      if (inner(this).pending?.promise === promise) inner(this).pending = undefined
    })
    inner(this).pending = {action, promise, initiator}
    return promise
  }

  baseOptions() {
    const options = inner(this).locale ? {redirectUri: inner(this).returnTo, locale:inner(this).locale} : {redirectUri: inner(this).returnTo}
    return inner(this).disclosure.empty ? options : {...options, scope: inner(this).disclosure.scope}
  }

  entryOptions({kind = 'login', organization, provider} = {}) {
    const options = hidden.baseOptions.call(this)
    if (kind === 'login') {
      const maxAge = hidden.policyMaxAge.call(this, {organization, provider})
      if (maxAge !== undefined) options.maxAge = maxAge
    }
    return inner(this).reauth ? {...options, prompt: 'login'} : options
  }

  // Turns keycloak-js's PKCE login URL into Keycloak 26's OIDC forgot-credentials endpoint.
  forgotCredentialsUrl(loginUrl) {
    if (typeof loginUrl !== 'string') throw new Error('Geçersiz parola sıfırlama adresi')
    const url = new URL(loginUrl)
    if (url.username || url.password || url.hash ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))) ||
        !/\/realms\/[^/]+\/protocol\/openid-connect\/auth\/?$/.test(url.pathname) ||
        url.searchParams.get('redirect_uri') !== inner(this).returnTo) {
      throw new Error('Geçersiz parola sıfırlama adresi')
    }
    url.pathname = url.pathname.replace(/\/auth\/?$/, '/forgot-credentials')
    // Keycloak picks the email language from kc_locale before the stored profile language.
    // ui_locales alone loses to an older profile choice, so the recovery email could arrive in another language.
    if (inner(this).locale) url.searchParams.set('kc_locale', inner(this).locale)
    return url.href
  }

  renew(action, minValidity) {
    if (inner(this).signedOut || inner(this).cancelled) return Promise.reject(new Error('Giriş gerekli'))
    // A failed refresh during an outage would end a session Keycloak still holds. Wait for the connection.
    if (['offline', 'reconnecting'].includes(inner(this).state.status)) return Promise.reject(new Error('Bağlantı bekleniyor'))
    if (inner(this).reauth || inner(this).staleAuth) return Promise.reject(new Error('Yeniden giriş gerekli'))
    const requiredValidity = inner(this).unknownSession !== null ? -1 : minValidity
    return hidden.run.call(this, action, () => hidden.callUpdateToken.call(this, requiredValidity, true))
  }

  // Fails before any state change when neither the adapter nor the host can redirect.
  redirect(method) {
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    if ((inner(this).app || inner(this).extension) && ['login', 'register'].includes(method)) return null
    if (typeof inner(this).client[method] === 'function') return null
    if (method === 'resetPassword' && inner(this).navigate && typeof inner(this).client.createLoginUrl === 'function') return null
    return Promise.reject(new RedirectUnavailable())
  }

  async openExtension(kind, customOptions) {
    const options = {...(customOptions ?? hidden.entryOptions.call(this, {kind})), redirectUri: inner(this).extension.returnTo}
    const build = kind === 'register'
      ? (typeof inner(this).client.createRegisterUrl === 'function'
          ? () => inner(this).client.createRegisterUrl(options)
          : typeof inner(this).client.createLoginUrl === 'function'
            ? () => inner(this).client.createLoginUrl({...options, action: 'register'})
            : null)
      : (typeof inner(this).client.createLoginUrl === 'function'
          ? () => inner(this).client.createLoginUrl(options)
          : null)
    if (!build) throw new Error('Tarayıcı eklentisi girişi desteklenmiyor')
    await inner(this).extension[RUN_FLOW](build)
  }

  // Keycloak alone checks the password. This library never takes credentials,
  // so a direct password request gets no session and never reaches the adapter.
  refuseCredentials(args, {allowOrganization = false} = {}) {
    const [first, ...rest] = args
    const allowedFirst = first === undefined ||
      (isPlainObject(first) && Object.keys(first).every(key =>
        key === 'returnPath' || (allowOrganization && key === 'organization')))
    if (allowedFirst && rest.every(arg => arg === undefined)) return null
    return Promise.reject(new Error('Doğrudan parola girişi kapalı'))
  }

  // Points the adapter at a ready Keycloak node for one entry request, then restores the configured address.
  // Tokens keep the realm's public issuer, so identity checks still use the configured address.
  async onReadyServer(call) {
    if (!inner(this).servers) return call()
    const client = inner(this).client
    const configured = client.authServerUrl
    const node = await inner(this).servers.pick()
    if (inner(this).closed || owners.get(client) !== this) throw new Error('Oturum değişti')
    const restore = () => {
      if (inner(this).restoreServer !== restore) return
      if (client.authServerUrl === node) client.authServerUrl = configured
      inner(this).restoreServer = undefined
    }
    inner(this).restoreServer = restore
    client.authServerUrl = node
    try {
      return await call()
    } finally {
      restore()
    }
  }

  // returnPath: the in-app screen to open after sign-in. Unlisted or outside paths open the start screen.
  openDesktop(kind, customOptions) {
    const create = kind === 'register' && typeof inner(this).client.createRegisterUrl === 'function'
      ? options => inner(this).client.createRegisterUrl(options)
      : options => inner(this).client.createLoginUrl(kind === 'register' ? {...options, action: 'register'} : options)
    if (typeof inner(this).client.createLoginUrl !== 'function') throw new Error('Masaüstü girişi desteklenmiyor')
    const base = customOptions ?? hidden.entryOptions.call(this, {kind})
    return inner(this).desktop.run(redirectUri => create({...base, redirectUri}))
  }
}
