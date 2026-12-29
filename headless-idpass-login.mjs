import {DomainLogin} from './domain-login.mjs'
import {RedirectUnavailable, RetryWait} from './headless-errors.mjs'
import {hidden, inner, timedOutClients} from './headless-idpass-state.mjs'
import {hasCredentialField, parseOrganizationKey} from './headless-policy.mjs'
import {isCancelled} from './headless-profile-rules.mjs'
import {isPlainObject} from './headless-theme.mjs'
import {LoginLimit} from './login-limit.mjs'

// Idpass: sign-in, provider choice, registration and password reset.
export class IdpassLogin {
  login(...args) {
    hidden.dropRemoval.call(this)
    const refused = hidden.refuseCredentials.call(this, args, {allowOrganization: true})
    if (refused) return refused
    let requestedOrganization
    if (args[0]?.organization !== undefined) {
      try {
        requestedOrganization = parseOrganizationKey(args[0].organization)
      } catch (error) {
        return Promise.reject(error)
      }
    }
    if (!inner(this).closed && hidden.waiting.call(this)) {
      const retryAfter = Math.max(1, Math.ceil((this.state.retryAt - inner(this).clock.now()) / 1000))
      return Promise.reject(Object.assign(new Error('Yeniden denemeden önce bekleyin'), {retryAfter}))
    }
    const missing = hidden.redirect.call(this, 'login')
    if (missing) return missing
    const over = hidden.takeLoginQuota.call(this)
    if (over) return over
    let started, timedOut
    const promise = hidden.run.call(this, 'login', async () => {
      inner(this).expectedProvider = undefined
      inner(this).brokeredProvider = undefined
      inner(this).expectedOrganization = requestedOrganization
      hidden.rememberProvider.call(this)
      hidden.remember.call(this, args[0]?.returnPath)
      const options = hidden.entryOptions.call(this, {kind: 'login', organization: requestedOrganization})
      await hidden.onReadyServer.call(this, async () => {
        if (inner(this).extension) return hidden.openExtension.call(this, 'login', options)
        if (inner(this).desktop) return hidden.openDesktop.call(this, 'login', options)
        if (inner(this).app) return hidden.openMobile.call(this, 'login', options)
        started = hidden.markLoginStart.call(this)
        await hidden.limitLogin.call(this, () => inner(this).client.login(options), () => { timedOut = inner(this).clock.now() })
      })
      if (inner(this).client.authenticated) {
        inner(this).reauth = false
        inner(this).staleAuth = false
      }
    }, state => {
      if (state.authenticated) hidden.resume.call(this)
    })
    // A repeated call joins the running sign-in and gets the same promise. It is measured once.
    if (inner(this).measuredLogin?.run === promise) return inner(this).measuredLogin.result
    const result = promise.then(state => {
      hidden.timeLogin.call(this, started, state.authenticated ? 'success' : 'failure')
      return state
    }, reason => {
      if (!inner(this).closed && started !== undefined) hidden.remember.call(this)
      hidden.timeLogin.call(this, started, timedOut === undefined ? 'failure' : 'timeout', timedOut)
      throw reason
    })
    inner(this).measuredLogin = {run: promise, result}
    return result
  }

  // Keycloak shows its own account chooser. Only a newly issued token counts as a new choice.
  // A cancelled or failed choice keeps the old session, but the call reports no selection.
  switchAccount() {
    let selected = false
    return hidden.run.call(this, 'switchAccount', async () => {
      const client = inner(this).client
      const token = client.token, parsed = client.tokenParsed
      const previousExpected = inner(this).expectedProvider, previousBrokered = inner(this).brokeredProvider
      inner(this).expectedProvider = undefined
      inner(this).brokeredProvider = undefined
      try {
        await hidden.onReadyServer.call(this, () => client.login({...hidden.baseOptions.call(this), prompt: 'select_account'}))
      } catch {
        inner(this).expectedProvider = previousExpected
        inner(this).brokeredProvider = previousBrokered
        return
      }
      selected = client.authenticated === true && (client.token !== token || client.tokenParsed !== parsed)
      if (selected) inner(this).reauth = false
      else {
        inner(this).expectedProvider = previousExpected
        inner(this).brokeredProvider = previousBrokered
      }
    }).then(state => {
      if (!selected || !state.authenticated) throw new Error('Hesap seçilmedi')
      inner(this).signedOut = false
      return state
    })
  }

  async identityProviders() {
    const visible = await hidden.offeredProviders.call(this)
    return Object.freeze([...visible].map(([alias, label]) => Object.freeze({label, action: 'idp:' + alias})))
  }

  // Suggests the sign-in option whose verified domain equals the domain of the typed address.
  // The suggestion is only a hint. It starts nothing, stores nothing and proves no identity.
  // The organization still comes only from the verified token after Keycloak's sign-in.
  async loginSuggestion(email) {
    const records = await hidden.providerRecords.call(this)
    const visible = await hidden.offeredProviders.call(this, records)
    const alias = new DomainLogin(records, visible).providerFor(email)
    if (alias === null) return null
    return Object.freeze({label: visible.get(alias), action: 'idp:' + alias})
  }

  // Sends the browser to Keycloak, which hands off to the chosen provider. No credentials pass through here.
  async loginWith(target, ...extra) {
    if (inner(this).closed) throw new Error('İstemci kapalı')
    if (extra.length > 1 || hasCredentialField(target) || hasCredentialField(extra[0])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    let requestedOrganization
    if (extra[0] !== undefined) {
      if (!isPlainObject(extra[0]) || Object.keys(extra[0]).some(key => key !== 'organization')) {
        throw new TypeError('Doğrudan parola girişi kapalı')
      }
      if (extra[0].organization !== undefined) {
        requestedOrganization = parseOrganizationKey(extra[0].organization)
      }
    }
    if (typeof target === 'string' && target.startsWith('idp:')) {
      const alias = target.slice(4)
      const visible = await hidden.visibleProviders.call(this)
      if (!alias || !visible.has(alias)) throw new Error('Sağlayıcı kullanılamıyor')
      hidden.admitProvider.call(this, alias)
      return hidden.run.call(this, 'login', async () => {
        inner(this).brokeredProvider = alias
        inner(this).expectedProvider = alias
        inner(this).expectedOrganization = requestedOrganization
        hidden.rememberProvider.call(this, alias)
        await hidden.onReadyServer.call(this, () => hidden.providerLogin.call(this, alias, requestedOrganization))
        if (inner(this).client.authenticated) {
          inner(this).reauth = false
          inner(this).staleAuth = false
        }
      })
    }
    if (typeof target === 'string' && inner(this).providers.has(target)) {
      if (requestedOrganization !== undefined) {
        const allowed = inner(this).organizations.get(target)
        if (allowed && !allowed.has(requestedOrganization)) throw new Error('Geçersiz kuruluş')
      }
      if (inner(this).identityProviders && !(await hidden.availableProvider.call(this, target))) {
        throw new Error('Sağlayıcı kullanılamıyor')
      }
      hidden.admitProvider.call(this, target)
      return hidden.run.call(this, 'login', async () => {
        inner(this).expectedProvider = target
        inner(this).expectedOrganization = requestedOrganization
        hidden.rememberProvider.call(this, target)
        inner(this).brokeredProvider = undefined
        await hidden.onReadyServer.call(this, () => hidden.providerLogin.call(this, target, requestedOrganization))
        if (inner(this).client.authenticated) {
          inner(this).reauth = false
          inner(this).staleAuth = false
        }
      })
    }
    if (inner(this).identityProviders) throw new Error('Sağlayıcı kullanılamıyor')
    throw new Error('Sağlayıcı izinli değil')
  }

  // The organization picks its provider from the fixed record. The answer must come back from that provider.
  loginToOrganization(organization) {
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    const alias = inner(this).enterprises.providerFor(organization)
    if (alias === undefined) return Promise.reject(new Error('Kuruluş kayıtlı değil'))
    return this.loginWith(alias).then(state => {
      // A live session of another organization may answer. #settle drops its token and reports "rejected".
      if (state.status === 'rejected') throw new Error('Kurumsal giriş doğrulanamadı')
      if (state.authenticated && inner(this).identity?.organization !== organization) {
        inner(this).identity = null
        hidden.dropToken.call(this)
        hidden.publish.call(this, 'rejected')
        throw new Error('Kurumsal giriş doğrulanamadı')
      }
      return state
    })
  }

  register(...args) {
    const refused = hidden.refuseCredentials.call(this, args)
    if (refused) return refused
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    if (!inner(this).registrationAllowed) return Promise.reject(new Error('Kayıt kapalı'))
    if (!inner(this).registration) {
      if (!inner(this).app && !inner(this).navigate && typeof inner(this).client?.login !== 'function') {
        return Promise.reject(new RedirectUnavailable())
      }
      return Promise.reject(new Error('Kayıt kapalı'))
    }
    const missing = hidden.redirect.call(this, 'register')
    if (missing) return missing
    return hidden.run.call(this, 'register', () => {
      hidden.remember.call(this, args[0]?.returnPath)
      return hidden.onReadyServer.call(this, () => inner(this).extension ? hidden.openExtension.call(this, 'register') : inner(this).desktop ? hidden.openDesktop.call(this, 'register') : inner(this).app ? hidden.openMobile.call(this, 'register') : inner(this).client.register(hidden.entryOptions.call(this, {kind: 'register'})))
    }, state => {
      if (state.authenticated) hidden.resume.call(this)
    })
  }
  resetPassword() {
    if (!inner(this).resetPassword) return Promise.reject(new Error('Parola sıfırlama kapalı'))
    const missing = hidden.redirect.call(this, 'resetPassword')
    if (missing) return missing
    return hidden.run.call(this, 'resetPassword', () => hidden.onReadyServer.call(this, async () => {
      const options = hidden.baseOptions.call(this)
      if (typeof inner(this).client.resetPassword === 'function') {
        if (!inner(this).messageLimit.take('resetPassword')) return
        await inner(this).client.resetPassword(options)
        return
      }
      const target = hidden.forgotCredentialsUrl.call(this, await inner(this).client.createLoginUrl(options))
      if (inner(this).closed) return
      const navigate = inner(this).navigate ?? (typeof globalThis.location?.assign === 'function'
        ? url => globalThis.location.assign(url)
        : undefined)
      if (!navigate) throw new Error('Yönlendirici bulunamadı')
      // Over the limit no new recovery message may start. The reply stays the same neutral guest state.
      if (!inner(this).messageLimit.take('resetPassword')) return
      await navigate(target)
    }))
  }
}

export class IdpassLoginSteps {
  loginStartKey() { return 'idpass:login-started:' + hidden.providerKey.call(this) }

  // Counts a new sign-in start for this application. A repeated call joins the running
  // sign-in and is not counted again. Over the limit Keycloak is not called and the
  // client gets the wait in the state and in the rejection.
  takeLoginQuota() {
    if (!inner(this).loginQuota || inner(this).closed || inner(this).pending?.action === 'login') return undefined
    const {authServerUrl, realm, clientId} = inner(this).client
    const result = inner(this).loginQuota.take(LoginLimit.keyFor({authServerUrl, realm, clientId}))
    if (result.allowed) return undefined
    if (!inner(this).pending) hidden.throttle.call(this, result.retryAfter)
    const error = new Error('Yeniden denemeden önce bekleyin')
    error.retryAfter = result.retryAfter
    return Promise.reject(error)
  }

  // The start time survives the redirect to Keycloak. Only a number is stored, never account data.
  markLoginStart() {
    const now = inner(this).clock.now()
    if (inner(this).timings || inner(this).loginTimeout !== undefined) {
      try { inner(this).storage?.setItem(hidden.loginStartKey.call(this), String(now)) } catch {}
    }
    return now
  }

  takeLoginStart() {
    try {
      const value = inner(this).storage?.getItem(hidden.loginStartKey.call(this))
      if (value === null || value === undefined) return undefined
      inner(this).storage.removeItem(hidden.loginStartKey.call(this))
      const started = Number(value)
      return Number.isFinite(started) && started <= inner(this).clock.now() ? started : undefined
    } catch { return undefined }
  }

  limitLogin(call, onTimeout) {
    if (inner(this).loginTimeout === undefined) return call()
    let timer
    const limit = new Promise((_, reject) => {
      timer = inner(this).clock.setTimeout(() => {
        if (inner(this).loginLimit?.timer === timer) inner(this).loginLimit = undefined
        timedOutClients.add(inner(this).client)
        onTimeout()
        reject({error: 'temporarily_unavailable'})
      }, inner(this).loginTimeout)
      inner(this).loginLimit = {timer, stop: () => reject(new Error('İstemci kapalı'))}
    })
    let work
    try { work = Promise.resolve(call()) } catch (reason) { work = Promise.reject(reason) }
    const discardLate = () => {
      if (!timedOutClients.has(inner(this).client)) return
      hidden.dropToken.call(this)
      timedOutClients.delete(inner(this).client)
    }
    work.then(discardLate, discardLate)
    return Promise.race([work, limit]).finally(() => {
      inner(this).clock.clearTimeout(timer)
      if (inner(this).loginLimit?.timer === timer) inner(this).loginLimit = undefined
    })
  }

  // Sign-in finished on this page, for example in a popup or a test adapter.
  // A timeout is measured at the moment the app gave up, not when a late answer arrives.
  timeLogin(started, outcome, ended = inner(this).clock.now()) {
    if (started === undefined) return
    hidden.takeLoginStart.call(this)
    if (!inner(this).timings) return
    inner(this).timings.record(outcome, Math.max(0, ended - started))
  }

  // The app reads the realm's identity providers outside the Keycloak adapter, for example from its own server.
  // Only enabled providers shown on the login page become options. Other fields never reach the view.
  async providerRecords() {
    if (inner(this).closed) throw new Error('İstemci kapalı')
    const list = inner(this).identityProviders ? await inner(this).identityProviders() : []
    return Array.isArray(list) ? list : []
  }

  async visibleProviders(records) {
    const list = records ?? await hidden.providerRecords.call(this)
    const visible = new Map()
    // A provider closed or hidden in any entry stays closed, even if another entry says open.
    const closed = new Set()
    for (const item of list) {
      const alias = item?.alias
      if (typeof alias !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(alias)) continue
      if (item.enabled !== true || item.hideOnLogin === true) { closed.add(alias); continue }
      if (visible.has(alias)) continue
      const name = typeof item.displayName === 'string' ? item.displayName.trim() : ''
      visible.set(alias, name || alias)
    }
    for (const alias of closed) visible.delete(alias)
    return visible
  }

  async availableProvider(alias) {
    if (!inner(this).enterprises.has(alias)) return (await hidden.visibleProviders.call(this)).has(alias)
    let found = false
    for (const item of await hidden.providerRecords.call(this)) {
      if (item?.alias !== alias) continue
      if (item.enabled !== true) return false
      found = true
    }
    return found
  }

  // A paused provider leaves the list until its pause ends. The healthy ones stay.
  async offeredProviders(records) {
    const visible = await hidden.visibleProviders.call(this, records)
    if (inner(this).outages) for (const alias of [...visible.keys()]) if (inner(this).outages.status(alias) === 'paused') visible.delete(alias)
    return visible
  }

  // No request goes to a paused provider. Only this provider is refused. The others stay open.
  admitProvider(alias) {
    if (inner(this).outages && !inner(this).outages.allows(alias)) throw new Error('Sağlayıcı geçici olarak durduruldu')
  }

  // Measures the answer of one provider. A cancel or a rate limit is not an outage.
  async providerLogin(alias, organization) {
    const options = {...hidden.entryOptions.call(this, {kind: 'login', organization, provider: alias}), idpHint: alias}
    try {
      await inner(this).client.login(options)
    } catch (reason) {
      if (inner(this).outages && !isCancelled(reason) && RetryWait.read(reason, inner(this).clock.now()) === undefined) inner(this).outages.record(alias, false)
      throw reason
    }
    if (inner(this).outages && inner(this).client.authenticated) inner(this).outages.record(alias, true)
  }

  // The provider saved before the redirect, if the return is recent. Only its name is read.
  savedProviderAlias() {
    if (!inner(this).storage) return undefined
    try {
      const {alias, at} = JSON.parse(inner(this).storage.getItem(hidden.providerKey.call(this)) ?? 'null') ?? {}
      if (typeof alias !== 'string' || !Number.isFinite(at) || at > Date.now() || Date.now() - at > 600000) return undefined
      return alias
    } catch {
      return undefined
    }
  }
}
