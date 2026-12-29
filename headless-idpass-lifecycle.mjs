import {RetryWait, SessionStoreUnavailable, errorCode, isCancellation, logFailure, logSuccess} from './headless-errors.mjs'
import {AuthState, CALLBACK_PARAMS, CLEAR, hidden, initOnce, inner, owners} from './headless-idpass-state.mjs'
import {callbackStatus, verifiedProfiles} from './headless-profile-rules.mjs'

// Idpass: start, state publishing, session end and token refresh.
export class IdpassLifecycle {
  subscribe(listener) {
    if (inner(this).closed) throw new Error('İstemci kapalı')
    if (typeof listener !== 'function') throw new TypeError('Geçersiz abone')
    const subscription = {listener}
    inner(this).listeners.add(subscription)
    listener(inner(this).state)
    return () => inner(this).listeners.delete(subscription)
  }

  start() {
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    let callbackHref
    inner(this).init ??= Promise.resolve().then(() => {
      if (inner(this).closed) return false
      if (inner(this).storage && (inner(this).screens.size || inner(this).providers.size || inner(this).identityProviders)) {
        callbackHref = (inner(this).location ?? globalThis.location)?.href
      }
      return initOnce(inner(this).client, hidden.initOptions.call(this))
    }).then(async () => {
      if (inner(this).closed) return this.state
      hidden.scrubAddress.call(this)
      if (callbackHref) {
        try {
          await hidden.restoreProvider.call(this, callbackHref)
        } catch (error) {
          if (!inner(this).closed && owners.get(inner(this).client) === this) hidden.dropToken.call(this)
          throw error
        }
        if (inner(this).closed) return this.state
      }
      const started = hidden.takeLoginStart.call(this)
      const elapsed = started === undefined ? undefined : inner(this).clock.now() - started
      if (elapsed !== undefined && inner(this).loginTimeout !== undefined && elapsed >= inner(this).loginTimeout) {
        inner(this).timings?.record('timeout', elapsed)
        hidden.remember.call(this)
        hidden.dropToken.call(this)
        hidden.publish.call(this, 'error')
        return this.state
      }
      hidden.listen.call(this)
      hidden.settle.call(this, 'guest')
      if (inner(this).outages && inner(this).expectedProvider && this.state.authenticated && hidden.isLoginReturn.call(this, callbackHref)) {
        try { inner(this).outages.record(inner(this).expectedProvider, true) } catch {}
      }
      if (elapsed !== undefined) inner(this).timings?.record(this.state.authenticated ? 'success' : 'failure', elapsed)
      await hidden.finishPasskey.call(this)
      if (hidden.isLoginReturn.call(this, callbackHref)) hidden.resume.call(this)
      else if (inner(this).screens.size) hidden.remember.call(this)
      return this.state
    }, error => {
      if (inner(this).closed || owners.get(inner(this).client) !== this) return
      hidden.remember.call(this)
      hidden.takeLoginStart.call(this)
      // The broker answered with an OAuth error. Count it for the provider chosen before the redirect.
      if (inner(this).outages && callbackStatus(error) === 'error') {
        const alias = hidden.savedProviderAlias.call(this)
        if (alias) {
          try { inner(this).outages.record(alias, false) } catch {}
          hidden.rememberProvider.call(this)
        }
      }
      // Keycloak returned an OAuth error to the redirect address. The adapter is ready for a new login.
      if (inner(this).callbackFailed && !inner(this).closed) {
        hidden.scrubAddress.call(this)
        try { inner(this).client.clearToken?.() } catch {}
        hidden.expire.call(this)
        return this.state
      }
      const status = callbackStatus(error)
      if (!status || typeof inner(this).client.login !== 'function') throw error
      hidden.scrubAddress.call(this)
      if (status === 'cancelled') hidden.cancel.call(this)
      else hidden.fail.call(this, error, status)
    }).then(() => this.state).catch(reason => {
      if (inner(this).closed || owners.get(inner(this).client) !== this) return this.state
      hidden.scrubAddress.call(this)
      if (isCancellation(reason) && !inner(this).closed) {
        hidden.cancel.call(this)
        return this.state
      }
      hidden.fail.call(this, reason)
      throw new Error('Kimlik hizmeti başlatılamadı')
    })
    return inner(this).init.then(() => this.state)
  }
}

export class IdpassLifecycleSteps {
  settle(fallback) {
    if (inner(this).closed) return
    inner(this).logoutSession = null
    const pendingUnknown = inner(this).unknownSession
    inner(this).unknownSession = null
    const identity = hidden.verified.call(this)
    if (pendingUnknown && identity &&
        (identity.issuer !== pendingUnknown.issuer || identity.subject !== pendingUnknown.subject ||
          (pendingUnknown.sessionId !== null && pendingUnknown.sessionId !== inner(this).client.tokenParsed?.sid))) {
      inner(this).reauth = true
      inner(this).identity = null
      inner(this).sessionId = null
      inner(this).lastIdentity = null
      hidden.dropToken.call(this)
      hidden.publish.call(this, 'rejected')
      return
    }
    if (identity && !hidden.secondFactorMet.call(this, inner(this).client.tokenParsed)) {
      inner(this).reauth = true
      inner(this).identity = null
      inner(this).sessionId = null
      inner(this).lastIdentity = null
      try { inner(this).client.clearToken?.() } catch {}
      hidden.publish.call(this, 'rejected')
      return
    }
    if (identity && inner(this).client.tokenParsed.email_verified !== true && !inner(this).disclosure.emailOptional) {
      inner(this).lastIdentity = null
      hidden.publish.call(this, 'unverified')
      return
    }
    if (identity) {
      const tokenOrg = hidden.tokenOrganization.call(this, identity)
      const requiredMaxAge = inner(this).organizationPolicy.maxAgeFor(tokenOrg)
      if (requiredMaxAge !== undefined) {
        const claims = hidden.verificationClaims.call(this)
        const fresh = claims !== null &&
          inner(this).organizationPolicy.isFresh(claims, {organization: tokenOrg, nowSeconds: inner(this).now() / 1000})
        if (!fresh) {
          const activeSignIn = inner(this).pending?.action === 'login' || inner(this).pending?.action === 'switchAccount'
          inner(this).identity = null
          inner(this).sessionId = null
          inner(this).shared = null
          inner(this).roles = null
          verifiedProfiles.delete(this)
          hidden.dropToken.call(this)
          if (activeSignIn) {
            inner(this).reauth = true
            inner(this).staleAuth = false
            inner(this).lastIdentity = null
            hidden.publish.call(this, 'rejected')
          } else {
            inner(this).staleAuth = true
            inner(this).lastIdentity = identity
            inner(this).lastOrganization = tokenOrg
            inner(this).lastProvider = identity.provider ?? null
            hidden.publish.call(this, 'expired', 'session-expired')
          }
          return
        }
      }
      const sid = inner(this).client.tokenParsed.sid ?? inner(this).client.idTokenParsed?.sid ??
        (typeof inner(this).client.sessionId === 'string' && inner(this).client.sessionId !== '' ? inner(this).client.sessionId : null)
      if (inner(this).identity && (inner(this).identity.issuer !== identity.issuer || inner(this).identity.subject !== identity.subject ||
          (inner(this).sessionId !== null && sid !== null && inner(this).sessionId !== sid))) {
        hidden.publish.call(this, 'guest')
      }
      const previous = JSON.stringify([inner(this).identity, inner(this).shared, verifiedProfiles.get(this), inner(this).roles])
      inner(this).staleAuth = false
      inner(this).identity = identity
      inner(this).sessionId = sid ?? null
      inner(this).lastIdentity = identity
      inner(this).lastOrganization = tokenOrg
      inner(this).lastProvider = identity.provider ?? null
      inner(this).eventScope = identity.organization ?? null
      inner(this).lastRisk = inner(this).riskPolicy.riskOf(inner(this).client.tokenParsed, inner(this).client.idTokenParsed)
      inner(this).shared = hidden.captureDisclosure.call(this)
      inner(this).roles = inner(this).groupRoles?.resolve(inner(this).client.tokenParsed) ?? Object.freeze([])
      verifiedProfiles.set(this, hidden.extractProfileClaims.call(this))
      const changed = previous !== JSON.stringify([identity, inner(this).shared, verifiedProfiles.get(this), inner(this).roles])
      hidden.publish.call(this, 'authenticated', undefined, changed)
      return
    }
    const claimed = inner(this).client.authenticated
    inner(this).identity = null
    inner(this).sessionId = null
    if (fallback !== 'expired' || claimed) inner(this).lastIdentity = null
    inner(this).shared = null
    inner(this).roles = null
    verifiedProfiles.delete(this)
    if (claimed) hidden.dropToken.call(this)
    hidden.publish.call(this, claimed ? 'rejected' : fallback)
  }

  dropToken() {
    try { inner(this).client.clearToken?.() } catch {}
    if (inner(this).client.authenticated) {
      try { inner(this).client.authenticated = false } catch {}
    }
  }

  publish(status, extra, changed = false) {
    if (inner(this).closed) return
    if (status !== 'offline' && status !== 'reconnecting') inner(this).offline = undefined
    if (status !== 'unavailable' && status !== 'offline' && status !== 'reconnecting') inner(this).unknownSession = null
    if (status !== 'error') inner(this).errorCode = undefined
    if (status === 'authenticated' || status === 'guest' || status === 'logout') inner(this).verificationUntil = 0
    if (status !== 'throttled') hidden.stopWait.call(this)

    if (status !== 'authenticated') {
      inner(this).identity = null
      inner(this).sessionId = null
      inner(this).passkey = Object.freeze({status: 'idle'})
      inner(this).shared = null
      inner(this).roles = null
      verifiedProfiles.delete(this)
      inner(this).session++
      if (status !== 'login' && status !== 'register') {
        if (status === 'logout') inner(this).desktop?.cancel()
        inner(this).extension?.[CLEAR]({closed: false, abortActive: status === 'logout'})
      }
    }
    const reason = typeof extra === 'string' ? extra : undefined
    const state = {status, authenticated: status === 'authenticated', ...(reason ? {} : extra)}
    // relogin tells the client that only a new login continues. A token-only expiry can still refresh.
    if (reason) Object.assign(state, {reason, relogin: reason !== 'token-expired'})
    if (status === 'cancelled') state.options = hidden.options.call(this)
    const canonical = AuthState.values().find(item => item.status === status)
    const next = canonical && Object.keys(state).length === 2 ? canonical : Object.freeze(state)
    if (inner(this).state === next && !changed) return
    inner(this).state = next
    if (next.authenticated && !inner(this).loggedIn) logSuccess(inner(this).sessionLog, inner(this).client.tokenParsed)
    inner(this).loggedIn = next.authenticated
    for (const subscription of [...inner(this).listeners]) {
      if (inner(this).state !== next) break
      if (inner(this).listeners.has(subscription)) subscription.listener(next)
    }
  }

  // The ways in this client offers again after a cancel.
  options() {
    const options = ['login']
    if (inner(this).registration) options.push('register')
    if (inner(this).resetPassword) options.push('resetPassword')
    return Object.freeze(options)
  }

  // A cancel never signs in. Tokens from an older return are dropped.
  // Only a new login or register chosen by the person can continue.
  // Bind the next callback in this tab to the chosen provider. Keycloak validates OAuth state.
  providerKey() {
    const {authServerUrl, realm, clientId} = inner(this).client
    return 'idpass:provider:' + JSON.stringify([authServerUrl, realm, clientId, inner(this).returnTo])
  }

  rememberProvider(alias) {
    if (!inner(this).storage) return
    if (!alias) inner(this).storage.removeItem?.(hidden.providerKey.call(this))
    else inner(this).storage.setItem(hidden.providerKey.call(this), JSON.stringify({alias, at: Date.now()}))
  }

  isLoginReturn(href) {
    if (!href) return false
    const url = new URL(href), target = new URL(inner(this).returnTo)
    if (url.origin !== target.origin || url.pathname !== target.pathname) return false
    return [url.searchParams, new URLSearchParams(url.hash.slice(1))]
      .some(params => Boolean(params.get('state') && params.get('code')))
  }

  async restoreProvider(href) {
    if (!inner(this).storage) return
    const saved = inner(this).storage.getItem(hidden.providerKey.call(this))
    if (!saved) return
    if (!hidden.isLoginReturn.call(this, href)) return
    hidden.rememberProvider.call(this)
    const {alias, at} = JSON.parse(saved)
    if (!Number.isFinite(at) || at > Date.now() || Date.now() - at > 600000 ||
        typeof alias !== 'string' || !alias) throw new Error('Geçersiz giriş dönüşü')
    inner(this).expectedProvider = alias
    if (!inner(this).identityProviders && inner(this).providers.has(alias)) return
    if (!(await hidden.availableProvider.call(this, alias))) throw new Error('Sağlayıcı kullanılamıyor')
    inner(this).brokeredProvider = alias
  }

  cancel() {
    if (inner(this).closed || owners.get(inner(this).client) !== this) return
    hidden.remember.call(this)
    hidden.takeLoginStart.call(this)
    inner(this).cancelled = true
    inner(this).identity = null
    try { inner(this).client.clearToken?.() } catch {}
    hidden.publish.call(this, 'cancelled')
  }

  // With a shared session, Keycloak checks its own sign-in without showing a page (prompt=none).
  // Another app of the same realm then opens without asking for the password again.
  initOptions() {
    const options = {flow: 'standard', pkceMethod: 'S256', redirectUri: inner(this).returnTo}
    if (inner(this).desktop || inner(this).emailLink) options.responseMode = 'query'
    if (!inner(this).sharedSession) return options
    options.onLoad = 'check-sso'
    if (inner(this).silentCheck) options.silentCheckSsoRedirectUri = inner(this).silentCheck
    return options
  }

  stopWait() {
    if (inner(this).waitTimer === undefined) return
    inner(this).clock.clearTimeout(inner(this).waitTimer)
    inner(this).waitTimer = undefined
  }

  // Shows the wait in an accessible live region. When it ends, sign-in opens again.
  throttle(seconds) {
    const retryAt = inner(this).clock.now() + seconds * 1000
    hidden.publish.call(this, 'throttled', {retryAfter: seconds, retryAt, announce: 'polite',
      message: RetryWait.text(seconds, inner(this).locale)})
    inner(this).waitTimer = inner(this).clock.setTimeout(() => {
      inner(this).waitTimer = undefined
      if (this.state.status === 'throttled' && this.state.retryAt === retryAt) hidden.publish.call(this, 'guest')
    }, seconds * 1000)
  }

  waiting() {
    return this.state.status === 'throttled' && inner(this).clock.now() < this.state.retryAt
  }

  fail(reason, status = 'error') {
    if (status === 'error') logFailure(inner(this).errorLog, reason)
    inner(this).errorCode = errorCode(reason) ?? inner(this).errorCode
    hidden.publish.call(this, status)
  }

  // The login callback leaves one-time values in the address. Remove them from history,
  // but keep the application's own parameters. Only the registered return path is touched.
  scrubAddress() {
    try {
      const history = inner(this).history, href = inner(this).location?.href
      if (typeof history?.replaceState !== 'function' || typeof href !== 'string') return
      const url = new URL(href), target = new URL(inner(this).returnTo)
      if (url.origin !== target.origin || url.pathname !== target.pathname) return
      const strip = params => {
        let changed = false
        for (const key of CALLBACK_PARAMS) {
          if (params.has(key)) { params.delete(key); changed = true }
        }
        return changed
      }
      const query = strip(url.searchParams)
      const fragment = new URLSearchParams(url.hash.slice(1))
      const hash = strip(fragment)
      if (!query && !hash) return
      if (hash) url.hash = fragment.toString()
      history.replaceState(history.state, '', url.href.replace(/[?#]$/, '').replace('?#', '#'))
    } catch {}
  }

  // Turns a Keycloak session event into local state. Each end reaches subscribers once.
  // Reasons: 'token-expired' (refresh may renew), 'session-expired' (idle limit or failed refresh)
  // and 'signed-out' (Keycloak reported a logout for a live session).
  expire() { hidden.end.call(this, 'session-expired') }

  end(reason) {
    if (inner(this).closed) return
    const state = inner(this).state
    // Keycloak may report an end while the connection is down. It is applied when the connection returns.
    if (state.status === 'offline') {
      if (reason !== 'token-expired' && inner(this).offline) inner(this).offline.ended ??= reason
      return
    }
    // A local access-token expiry cannot decide a pending server-side session check.
    if ((state.status === 'unavailable' || state.status === 'reconnecting') && reason === 'token-expired') return
    if (reason === 'signed-out') {
      const live = state.authenticated || state.status === 'unverified' || state.status === 'unavailable' ||
        (state.status === 'expired' && state.reason === 'token-expired')
      if (live) hidden.publish.call(this, 'guest', reason)
      return
    }
    if (reason === 'session-expired') inner(this).reauth = true
    if (state.status === 'expired' && (state.reason === reason || state.reason === 'session-expired')) return
    hidden.publish.call(this, 'expired', reason)
  }

  expectedOutageSession() {
    if (inner(this).unknownSession) return inner(this).unknownSession
    if (inner(this).identity) {
      return {issuer: inner(this).identity.issuer, subject: inner(this).identity.subject, sessionId: inner(this).sessionId}
    }
    if (inner(this).lastIdentity) {
      return {issuer: inner(this).lastIdentity.issuer, subject: inner(this).lastIdentity.subject, sessionId: inner(this).sessionId}
    }
    return null
  }

  pauseForOutage(expected) {
    if (inner(this).closed || !expected?.issuer || !expected?.subject) return
    inner(this).unknownSession = Object.freeze({
      issuer: expected.issuer,
      subject: expected.subject,
      sessionId: expected.sessionId ?? null,
    })
    if (inner(this).state.status === 'unavailable') return
    hidden.publish.call(this, 'unavailable', {reason: 'temporarily-unavailable', relogin: false})
  }

  markStoreUnavailable() {
    inner(this).outageVersion++
    if (inner(this).closed || inner(this).signedOut || inner(this).reauth) return
    if (inner(this).state.status === 'offline' || inner(this).state.status === 'reconnecting') return
    const expected = (inner(this).state.authenticated ||
      (inner(this).state.status === 'expired' && inner(this).state.reason === 'token-expired') ||
      inner(this).state.status === 'unavailable')
      ? hidden.expectedOutageSession.call(this)
      : null
    if (!expected || !inner(this).client.authenticated) return
    hidden.pauseForOutage.call(this, expected)
  }

  recordRefresh(outcome) {
    // Metrics cannot change a login decision.
    try { inner(this).refreshRate?.record(outcome, inner(this).clock.now()) } catch {}
  }

  async callUpdateToken(minValidity, measure = false) {
    const version = inner(this).outageVersion
    let attempted = false
    inner(this).refreshingDepth++
    inner(this).refreshHookFired = false
    try {
      const result = await hidden.onReadyServer.call(this, () => {
        attempted = true
        return inner(this).client.updateToken(minValidity)
      })
      if (version !== inner(this).outageVersion || (inner(this).unknownSession && result !== true)) throw new SessionStoreUnavailable()
      if (result && typeof result === 'object' && (result.status === 'unknown' || result.verified === false)) {
        throw new SessionStoreUnavailable()
      }
      if (inner(this).refreshHookFired && !inner(this).closed) {
        inner(this).refreshHookFired = false
        throw new Error('invalid_grant')
      }
      if (measure && result === true) hidden.recordRefresh.call(this, 'success')
      return result
    } catch (error) {
      if (measure && attempted) hidden.recordRefresh.call(this, 'failure')
      throw error
    } finally {
      inner(this).refreshingDepth--
      inner(this).refreshHookFired = false
    }
  }
}
