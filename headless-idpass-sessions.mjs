import {SessionVerification, registeredAddress} from './headless-errors.mjs'
import {AuthState, CLEAR, HOOKS, hidden, inner, owners, reconnectingClients} from './headless-idpass-state.mjs'
import {decodeSessionEvent} from './headless-policy.mjs'
import {verifiedProfiles} from './headless-profile-rules.mjs'

// Idpass: tab messages, logout, server sessions and reconnect.
export class IdpassSessions {
  // Ends this device's Keycloak SSO session via a registered post-logout address and triggers registered back-channel logout notifications.
  logout(requested) {
    hidden.dropRemoval.call(this)
    const target = hidden.logoutTarget.call(this, requested)
    const active = inner(this).identity ?? inner(this).unknownSession
    if (!inner(this).closed && active) {
      inner(this).logoutSession = {issuer: active.issuer, subject: active.subject, sessionId: active.sessionId ?? inner(this).sessionId}
    }
    inner(this).unknownSession = null
    inner(this).signedOut = true
    inner(this).staleAuth = false
    inner(this).lastIdentity = null
    inner(this).lastOrganization = null
    inner(this).lastProvider = null
    if (!inner(this).closed && inner(this).pending?.action !== 'logout') hidden.publish.call(this, 'logout')
    return hidden.run.call(this, 'logout', async () => {
      inner(this).session++
      hidden.announce.call(this)
      try {
        await inner(this).client.logout({redirectUri: target})
      } finally {
        inner(this).logoutSession = null
        hidden.dropToken.call(this)
      }
    })
  }

  // Closes only the local session matching a verified shared-logout notification.
  receiveLogout({issuer, subject, sessionId} = {}) {
    if (inner(this).closed) return false
    const target = this.state.authenticated && inner(this).identity
      ? {issuer: inner(this).identity.issuer, subject: inner(this).identity.subject, sessionId: inner(this).sessionId}
      : (this.state.status === 'logout' ? inner(this).logoutSession : (inner(this).offline ?? inner(this).unknownSession))
    if (!target || typeof issuer !== 'string' || issuer !== target.issuer) return false
    const hasSubject = typeof subject === 'string' && subject !== ''
    const hasSession = typeof sessionId === 'string' && sessionId !== ''
    if ((subject !== undefined && subject !== null && !hasSubject) ||
        (sessionId !== undefined && sessionId !== null && !hasSession)) return false
    if (!hasSubject && !hasSession) return false
    if (hasSubject && subject !== target.subject) return false
    if (hasSession && sessionId !== target.sessionId) return false
    inner(this).logoutSession = null
    inner(this).unknownSession = null
    inner(this).signedOut = true
    if (inner(this).pending && inner(this).pending.action !== 'logout') inner(this).pending = undefined
    try { inner(this).client.clearToken?.() } catch {}
    if (!inner(this).closed && this.state.status !== 'logout' && this.state.status !== 'guest') {
      hidden.publish.call(this, 'guest')
    }
    return true
  }

  // Applies a session event from another client or tab. Returns false and changes nothing
  // when the event's version or content is not recognized.
  receive(event) {
    if (inner(this).closed) return false
    if (event && typeof event === 'object' && event.type === 'session-ended') return hidden.serverEnded.call(this, event)
    const decoded = decodeSessionEvent(event)
    if (!decoded) return false
    if (decoded.kind === 'ended') {
      inner(this).signedOut = true
      inner(this).lastIdentity = null
      try { inner(this).client.clearToken?.() } catch {}
      hidden.publish.call(this, 'guest')
    } else {
      hidden.end.call(this, 'session-expired')
    }
    return true
  }

  // Lists the signed-in person's devices and open sessions. Keycloak picks the person from the
  // bearer token, and the answer is dropped if the sign-in changed while it was loading.
  async sessions() {
    await this.authorize()
    const ticket = this.ticket(), identity = inner(this).identity
    if (ticket === undefined || !identity) throw new Error('Giriş gerekli')
    const devices = await inner(this).account.devices()
    if (!this.isCurrent(ticket) || inner(this).identity?.issuer !== identity.issuer ||
        inner(this).identity?.subject !== identity.subject) throw new Error('Oturum değişti')
    return devices
  }

  // Signed-in person's open sessions on all devices. Items carry no session ids or tokens.
  async openSessions() {
    const {ticket, identity} = await hidden.signedIn.call(this)
    const sessions = await inner(this).remote.list(identity)
    hidden.same.call(this, ticket, identity)
    return sessions
  }

  // Ends one session that openSessions() listed. Other sessions, including this one, stay open.
  async endSession(session) {
    const {ticket, identity} = await hidden.signedIn.call(this)
    const owner = inner(this).remote.owner(session)
    if (!owner) throw new Error('Oturum bulunamadı')
    if (owner.issuer !== identity.issuer || owner.subject !== identity.subject) {
      throw new Error('Oturum bu hesaba ait değil')
    }
    // Keycloak lists only the bearer's own sessions. That fresh list is the ownership proof.
    const live = await inner(this).remote.find(owner.id)
    hidden.same.call(this, ticket, identity)
    if (!live) throw new Error('Oturum bulunamadı')
    if (live.current) throw new Error('Bu cihazdan çıkmak için çıkışı kullanın')
    await inner(this).remote.end(owner.id)
    hidden.same.call(this, ticket, identity)
  }

  // Temporarily closes another person's account to new sign-ins.
  // The app asks its own question first. Keycloak then checks the signed-in admin's session and role.
  // A cancelled question or a refused request leaves the account as it was.
  async freezeAccount(subject, {confirm} = {}) {
    if (inner(this).closed) throw new Error('İstemci kapalı')
    if (typeof subject !== 'string' || !/^[A-Za-z0-9-]{1,64}$/.test(subject)) throw new TypeError('Geçersiz kullanıcı numarası')
    if (typeof confirm !== 'function') throw new TypeError('Onay işlevi gerekli')
    if (!this.state.authenticated || !inner(this).identity) throw new Error('Giriş gerekli')
    if (subject === inner(this).identity.subject) throw new Error('Kendi hesabınızı donduramazsınız')
    const ticket = this.ticket()
    const {issuer, subject: actor} = inner(this).identity
    const current = () => this.isCurrent(ticket) && inner(this).identity?.issuer === issuer && inner(this).identity?.subject === actor
    if (await confirm() !== true) return Object.freeze({subject, status: 'cancelled'})
    if (!current()) throw new Error('Oturum değişti')
    await this.authorize()
    if (!this.isCurrent(ticket)) throw new Error('Oturum değişti')
    await inner(this).users.disable(subject, current)
    return Object.freeze({subject, status: 'frozen'})
  }

  // Ends every Keycloak session of the signed-in person, then this device's session.
  // Keycloak takes the person from the access token, so other accounts stay signed in.
  logoutAll() {
    hidden.dropRemoval.call(this)
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    const actor = inner(this).identity
    const current = () => {
      const identity = hidden.verified.call(this)
      return !inner(this).closed && owners.get(inner(this).client) === this && inner(this).pending?.action === 'logoutAll' &&
        actor && identity && actor.issuer === identity.issuer && actor.subject === identity.subject
    }
    return hidden.run.call(this, 'logoutAll', async () => {
      if (!current()) throw new Error('Oturum değişti')
      await inner(this).client.updateToken(-1)
      if (!current()) throw new Error('Oturum değişti')
      await inner(this).sessions.endOthers()
      if (!current()) throw new Error('Oturum değişti')
      inner(this).signedOut = true
      inner(this).session++
      const token = inner(this).client.token
      try {
        await inner(this).client.logout({redirectUri: inner(this).returnTo})
      } finally {
        if (current() && token === inner(this).client.token) inner(this).client.clearToken?.()
      }
    })
  }

  // Opaque marker for the current sign-in. It changes when the session ends.
  ticket() { return this.state.authenticated ? inner(this).session : undefined }
  isCurrent(ticket) { return ticket !== undefined && this.ticket() === ticket }
  loadProfile() {
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    return inner(this).userProfile.load()
  }
  updateProfile(changes) {
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    return inner(this).userProfile.update(changes)
  }
  close() {
    if (inner(this).closed) return
    inner(this).restoreServer?.()
    hidden.stopWait.call(this)
    // A sign-in still waiting for Keycloak keeps no timer. Its promise ends as closed.
    const limit = inner(this).loginLimit
    inner(this).loginLimit = undefined
    if (limit) {
      inner(this).clock.clearTimeout(limit.timer)
      limit.stop()
    }
    inner(this).closed = true
    inner(this).detachReceiver?.()
    inner(this).detachReceiver = undefined
    inner(this).passkey = Object.freeze({status: 'idle'})
    inner(this).navigate = undefined
    inner(this).page?.removeEventListener('visibilitychange', inner(this).onVisible)
    inner(this).page = undefined
    hidden.clearReconnectTimer.call(this)
    inner(this).network?.removeEventListener('offline', inner(this).onNetwork)
    inner(this).network?.removeEventListener('online', inner(this).onNetwork)
    inner(this).network = undefined
    inner(this).offline = undefined
    if (inner(this).sessionStore && inner(this).onSessionStore) {
      for (const type of ['unavailable', 'down', 'ready', 'up']) {
        inner(this).sessionStore.removeEventListener?.(type, inner(this).onSessionStore)
      }
    }
    inner(this).sessionStore = undefined
    inner(this).onSessionStore = undefined
    inner(this).unknownSession = null
    inner(this).appState = undefined
    inner(this).expectedProvider = undefined
    inner(this).expectedOrganization = undefined
    inner(this).brokeredProvider = undefined
    inner(this).desktop?.cancel()
    inner(this).extension?.[CLEAR]({closed: true, abortActive: true})
    inner(this).identity = null
    inner(this).sessionId = null
    inner(this).logoutSession = null
    inner(this).lastIdentity = null
    inner(this).lastOrganization = null
    inner(this).lastProvider = null
    inner(this).staleAuth = false
    inner(this).userProfile.close()
    inner(this).shared = null
    inner(this).roles = null
    verifiedProfiles.delete(this)
    inner(this).state = AuthState.CLOSED
    const listeners = [...inner(this).listeners]
    inner(this).listeners.clear()
    inner(this).passwordChange = null
    inner(this).action = null
    // Release only this instance's callbacks. A later owner of the adapter keeps its own.
    for (const key of HOOKS) if (inner(this).client[key] === inner(this).hooks[key]) inner(this).client[key] = undefined
    if (owners.get(inner(this).client) === this) owners.delete(inner(this).client)
    inner(this).callbackFailed = false
    inner(this).errorCode = undefined
    const channel = inner(this).channel
    inner(this).channel = null
    if (channel) {
      channel.onmessage = null
      try { channel.close() } catch {}
    }
    inner(this).profile?.close()
    for (const {listener} of listeners) listener(inner(this).state)
  }
}

export class IdpassSessionsSteps {
  // One channel per application: the realm's issuer and this client's id name it.
  listen() {
    if (inner(this).closed || inner(this).channel || !inner(this).tabs) return
    const client = inner(this).client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.clientId !== 'string' || !client.clientId) return
    try {
      const channel = inner(this).tabs('idpass:' + base + '/realms/' + encodeURIComponent(client.realm) + '#' + client.clientId)
      channel.onmessage = event => hidden.heard.call(this, event?.data)
      channel.unref?.()
      inner(this).channel = channel
    } catch {}
  }

  // Another tab of this application signed out. Its Keycloak session is already gone.
  // Two organizations can share one device and one application. Each event names its organization,
  // and a tab acts only on events of its own organization. An event without one is not organization-bound.
  heard(data) {
    if (inner(this).closed || !data || typeof data !== 'object' || data.type !== 'idpass:state' || data.status !== 'guest') return
    const keys = Object.keys(data).length
    const scoped = Object.hasOwn(data, 'organization')
    if (keys !== (scoped ? 3 : 2)) return
    if (scoped && (typeof data.organization !== 'string' || data.organization === '')) return
    if ((scoped ? data.organization : null) !== inner(this).eventScope) return
    if (inner(this).pending?.action === 'logout') return
    inner(this).signedOut = true
    inner(this).identity = null
    inner(this).lastIdentity = null
    try { inner(this).client.clearToken?.() } catch {}
    if (this.state.status !== 'guest') hidden.publish.call(this, 'guest')
  }

  // Sends only the state and the organization. Tokens and identity never leave this tab.
  announce() {
    const message = {type: 'idpass:state', status: 'guest'}
    if (inner(this).eventScope !== null) message.organization = inner(this).eventScope
    try { inner(this).channel?.postMessage(message) } catch {}
  }

  // A requested address is used only when it exactly matches a registered one. Anything else goes home.
  logoutTarget(requested) {
    if (typeof requested !== 'string') return inner(this).returnTo
    try {
      const href = registeredAddress(requested)
      return inner(this).logoutTargets.includes(href) ? href : inner(this).returnTo
    } catch {
      return inner(this).returnTo
    }
  }

  // Applies a LogoutRelay event: {type: 'session-ended', issuer, subject, session}.
  // Keycloak sent it after a logout on any cluster node. Only the named session ends.
  // An event for another session, person or realm changes nothing and returns false.
  serverEnded(event) {
    const client = inner(this).client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm) return false
    if (event.issuer !== base + '/realms/' + encodeURIComponent(client.realm)) return false
    const text = value => typeof value === 'string' && value !== '' ? value : undefined
    const session = text(event.session), subject = text(event.subject)
    if (!session && !subject) return false
    // keycloak-js keeps the parsed tokens until clearToken, also after a token-only expiry.
    const tokens = [client.tokenParsed, client.idTokenParsed, client.refreshTokenParsed]
      .filter(token => token && typeof token === 'object' && token.iss === event.issuer)
    if (tokens.length === 0) return false
    const own = name => [...new Set(tokens.map(token => text(token[name])).filter(Boolean))]
    // Keycloak 26 names the session with sid. Older tokens carry session_state.
    const sids = own('sid').length ? own('sid') : own('session_state'), subs = own('sub')
    if (subs.length !== 1 || sids.length > 1) return false
    if (subject && subject !== subs[0]) return false
    if (session ? sids[0] !== session : !subject) return false
    if (inner(this).pending?.action === 'logout') return true
    inner(this).signedOut = true
    inner(this).reauth = true
    hidden.dropToken.call(this)
    inner(this).identity = null
    if (this.state.status !== 'guest' || this.state.reason !== 'signed-out') hidden.publish.call(this, 'guest', 'signed-out')
    return true
  }

  async signedIn() {
    if (inner(this).closed) throw new Error('İstemci kapalı')
    await this.start()
    await this.authorize()
    const ticket = this.ticket(), identity = inner(this).identity
    if (ticket === undefined || !identity) throw new Error('Giriş gerekli')
    return {ticket, identity}
  }

  same(ticket, identity) {
    if (!this.isCurrent(ticket) || inner(this).identity?.issuer !== identity.issuer ||
        inner(this).identity?.subject !== identity.subject) throw new Error('Oturum değişti')
  }

  // The connection dropped. The old sign-in stops counting at once: ticket() is empty
  // and protected work waits. The refresh token stays so the session can be checked again.
  disconnect() {
    if (inner(this).closed || inner(this).pending || inner(this).state.status === 'offline') return
    const state = inner(this).state
    const live = state.authenticated || state.status === 'unavailable' ||
      (state.status === 'expired' && state.reason === 'token-expired')
    if (!live && state.status !== 'guest') return
    const prior = inner(this).identity ?? inner(this).unknownSession
    inner(this).offline = {
      live,
      sessionId: inner(this).sessionId ?? inner(this).unknownSession?.sessionId ?? null,
      subject: prior?.subject,
      issuer: prior?.issuer,
    }
    hidden.publish.call(this, 'offline')
  }

  clearReconnectTimer() {
    if (inner(this).reconnectTimer === undefined) return
    inner(this).clock.clearTimeout(inner(this).reconnectTimer)
    inner(this).reconnectTimer = undefined
  }

  // The connection is back. Only Keycloak's answer to a forced refresh restores the session.
  // A session ended or revoked during the outage never comes back from the local token.
  async reconnect() {
    if (inner(this).closed || inner(this).state.status !== 'offline') return this.state
    const before = inner(this).offline
    if (!before?.live) {
      hidden.publish.call(this, 'guest')
      return this.state
    }
    if (before.ended) {
      hidden.dropToken.call(this)
      if (before.ended === 'signed-out') hidden.publish.call(this, 'guest', 'signed-out')
      else {
        inner(this).reauth = true
        hidden.publish.call(this, 'expired', 'session-expired')
      }
      return this.state
    }
    reconnectingClients.add(inner(this).client)
    hidden.publish.call(this, 'reconnecting')
    const generation = inner(this).session
    // keycloak-js can wait indefinitely for its session iframe after a network loss.
    // Keep logout polling enabled. If the session cannot be checked, require a fresh login.
    hidden.clearReconnectTimer.call(this)
    const timer = inner(this).clock.setTimeout(() => {
      if (inner(this).reconnectTimer !== timer) return
      hidden.clearReconnectTimer.call(this)
      if (inner(this).closed || generation !== inner(this).session) return
      hidden.end.call(this, 'session-expired')
      hidden.dropToken.call(this)
    }, 10000)
    inner(this).reconnectTimer = timer
    try {
      await hidden.callUpdateToken.call(this, -1)
    } catch (reason) {
      if (inner(this).closed || generation !== inner(this).session) return this.state
      if (SessionVerification.isTemporaryOutage(reason) && inner(this).client.authenticated &&
          before.issuer && before.subject && !inner(this).signedOut && !inner(this).reauth) {
        hidden.pauseForOutage.call(this, {issuer: before.issuer, subject: before.subject, sessionId: before.sessionId})
        return this.state
      }
      hidden.end.call(this, 'session-expired')
      hidden.dropToken.call(this)
      return this.state
    } finally {
      if (inner(this).reconnectTimer === timer) hidden.clearReconnectTimer.call(this)
      if (inner(this).closed || inner(this).signedOut || inner(this).reauth) hidden.dropToken.call(this)
      reconnectingClients.delete(inner(this).client)
    }
    if (inner(this).closed || generation !== inner(this).session) return this.state
    const identity = hidden.verified.call(this)
    if (identity && before.subject !== undefined &&
        (identity.subject !== before.subject || identity.issuer !== before.issuer)) {
      hidden.dropToken.call(this)
      hidden.publish.call(this, 'guest')
      return this.state
    }
    hidden.settle.call(this, 'guest')
    return this.state
  }
}
