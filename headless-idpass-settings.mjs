import {accountOrigin} from './account-origin.mjs'
import {CHANGE_KEY, PASSKEY_ACTION, PASSKEY_ID, PASSKEY_TYPE, REAUTH_WINDOW, REMOVAL_KEY, SIGN_IN_TYPES, hidden, inner} from './headless-idpass-state.mjs'

// Idpass: account settings, authenticators and passkeys.
export class IdpassSettings {
  // Opens Keycloak's account screen. Without a live sign-in the user is sent to Keycloak login first.
  account() {
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    if (inner(this).pending) {
      if (inner(this).pending.action === 'account') return inner(this).pending.promise
      return Promise.reject(new Error('Başka işlem sürüyor'))
    }
    const promise = this.start().then(async () => {
      if (inner(this).closed) return this.state
      if (!this.state.authenticated) {
        if (inner(this).pending?.promise === promise) inner(this).pending = undefined
        return this.login()
      }
      const ticket = this.ticket()
      let target
      try { target = await hidden.accountUrl.call(this) } catch { throw new Error('Hesap ekranı açılamadı') }
      if (inner(this).closed || !this.isCurrent(ticket)) throw new Error('Oturum değişti')
      try { await hidden.go.call(this, target) } catch { throw new Error('Hesap ekranı açılamadı') }
      return this.state
    }).finally(() => {
      if (inner(this).pending?.promise === promise) inner(this).pending = undefined
    })
    inner(this).pending = {action: 'account', promise}
    return promise
  }
  // Opens Keycloak's own page for a new set of recovery codes (application initiated action).
  // Keycloak shows the codes once, stores only hashes and deletes the old set when the new one is saved.
  // The codes never reach this client or its view state.
  recoveryCodes() {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    return hidden.run.call(this, 'recoveryCodes', () =>
      inner(this).client.login({...hidden.baseOptions.call(this), action: 'CONFIGURE_RECOVERY_AUTHN_CODES'}))
  }
  // Seconds until a new verification email may be requested. Undefined when no verification is pending.
  verificationWait() {
    if (this.state.status !== 'unverified') return undefined
    return Math.max(0, Math.ceil((inner(this).verificationUntil - Date.now()) / 1000))
  }

  // Opens Keycloak's verify-email action. Keycloak sends the link only to the account's address.
  resendVerification() {
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    if (inner(this).pending?.action === 'verifyEmail') return inner(this).pending.promise
    const wait = this.verificationWait()
    if (wait === undefined) return Promise.reject(new Error('Doğrulama beklenmiyor'))
    if (wait > 0) {
      return Promise.reject(Object.assign(new Error('Yeniden göndermek için bekleyin'), {retryAfter: wait}))
    }
    inner(this).verificationUntil = Date.now() + inner(this).verificationCooldown * 1000
    return hidden.run.call(this, 'verifyEmail', () => inner(this).client.login({...hidden.baseOptions.call(this), action: 'VERIFY_EMAIL'}))
      .catch(error => {
        inner(this).verificationUntil = 0
        throw error
      })
  }

  // Keycloak asks for the password again, then mails a link to the new address.
  // The old address stays valid until that link is opened. The app never takes the address itself.
  changeEmail() {
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    const before = inner(this).identity
    if (!this.state.authenticated || !before) return Promise.reject(new Error('Giriş gerekli'))
    let failed = false
    return hidden.run.call(this, 'changeEmail', async () => {
      try {
        await inner(this).client.login({...hidden.baseOptions.call(this), action: 'UPDATE_EMAIL', prompt: 'login'})
      } catch {
        failed = true
      }
      const after = hidden.verified.call(this)
      if (failed || !after || after.issuer !== before.issuer || after.subject !== before.subject) {
        failed = true
        throw new Error('E-posta değiştirilemedi')
      }
    }).catch(error => {
      if (failed && !inner(this).closed && this.state.status === 'error') {
        const after = hidden.verified.call(this)
        if (after && after.issuer === before.issuer && after.subject === before.subject) hidden.settle.call(this, 'guest')
        else {
          try { inner(this).client.clearToken?.() } catch {}
          hidden.publish.call(this, 'guest')
        }
      }
      throw failed ? new Error('E-posta değiştirilemedi') : error
    })
  }

  // The address Keycloak last confirmed for this account. A pending new address is never shown here.
  get email() {
    if (!this.state.authenticated) return null
    return inner(this).email
  }

  // Step 1 of a device change. Keycloak shows its own authenticator setup page (CONFIGURE_TOTP).
  // The old link stays until Keycloak accepts a code from the new device.
  changeAuthenticator(credentialId) {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    if (typeof credentialId !== 'string' || !/^[A-Za-z0-9-]{1,64}$/.test(credentialId)) {
      return Promise.reject(new TypeError('Geçersiz doğrulayıcı'))
    }
    if (!inner(this).storage) return Promise.reject(new Error('Saklama alanı bulunamadı'))
    return hidden.run.call(this, 'changeAuthenticator', async () => {
      await inner(this).client.updateToken(-1)
      const identity = hidden.verified.call(this)
      if (!identity) throw new Error('Giriş gerekli')
      if (!(await hidden.authenticators.call(this)).includes(credentialId)) throw new Error('Doğrulayıcı bulunamadı')
      if (inner(this).closed) return
      inner(this).storage.setItem(CHANGE_KEY, JSON.stringify({...identity, credentialId}))
      inner(this).action = null
      try {
        await inner(this).client.login({...hidden.baseOptions.call(this), action: 'CONFIGURE_TOTP'})
      } catch (error) {
        hidden.dropChange.call(this)
        throw error
      }
    })
  }

  // Step 2, after the redirect back. Removes the old link only after Keycloak saved the new device.
  // Resolves to 'replaced', 'kept' (old link stays usable) or 'none' (no change was started).
  async completeAuthenticatorChange() {
    await this.start()
    const change = hidden.readChange.call(this)
    if (!change) return 'none'
    const identity = this.state.authenticated ? inner(this).identity : null
    const done = inner(this).action?.action === 'CONFIGURE_TOTP' && inner(this).action.status === 'success'
    if (!done || !identity || identity.issuer !== change.issuer || identity.subject !== change.subject) {
      hidden.dropChange.call(this)
      return 'kept'
    }
    const ticket = this.ticket()
    let result = 'kept'
    await hidden.run.call(this, 'completeAuthenticatorChange', async () => {
      await inner(this).client.updateToken(-1)
      const ids = await hidden.authenticators.call(this)
      const others = ids.some(id => id !== change.credentialId)
      if (others && ids.includes(change.credentialId)) {
        if (typeof change.credentialId !== 'string' || !change.credentialId || ['.', '..'].includes(change.credentialId)) throw new Error('Geçersiz cihaz')
        const verified = hidden.verified.call(this)
        if (!this.isCurrent(ticket) || verified?.issuer !== identity.issuer || verified.subject !== identity.subject) throw new Error('Oturum değişti')
        await hidden.otpAccount.call(this, 'DELETE', '/' + encodeURIComponent(change.credentialId))
      }
      if (others) result = 'replaced'
      hidden.dropChange.call(this)
      inner(this).action = null

    })
    return result
  }

  // Step 1 of removing a lost passkey. Keycloak asks the user to sign in again (prompt=login, max_age=0).
  // Nothing is deleted before that new sign-in. The last sign-in method is never offered for removal.
  removePasskey(credentialId) {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    if (typeof credentialId !== 'string' || !PASSKEY_ID.test(credentialId)) {
      return Promise.reject(new TypeError('Geçersiz geçiş anahtarı'))
    }
    if (!inner(this).storage) return Promise.reject(new Error('Saklama alanı bulunamadı'))
    let refused = null
    const actor = inner(this).identity
    return hidden.run.call(this, 'removePasskey', async () => {
      await inner(this).client.updateToken(-1)
      const identity = hidden.verified.call(this)
      if (!identity) throw new Error('Giriş gerekli')
      try {
        hidden.checkRemoval.call(this, await hidden.credentials.call(this), credentialId)
      } catch (error) {
        // A refused removal keeps the session open. Only the reason reaches the caller.
        refused = error
        return
      }
      if (inner(this).closed) return
      const latest = hidden.verified.call(this)
      if (!actor || latest?.subject !== actor.subject || latest.issuer !== actor.issuer) throw new Error('Oturum değişti')
      const since = Math.floor(Date.now() / 1000)
      inner(this).storage.setItem(REMOVAL_KEY, JSON.stringify({...identity, credentialId, since, client: inner(this).client.clientId, prior: inner(this).client.tokenParsed?.auth_time}))
      try {
        await inner(this).client.login({...hidden.baseOptions.call(this), prompt: 'login', maxAge: 0})
      } catch (error) {
        hidden.dropRemoval.call(this)
        throw error
      }
    }).then(state => {
      if (refused) throw new Error(refused.message)
      return state
    })
  }

  // Recheck the account before opening Keycloak's own confirmation. After its
  // redirect, verify the new list once. Never infer deletion from a redirect.
  async completePasskeyRemoval({confirm} = {}) {
    await this.start()
    const removal = hidden.readRemoval.call(this)
    if (!removal) return 'none'
    hidden.dropRemoval.call(this)
    const identity = this.state.authenticated ? inner(this).identity : null
    const fresh = () => {
      const authTime = inner(this).client.tokenParsed?.auth_time
      const now = Date.now() / 1000
      return removal.client === inner(this).client.clientId && now - removal.since <= REAUTH_WINDOW &&
        Number.isFinite(removal.prior) && authTime > removal.prior && Number.isFinite(authTime) && authTime <= now && authTime >= removal.since && now - authTime <= REAUTH_WINDOW
    }
    if (!identity || identity.issuer !== removal.issuer || identity.subject !== removal.subject || !fresh()) return 'kept'
    if (!PASSKEY_ID.test(removal.credentialId)) return 'kept'
    const ticket = this.ticket()
    let result = 'kept'
    if (removal.awaitingProvider === true) {
      await hidden.run.call(this, 'completePasskeyRemoval', async () => {
        const after = await hidden.credentials.call(this)
        if (this.isCurrent(ticket) && fresh() && after.some(c => SIGN_IN_TYPES.has(c.type)) &&
            !after.some(c => c.id === removal.credentialId)) result = 'removed'
      })
      return result
    }
    if (typeof confirm !== 'function' ||
        await confirm(Object.freeze({subject: identity.subject, credentialId: removal.credentialId})) !== true ||
        !this.isCurrent(ticket) || !fresh()) return 'kept'
    await hidden.run.call(this, 'completePasskeyRemoval', async () => {
      const before = await hidden.credentials.call(this)
      if (!before.some(credential => credential.id === removal.credentialId)) {
        result = 'removed'
        return
      }
      try {
        hidden.checkRemoval.call(this, before, removal.credentialId)
      } catch (error) {
        if (error.message === 'Son giriş yolu silinemez') { result = 'last'; return }
        throw error
      }
      if (!fresh()) return
      const verified = hidden.verified.call(this)
      if (!this.isCurrent(ticket) || verified?.issuer !== identity.issuer || verified.subject !== identity.subject) throw new Error('Oturum değişti')
      inner(this).storage.setItem(REMOVAL_KEY, JSON.stringify({...removal, awaitingProvider: true}))
      try {
        await inner(this).client.login({...hidden.baseOptions.call(this), action: 'delete_credential:' + removal.credentialId})
        result = 'pending'
      } catch (error) {
        hidden.dropRemoval.call(this)
        throw error
      }
    })
    return result
  }

  // Opens Keycloak's recovery code page (application initiated action CONFIGURE_RECOVERY_AUTHN_CODES).
  // prompt=login makes Keycloak ask for a fresh authentication first. Keycloak replaces the
  // previous code group only when the member saves the new one. Cancelling keeps the old group.
  // The codes stay on Keycloak's page and never reach this client or its view state.
  regenerateRecoveryCodes() {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    inner(this).action = null
    return hidden.run.call(this, 'regenerateRecoveryCodes', () =>
      inner(this).client.login({...hidden.baseOptions.call(this), action: 'CONFIGURE_RECOVERY_AUTHN_CODES', prompt: 'login'}))
  }

  // Opens Keycloak's own authenticator app setup page (application initiated action CONFIGURE_TOTP).
  // Keycloak saves the method only after the first valid code. Closing or cancelling adds nothing.
  // The secret and the codes stay in Keycloak and never reach this client or its view state.
  configureAuthenticator() {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    inner(this).action = null
    return hidden.run.call(this, 'configureAuthenticator', () =>
      inner(this).client.login({...hidden.baseOptions.call(this), action: 'CONFIGURE_TOTP'}))
  }

  // Sends the signed-in user to Keycloak's UPDATE_PASSWORD action. Keycloak asks for the current
  // password again when the sign-in is old, stores the new one and returns. The app never sees either.
  changePassword() {
    if (inner(this).signedOut || inner(this).reauth || !this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    inner(this).passwordChange = null
    return hidden.run.call(this, 'changePassword', () => inner(this).client.login({...hidden.baseOptions.call(this), action: 'UPDATE_PASSWORD'}))
  }
  // Keycloak registers the passkey for the signed-in account. The app never sees key material.
  addPasskey() {
    if (!this.state.authenticated || inner(this).reauth || inner(this).signedOut) return Promise.reject(new Error('Giriş gerekli'))
    return hidden.run.call(this, 'addPasskey', async () => {
      inner(this).passkeyResult = null
      await inner(this).client.login({...hidden.baseOptions.call(this), action: PASSKEY_ACTION})
    }).then(() => {
      if (inner(this).passkeyResult === 'error') throw new Error('Geçiş anahtarı eklenemedi')
      return inner(this).passkeyResult
    })
  }
  // Keycloak runs the registration for the signed-in account. The app never sees key material.
  registerPasskey() {
    if (!this.state.authenticated || inner(this).reauth || inner(this).signedOut) return Promise.reject(new Error('Giriş gerekli'))
    return hidden.run.call(this, 'registerPasskey', async () => {
      inner(this).actionStatus = null
      await inner(this).client.login({...hidden.baseOptions.call(this), action: PASSKEY_ACTION})
    }).then(async () => {
      await hidden.finishPasskey.call(this)
      return inner(this).passkey
    })
  }

  // The account's passkeys as Keycloak lists them: identifier, device label and creation time only.
  async listPasskeys() {
    if (!this.state.authenticated) throw new Error('Giriş gerekli')
    const ticket = this.ticket()
    await inner(this).client.updateToken?.(30)
    if (!this.isCurrent(ticket)) throw new Error('Oturum değişti')
    const body = await hidden.otpAccount.call(this, 'GET', '?type=' + PASSKEY_TYPE + '&user-credentials=true')
    if (!this.isCurrent(ticket)) throw new Error('Oturum değişti')
    const keys = []
    for (const group of Array.isArray(body) ? body : []) {
      if (group?.type !== PASSKEY_TYPE) continue
      for (const meta of Array.isArray(group.userCredentialMetadatas) ? group.userCredentialMetadatas : []) {
        const credential = meta?.credential
        const id = typeof credential?.id === 'string' && PASSKEY_ID.test(credential.id) ? credential.id : ''
        const label = typeof credential?.userLabel === 'string' ? credential.userLabel.trim().slice(0, 100) : ''
        if (!id || !label) continue
        keys.push(Object.freeze({id, label, created: Number.isFinite(credential.createdDate) ? credential.createdDate : 0}))
      }
    }
    return Object.freeze(keys.sort((a, b) => a.created - b.created))
  }

  refresh() { return hidden.renew.call(this, 'refresh', 30) }
  // While the state is "unverified", asks Keycloak for a new token and reads email_verified from it.
  // The local token is never trusted. Only the server's answer ends the waiting screen.
  checkEmail() {
    if (inner(this).state.status !== 'unverified' && inner(this).pending?.action !== 'checkEmail') {
      return Promise.reject(new Error('E-posta doğrulaması beklenmiyor'))
    }
    return hidden.renew.call(this, 'checkEmail', -1)
  }
  // Call before every protected action. The forced refresh lets Keycloak check and reset its idle limit.
  authorize() {
    if (!inner(this).reauth && !inner(this).staleAuth && (!inner(this).client.authenticated || this.state.status === 'unverified' || this.state.status === 'rejected')) return Promise.reject(new Error('Giriş gerekli'))
    return hidden.renew.call(this, 'authorize', -1).then(state => {
      if (!state.authenticated || !this.state.authenticated) {
        throw new Error(inner(this).staleAuth ? 'Yeniden giriş gerekli' : 'Giriş gerekli')
      }
      return this.state
    })
  }

  // Re-verifies the session at Keycloak after a session-store outage. Never trusts local tokens.
  recheckSession() {
    if (arguments.length > 0) return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    return this.authorize()
  }
}

export class IdpassSettingsSteps {
  go(target) {
    const navigate = inner(this).navigate
    if (!navigate) throw new Error('Yönlendirici bulunamadı')
    return navigate(target)
  }

  // Keycloak's own account console for this realm. Its back link returns to the registered client.
  async accountUrl() {
    const client = inner(this).client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.clientId !== 'string' || !client.clientId) throw new Error('Geçersiz hesap adresi')
    const expected = new URL(base + '/realms/' + encodeURIComponent(client.realm) + '/account')
    const raw = typeof client.createAccountUrl === 'function'
      ? await client.createAccountUrl({redirectUri: inner(this).returnTo})
      : expected.href + '?referrer=' + encodeURIComponent(client.clientId) +
        '&referrer_uri=' + encodeURIComponent(inner(this).returnTo)
    if (typeof raw !== 'string') throw new Error('Geçersiz hesap adresi')
    const url = new URL(raw)
    if (url.username || url.password || url.hash || url.origin !== expected.origin ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))) ||
        url.pathname.replace(/\/+$/, '') !== expected.pathname ||
        url.searchParams.get('referrer') !== client.clientId ||
        url.searchParams.get('referrer_uri') !== inner(this).returnTo) {
      throw new Error('Geçersiz hesap adresi')
    }
    return url.href
  }

  // Keycloak Account REST API with the current access token. The token never leaves this call.
  async otpAccount(method, path = '') {
    const client = inner(this).client
    if (!inner(this).fetch) throw new Error('İstek işlevi bulunamadı')
    const base = accountOrigin(client)
    if (!base || typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    const url = base + '/realms/' + encodeURIComponent(client.realm) + '/account/credentials' + path
    const response = await inner(this).fetch(url, {method, redirect: 'error', credentials: 'omit', headers: {Authorization: 'Bearer ' + client.token, Accept: 'application/json'}})
    if (!response?.ok) throw new Error('Hesap hizmeti yanıt vermedi')
    return method === 'GET' ? response.json() : undefined
  }

  // Ids of the authenticator app (OTP) links Keycloak holds for this user.
  async authenticators() {
    const list = await hidden.otpAccount.call(this, 'GET', '?type=otp')
    if (!Array.isArray(list)) throw new Error('Hesap hizmeti yanıt vermedi')
    return list.filter(item => item?.type === 'otp')
      .flatMap(item => Array.isArray(item.userCredentialMetadatas) ? item.userCredentialMetadatas : [])
      .map(meta => meta?.credential?.id).filter(id => typeof id === 'string' && id !== '')
  }

  readChange() {
    try {
      const value = JSON.parse(inner(this).storage?.getItem(CHANGE_KEY) ?? 'null')
      return value && typeof value.credentialId === 'string' ? value : null
    } catch { return null }
  }

  dropChange() { try { inner(this).storage?.removeItem(CHANGE_KEY) } catch {} }

  // Credentials Keycloak holds for this user, as {id, type, removable}. Secrets are not part of the response.
  async credentials() {
    const list = await hidden.otpAccount.call(this, 'GET')
    if (!Array.isArray(list)) throw new Error('Hesap hizmeti yanıt vermedi')
    return list.flatMap(item => {
      if (!item || typeof item.type !== 'string') return []
      const metas = Array.isArray(item.userCredentialMetadatas) ? item.userCredentialMetadatas : []
      return metas.map(meta => meta?.credential)
        .filter(credential => credential && typeof credential.id === 'string' && credential.id !== '')
        .map(credential => ({id: credential.id, type: credential.type ?? item.type, removable: item.removeable !== false}))
    })
  }

  checkRemoval(credentials, credentialId) {
    const target = credentials.find(credential => credential.id === credentialId)
    if (!target || target.type !== 'webauthn-passwordless') throw new Error('Geçiş anahtarı bulunamadı')
    if (!target.removable) throw new Error('Geçiş anahtarı silinemez')
    if (!credentials.some(credential => credential.id !== credentialId && SIGN_IN_TYPES.has(credential.type))) {
      throw new Error('Son giriş yolu silinemez')
    }
  }

  readRemoval() {
    try {
      const value = JSON.parse(inner(this).storage?.getItem(REMOVAL_KEY) ?? 'null')
      return value && typeof value.credentialId === 'string' && Number.isFinite(value.since) ? value : null
    } catch { return null }
  }

  dropRemoval() { try { inner(this).storage?.removeItem(REMOVAL_KEY) } catch {} }

  // Reads the action result once. A success without a listed, labelled key counts as an error.
  async finishPasskey() {
    const status = inner(this).actionStatus
    inner(this).actionStatus = null
    if (!status || inner(this).closed) return
    if (status === 'cancelled') return hidden.setPasskey.call(this, {status: 'cancelled'})
    if (status !== 'success' || !this.state.authenticated) return hidden.setPasskey.call(this, {status: 'error'})
    try {
      const newest = (await this.listPasskeys()).at(-1)
      hidden.setPasskey.call(this, newest ? {status: 'registered', label: newest.label} : {status: 'error'})
    } catch {
      hidden.setPasskey.call(this, {status: 'error'})
    }
  }

  setPasskey(result) { if (!inner(this).closed) inner(this).passkey = Object.freeze(result) }
}
