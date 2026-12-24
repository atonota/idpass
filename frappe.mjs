import {Idpass, ThemeCatalog, ThemeConfig} from './headless.mjs'

// Keep Frappe cleanup separate from the identity provider and from boot data.
class FrappeSession extends Idpass {
  #endLocal

  constructor(client, options, onLocalLogout) {
    if (typeof onLocalLogout !== 'function') throw new TypeError('Yerel çıkış işlevi geçersiz')
    super(client, options)
    let active = false
    let ending = false
    const failed = () => {
      const entry = Object.freeze({code: 'local_logout_failed'})
      try { Promise.resolve(options.errorLog?.(entry)).catch(() => {}) } catch {}
    }
    this.#endLocal = () => {
      if (!active) return
      active = false
      // An application callback must not interrupt the provider's logout.
      try { Promise.resolve(onLocalLogout()).catch(failed) } catch { failed() }
    }
    this.subscribe(state => {
      if (state.authenticated) active = true
      if (state.status === 'guest' && (ending || state.reason === 'signed-out')) this.#endLocal()
      ending = state.status === 'logout' || state.status === 'logoutAll'
    })
  }

  receiveLogout(event) {
    const accepted = super.receiveLogout(event)
    if (accepted) this.#endLocal()
    return accepted
  }
}

// Treat boot as a display preference, never as proof of identity.
export function fromFrappe(client, boot, {returnTo, onLocalLogout, emailLink, errorLog, sessionLog, registration = true, resetPassword = true, navigate, logoutReceiver, tabs, fetch, storage, profile, loginHelp, organization, providers, organizations, organizationPolicies, verificationPolicy, riskPolicy, maxAge, now, clock}) {
  const locale = typeof boot?.lang === 'string' ? boot.lang.replace('_', '-') : undefined
  const options = {returnTo, emailLink, errorLog, sessionLog, registration, resetPassword, locale, navigate, logoutReceiver, tabs, fetch, storage, profile, loginHelp, organization, providers, organizations, organizationPolicies, verificationPolicy, riskPolicy, maxAge, now, clock}
  return onLocalLogout === undefined ? new Idpass(client, options) : new FrappeSession(client, options, onLocalLogout)
}

// Extracts Frappe's visual theme preference into a separate ThemeConfig without entering auth state.
export function themeFromFrappe(boot, themes = ThemeCatalog.DEFAULT) {
  const catalog = themes instanceof ThemeCatalog ? themes : new ThemeCatalog(themes)
  const raw = typeof boot?.desk_theme === 'string' ? boot.desk_theme.trim().toLowerCase() : ''
  const preferred = raw === 'dark' && catalog.has('dark')
    ? 'dark'
    : (catalog.has('light') ? 'light' : catalog.names()[0])
  return ThemeConfig.from(catalog.get(preferred))
}

// Return the page's own unsubscribe function. Never forward the provider error or a URL.
export function onFrappeError(auth, listener) {
  if (typeof listener !== 'function') throw new TypeError('Geçersiz hata dinleyicisi')
  return auth.subscribe(({status}) => {
    if (status !== 'error' && status !== 'offline' && status !== 'unavailable') return
    // A failed page handler must not interrupt the other listeners.
    try { Promise.resolve(listener(status === 'error' ? 'login_failed' : status)).catch(() => {}) } catch {}
  })
}
