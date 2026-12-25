// Admin panel controller for examples/admin-access.
// Uses Idpass, IdentityConfigGateway and IdentityConfigPanel. The management section opens only after
// both Idpass and the server's IdentityConfigManager accept the session's admin role and second factor.
import {Idpass, IdentityConfigGateway, IdentityConfigPanel} from '@atonota/idpass'

export const ADMIN_PATH = '/admin'
export const ADMIN_CONFIG_BASE = '/admin/identity-config'

export const MESSAGES = Object.freeze({
  guest: 'Yönetim panelini açmak için yönetici hesabınızla ve doğrulama koduyla giriş yapın.',
  rejected: 'Yönetim paneli yalnız ikinci doğrulama adımı tamamlandığında açılır.',
  forbidden: 'Bu işlem için doğrulanmış yönetici oturumu gerekli.',
  ready: 'Yönetim paneli hazır.',
  saved: 'Oturum boşta kalma süresi güncellendi.',
  failed: 'İşlem tamamlanamadı. Yeniden deneyin.',
})

function formatEntry(entry) {
  const details = entry.changes
    .map(item => `${item.setting}: ${item.previous} -> ${item.next}`)
    .join(', ')
  return `${entry.when} — ${entry.actor.subject} (${details})`
}

export function mountAdminPanel(provider, {
  url,
  realm,
  clientId,
  window = globalThis.window,
  storage = window.sessionStorage,
  fetch = window.fetch.bind(window),
  endpoint,
  returnTo,
  tabs,
} = {}) {
  const {document, history} = window
  const place = window.location
  const statusEl = document.getElementById('status')
  const signInButton = document.getElementById('sign-in')
  const panelEl = document.getElementById('panel')
  const timeoutInput = document.getElementById('idle-timeout')
  const saveButton = document.getElementById('save-timeout')
  const historyList = document.getElementById('history')

  const location = {
    get href() { return place.href },
    get pathname() { return place.pathname },
    replace(target) { history.replaceState(history.state, '', target) },
  }
  const adapter = typeof provider === 'function' ? new provider({url, realm, clientId}) : provider
  const auth = new Idpass(adapter, {
    returnTo: returnTo ?? (place.origin + ADMIN_PATH),
    location,
    storage,
    ...(tabs === undefined ? {} : {tabs}),
  })
  const gateway = new IdentityConfigGateway(adapter, {
    endpoint: endpoint ?? (place.origin + ADMIN_CONFIG_BASE),
    fetch,
  })
  const panel = new IdentityConfigPanel(auth, gateway)
  let notice = MESSAGES.guest

  function render() {
    const open = auth.state.authenticated === true && panel.state.status === 'ready'
    panelEl.hidden = !open
    signInButton.hidden = open
    statusEl.textContent = notice
    if (!open) {
      historyList.replaceChildren()
      return
    }
    historyList.replaceChildren(...panel.state.entries.map(entry => {
      const item = document.createElement('li')
      item.textContent = formatEntry(entry)
      return item
    }))
  }

  async function openVerifiedPanel() {
    if (!auth.state.authenticated) {
      notice = auth.state.status === 'rejected' ? MESSAGES.rejected : MESSAGES.guest
      render()
      return auth.state
    }
    try {
      await panel.load()
      notice = MESSAGES.ready
    } catch (error) {
      notice = error?.code === 'FORBIDDEN' ? MESSAGES.forbidden : MESSAGES.rejected
    }
    render()
    return panel.state
  }

  async function signIn() {
    try {
      await auth.login()
    } catch {
      notice = MESSAGES.rejected
      render()
      return auth.state
    }
    return openVerifiedPanel()
  }

  async function saveIdleTimeout(seconds = Number(timeoutInput.value)) {
    try {
      const entry = await panel.updateRealm({ssoSessionIdleTimeout: seconds})
      notice = MESSAGES.saved
      render()
      return entry
    } catch (error) {
      notice = error?.code === 'FORBIDDEN' || !auth.state.authenticated
        ? MESSAGES.rejected
        : MESSAGES.failed
      render()
      throw error
    }
  }

  const stopAuth = auth.subscribe(() => {
    if (!auth.state.authenticated) render()
  })
  const stopPanel = panel.subscribe(render)

  let busy = Promise.resolve()
  signInButton.addEventListener('click', () => {
    busy = signIn()
  })
  saveButton.addEventListener('click', () => {
    busy = saveIdleTimeout().catch(() => {})
  })

  render()
  const ready = auth.start().then(state => {
    if (state.authenticated) return openVerifiedPanel()
    notice = state.status === 'rejected' ? MESSAGES.rejected : MESSAGES.guest
    render()
  }).catch(() => {
    notice = MESSAGES.failed
    render()
  })

  return {
    adapter,
    auth,
    gateway,
    panel,
    ready,
    get busy() { return busy },
    signIn,
    saveIdleTimeout,
    close() {
      stopPanel()
      stopAuth()
      auth.close()
    },
  }
}
