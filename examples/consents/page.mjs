// The account screen that lists connected applications and removes one consent.
// It only uses the existing consent code. Removing a consent always asks for a fresh sign-in.
import {ConnectedApps, KeycloakConsents} from '@atonota/idpass/consent'

export const MESSAGES = Object.freeze({
  loading: 'Uygulamalar yükleniyor.',
  verifying: 'Kimliğinizi yeniden doğrulayın. Doğrulama bitmeden izin kalkmaz.',
  revoking: 'İzin kaldırılıyor.',
  empty: 'İzin verdiğiniz bir uygulama yok.',
  removed: 'Uygulamanın izni kaldırıldı.',
  cancelled: 'Doğrulamayı iptal ettiniz. İzin kaldırılmadı.',
  mismatch: 'Başka bir hesapla doğrulandınız. İzin kaldırılmadı.',
  missing: 'Bu izin artık yok. Liste yenilendi.',
  failed: 'İzin listesi yüklenemedi. Sayfayı yenileyin.',
  unknown: 'İşlemin sonucu doğrulanamadı. Güncel izin listesini kontrol edin.',
  unavailable: 'İşlemin sonucu doğrulanamadı. İzin listesini görmek için sayfayı yenileyin.',
})

const BUSY = new Set(['loading', 'verifying', 'revoking'])

// auth is the idpass client. adapter is the keycloak-js object of the same sign-in.
// root is an empty element of the host page. The host page gives the styles.
export function mountConsentScreen(root, {auth, adapter, fetch = globalThis.fetch, document = root.ownerDocument}) {
  const apps = new ConnectedApps(auth, new KeycloakConsents(adapter, {fetch}), {verify: true})
  const status = document.createElement('p')
  status.setAttribute('role', 'status')
  const list = document.createElement('ul')
  root.replaceChildren(status, list)
  let note = ''

  function render(state) {
    const busy = BUSY.has(state.status)
    const empty = state.status === 'ready' && state.apps.length === 0 ? MESSAGES.empty : ''
    status.textContent = busy ? MESSAGES[state.status] : note || empty
    if (state.status === 'error' && note === MESSAGES.unavailable) {
      list.replaceChildren()
      return
    }
    list.replaceChildren(...state.apps.map(app => {
      const item = document.createElement('li')
      const name = document.createElement('span')
      name.textContent = app.name
      const remove = document.createElement('button')
      remove.type = 'button'
      remove.textContent = 'İzni kaldır'
      remove.setAttribute('aria-label', app.name + ' uygulamasının iznini kaldır')
      remove.disabled = busy
      remove.addEventListener('click', () => revoke(app.clientId))
      item.replaceChildren(name, remove)
      return item
    }))
  }

  async function revoke(clientId) {
    note = ''
    try {
      await apps.revoke(clientId)
      note = MESSAGES.removed
    } catch (error) {
      note = {
        REAUTH_CANCELLED: MESSAGES.cancelled,
        IDENTITY_MISMATCH: MESSAGES.mismatch,
        CONSENT_NOT_FOUND: MESSAGES.missing,
      }[error?.code] ?? MESSAGES.unknown
      // The removal may have succeeded. Retry the read once, never the removal.
      if (note === MESSAGES.unknown && apps.state.status === 'error' && auth.state.authenticated) {
        try { await apps.load() } catch { note = MESSAGES.unavailable }
      }
    }
    render(apps.state)
  }

  const stop = apps.subscribe(render)
  const ready = apps.load().catch(() => { note = MESSAGES.failed; render(apps.state) })
  return {apps, ready, revoke, close: stop}
}
