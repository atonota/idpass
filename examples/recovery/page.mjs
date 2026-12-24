// The recovery example: a person lost the phone with the authenticator app. They sign in on a new phone
// with a recovery code, then link a new authenticator app. The old link is removed only after
// Keycloak saved the new app. Codes and passwords stay on Keycloak's own pages and never reach this page.
import {Idpass} from '@atonota/idpass'

export const RECOVERY_PATH = '/recovery'

const SIGN_IN = 'Telefonunuzu kaybettiyseniz kurtarma koduyla giriş yapın. Giriş ekranında kurtarma kodu seçeneğini seçin.'
const CHOOSE = 'Kaybettiğiniz telefonu seçin. Sonra yeni telefona doğrulama uygulamasını kurun.'
const REPLACED = 'Yeni telefon bağlandı. Eski uygulamanın kodları geçersiz oldu. Açık oturumlarınızı ayrıca kontrol edin.'
const KEPT = 'Yeni telefon kaydedilmedi. Eski telefon bağlı kaldı. Yeniden deneyebilirsiniz.'
const CANCELLED = 'Girişi iptal ettiniz. Yeniden deneyebilirsiniz.'
const FAILED = 'İşlem tamamlanamadı. Yeniden deneyin.'

// Keycloak is the keycloak-js class. url, realm and clientId come from the page, never from the address bar.
export function mountRecovery(Keycloak, {
  url, realm, clientId, window = globalThis.window,
  fetch = window.fetch.bind(window), storage = window.sessionStorage,
}) {
  const {document} = window
  const status = document.getElementById('status')
  const signIn = document.getElementById('sign-in')
  const devices = document.getElementById('devices')
  const keycloak = new Keycloak({url, realm, clientId})
  const auth = new Idpass(keycloak, {returnTo: window.location.origin + RECOVERY_PATH, fetch, storage})

  // The authenticator app links of this account, read with the current access token.
  async function authenticators() {
    await keycloak.updateToken(30)
    const address = url.replace(/\/+$/, '') + '/realms/' + encodeURIComponent(realm) + '/account/credentials?type=otp'
    const response = await fetch(address, {
      method: 'GET', redirect: 'error', cache: 'no-store', credentials: 'omit',
      headers: {Authorization: 'Bearer ' + keycloak.token, Accept: 'application/json'},
    })
    if (!response?.ok) throw new Error('Hesap hizmeti yanıt vermedi')
    const list = await response.json()
    return (Array.isArray(list) ? list : []).filter(item => item?.type === 'otp')
      .flatMap(item => Array.isArray(item.userCredentialMetadatas) ? item.userCredentialMetadatas : [])
      .map(meta => meta?.credential)
      .filter(credential => typeof credential?.id === 'string' && credential.id !== '')
  }

  async function change(id) {
    try {
      await auth.changeAuthenticator(id)
    } catch {
      status.textContent = FAILED
    }
  }

  async function showDevices() {
    const items = (await authenticators()).map(credential => {
      const item = document.createElement('li')
      const name = document.createElement('span')
      name.textContent = credential.userLabel || 'Doğrulama uygulaması'
      const button = document.createElement('button')
      button.type = 'button'
      button.textContent = 'Bu telefonu değiştir'
      button.addEventListener('click', () => change(credential.id))
      item.append(name, button)
      return item
    })
    devices.replaceChildren(...items)
    if (!items.length) status.textContent = 'Hesabınıza bağlı doğrulama uygulaması yok. Hesap ayarlarından yeni bir uygulama ekleyin.'
  }

  async function show(message) {
    devices.replaceChildren()
    if (!auth.state.authenticated) {
      signIn.hidden = false
      status.textContent = message ?? (auth.state.status === 'cancelled' ? CANCELLED : SIGN_IN)
      return
    }
    signIn.hidden = true
    status.textContent = message ?? CHOOSE
    await showDevices()
  }

  signIn.textContent = 'Kurtarma koduyla giriş yap'
  signIn.addEventListener('click', () => auth.login().catch(() => { status.textContent = FAILED }))
  signIn.hidden = true

  // The return from Keycloak's setup page finishes the change. Without a pending change this reads 'none'.
  const ready = auth.completeAuthenticatorChange()
    .then(result => show(result === 'replaced' ? REPLACED : result === 'kept' ? KEPT : undefined))
    .catch(() => {
      devices.replaceChildren()
      signIn.hidden = false
      status.textContent = FAILED
    })
  return {auth, ready}
}
