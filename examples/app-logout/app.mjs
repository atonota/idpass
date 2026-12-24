// Two independent apps, A and B, share one Keycloak sign-in.
// Each app can close only its own session. The other app stays open.
import {Idpass, ProtectedPage} from '@atonota/idpass'
import {SingleAppLogout} from '@atonota/idpass/logout'

// These values match the local realm in the idpass keycloak.json file.
export const KEYCLOAK_URL = 'http://localhost:8080'
export const REALM = 'idpass-local'
export const APPS = Object.freeze({
  'http://localhost:5173': Object.freeze({name: 'A', clientId: 'idpass-local'}),
  'http://localhost:5174': Object.freeze({name: 'B', clientId: 'idpass-local-second'}),
})

const GUEST = 'Bu uygulamada oturum açık değil. Giriş düğmesine basın.'
const SIGNED_OUT = 'Bu uygulamadan çıktınız. Diğer uygulama açık kalır.'
const FAILED = 'İşlem tamamlanamadı. Yeniden deneyin.'

function readPayload(token) {
  const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')
  const bytes = Uint8Array.from(atob(part + '='.repeat((4 - part.length % 4) % 4)), char => char.charCodeAt(0))
  return JSON.parse(new TextDecoder().decode(bytes))
}

// Keycloak checks the signature and the live session at userinfo.
// idpass then checks the issuer, the app and the signed-out list.
export function keycloakVerifier(issuer, fetch) {
  return async token => {
    const response = await fetch(issuer + '/protocol/openid-connect/userinfo', {
      headers: {authorization: 'Bearer ' + token},
      credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
    })
    if (!response.ok) throw new Error('Belirteç geçersiz')
    const info = await response.json()
    const payload = readPayload(token)
    if (typeof info?.sub !== 'string' || info.sub !== payload.sub) throw new Error('Belirteç geçersiz')
    return payload
  }
}

// Keycloak is the keycloak-js class. tabs: leave it out in the browser.
export function mountApp(Keycloak, {
  window = globalThis.window, storage = window.sessionStorage, fetch = window.fetch.bind(window), tabs,
} = {}) {
  const {document, history} = window
  const place = window.location
  const app = APPS[place.origin]
  if (!app) throw new Error('Bu adres örnekte kayıtlı değil')
  const returnTo = place.origin + '/'
  const issuer = KEYCLOAK_URL + '/realms/' + REALM
  const ids = ['title', 'status', 'profile', 'sign-in', 'sign-out']
  const [title, status, profile, signIn, signOut] = ids.map(id => document.getElementById(id))
  title.textContent = app.name + ' uygulaması'

  // idpass cleans the address after the Keycloak return. Do not reload the page:
  // keycloak-js keeps the session in memory.
  const location = {
    get href() { return place.href },
    get pathname() { return place.pathname },
    replace(url) { history.replaceState(history.state, '', url) },
  }
  const shared = tabs === undefined ? {} : {tabs}
  const adapter = new Keycloak({url: KEYCLOAK_URL, realm: REALM, clientId: app.clientId})
  const auth = new Idpass(adapter, {returnTo, sharedSession: true, storage, location, ...shared})
  const logout = new SingleAppLogout({
    issuer, clientId: app.clientId, returnTo, storage, location, ...shared,
    navigate: url => history.replaceState(history.state, '', url),
  }).bind(adapter, auth)
  const verify = keycloakVerifier(issuer, fetch)

  // The protected data of this app. It opens only with this app's live, not signed-out token.
  async function readProtected(token) {
    await logout.authorizeToken(token, verify)
    return app.name + ' uygulamasının korunan verisi açıldı.'
  }

  const page = new ProtectedPage(auth, () => readProtected(adapter.token))

  function render(content) {
    profile.textContent = content ?? ''
    profile.hidden = content === null
    signIn.hidden = content !== null
    signOut.hidden = content === null
  }

  function failed() {
    render(null)
    status.textContent = FAILED
  }

  async function open() {
    status.textContent = ''
    await page.open()
    if (page.content === null && !auth.state.authenticated) status.textContent = GUEST
  }

  page.subscribe(render)
  render(null)

  const result = {app, adapter, auth, logout, page, readProtected, ready: undefined, busy: Promise.resolve()}
  signIn.addEventListener('click', () => { result.busy = open().catch(failed) })
  signOut.addEventListener('click', () => {
    result.busy = logout.logout(returnTo).then(() => {
      render(null)
      status.textContent = SIGNED_OUT
    }).catch(failed)
  })

  // On load only the stored sign-in is checked. A guest waits for the button.
  result.ready = auth.start().then(state => {
    if (state.authenticated) return open()
    status.textContent = GUEST
  }).catch(failed)
  result.close = () => {
    page.close()
    logout.close()
    auth.close()
  }
  return result
}
