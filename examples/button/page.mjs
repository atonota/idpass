// The example page: an "idpass ile oturum aç" button in front of one protected profile page.
import {createLogin} from '@atonota/idpass/sdk/bootstrap'
import {createLoginButton} from '@atonota/idpass/sdk/button'
import {ProtectedPage} from '@atonota/idpass'

export const PROFILE_PATH = '/profile'
export const CALLBACK_PATH = '/cb'

const SIGNED_IN = 'Giriş yaptınız. Bu sayfa korumalı profil sayfasıdır.'
const CANCELLED = 'Girişi iptal ettiniz. Düğmeye basarak yeniden deneyebilirsiniz.'
const FAILED = 'Giriş başlatılamadı. Düğmeye basarak yeniden deneyin.'

// Keycloak is the keycloak-js class. clientId is the app number from idpass.
export function mountPage(Keycloak, {
  clientId, window = globalThis.window, fetch = window.fetch.bind(window), storage = window.sessionStorage,
}) {
  const {document, history} = window
  const place = window.location
  const status = document.getElementById('status')
  const profile = document.getElementById('profile')
  const signIn = document.getElementById('sign-in')
  let page

  // idpass opens the protected page with location.replace after the sign-in.
  // A reload would lose the session that keycloak-js keeps in memory.
  // So the page changes the address without loading the document again.
  const location = {
    get href() { return place.href },
    get pathname() { return place.pathname },
    replace(url) { history.replaceState(history.state, '', url) },
  }
  const login = createLogin(Keycloak, {fetch, origin: place.origin, location, storage, screens: [PROFILE_PATH]})

  function render(content) {
    profile.textContent = content ?? ''
    profile.hidden = content === null
    signIn.hidden = content !== null
    status.textContent = ''
  }

  function failed() {
    page?.close()
    render(null)
    status.textContent = FAILED
  }

  async function show(client) {
    page?.close()
    if (client.state.authenticated) {
      page = new ProtectedPage(client, async () => SIGNED_IN, {path: PROFILE_PATH})
      // ProtectedPage publishes null when the session ends. Do not keep a copy in the DOM.
      page.subscribe(render)
      await page.open()
      return client.state
    }
    render(null)
    if (client.state.status === 'cancelled') {
      status.textContent = CANCELLED
      // The next press asks to come back to the profile page again.
      history.replaceState(history.state, '', PROFILE_PATH)
    }
    return client.state
  }

  const button = createLoginButton({login: async () => show(await login(clientId))}, {
    document, onError: failed,
  })
  signIn.replaceChildren(button.element)
  render(null)

  // Only the return from Keycloak is read on load. Other addresses wait for the button.
  let ready = Promise.resolve()
  if (place.pathname === CALLBACK_PATH) {
    ready = login(clientId).then(show).catch(failed)
  } else if (place.pathname !== PROFILE_PATH) {
    history.replaceState(history.state, '', PROFILE_PATH)
  }
  return {button, ready}
}
