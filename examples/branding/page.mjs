// The example page: one sign-in block, and two trial apps opened one after the other in the same tab.
// The server sends only a signed plan answer. The page checks the signature itself with PlanVerifier.
// Only a checked paid plan with the "remove-branding" right hides the "Secured by idpass" badge.
import {PlanVerifier, brandingFor, mountBrandedLogin} from '@atonota/idpass/cloud/badge'

const CHOOSE = 'Bir uygulama seçin.'
const LOADING = 'Uygulamanın planı denetleniyor.'
const FAILED = 'Giriş başlatılamadı. Düğmeye basarak yeniden deneyin.'

// startLogin(clientId) starts the real sign-in. It runs only after a press.
export async function mountBrandingPage({window = globalThis.window, startLogin} = {}) {
  if (typeof startLogin !== 'function') throw new TypeError('Geçersiz giriş işlevi')
  const {document} = window
  const fetch = window.fetch.bind(window)
  const status = document.getElementById('status')
  const picker = document.getElementById('apps')
  const place = document.getElementById('login')

  // The public key is pinned by this site. A plan answer never brings its own key.
  const config = await (await fetch('/config.json', {cache: 'no-store'})).json()
  const verifier = new PlanVerifier({publicKey: config.publicKey, issuer: config.issuer})
  let current = null
  // Each choice gets a new turn. An answer for an older turn is dropped when it arrives.
  let turn = 0

  async function planTokenFor(app) {
    try {
      const response = await fetch('/plan/' + encodeURIComponent(app), {cache: 'no-store'})
      return response.ok ? await response.text() : ''
    } catch {
      // A missing answer counts as the free plan, so the badge stays.
      return ''
    }
  }

  async function open(app) {
    const mine = ++turn
    // The previous app's brand goes away at once, before the new plan answer arrives.
    current?.button.destroy()
    current = null
    place.replaceChildren()
    for (const button of picker.querySelectorAll('button')) {
      button.setAttribute('aria-pressed', String(button.value === app))
    }
    status.textContent = LOADING
    const planToken = await planTokenFor(app)
    if (mine !== turn) return 'stale'
    const decision = await brandingFor({verifier, planToken, tenant: app})
    // A late paid answer must not cover the app the person chose after it.
    if (mine !== turn) return 'stale'
    current = mountBrandedLogin({
      document,
      container: place,
      tenant: app,
      decision,
      auth: {clientId: app, login: () => startLogin(app)},
      onError: () => { status.textContent = FAILED },
    })
    status.textContent = ''
    return 'shown'
  }

  const buttons = config.apps.map(({id, name}) => {
    const button = document.createElement('button')
    button.type = 'button'
    button.value = id
    button.textContent = name
    button.setAttribute('aria-pressed', 'false')
    button.addEventListener('click', () => { open(id) })
    return button
  })
  picker.replaceChildren(...buttons)
  status.textContent = CHOOSE
  return {open}
}
