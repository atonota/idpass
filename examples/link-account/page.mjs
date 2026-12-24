// Example account page: the signed-in owner links a social account to the existing account.
// It only wires existing idpass code together:
//   SignInMethods.link starts Keycloak's idp_link action for this account only.
//   SignInMethods.linkResult reads the answer after the return and checks the server list.
//   SignInMethods.unlink refuses to remove the last sign-in path.
// The page never compares email addresses. Keycloak decides which account an identity belongs to.
// No token or session id is written into the page.
import {Idpass} from '@atonota/idpass'
import {KeycloakAccount, SignInMethods} from '@atonota/idpass/account'

export const ACCOUNT_PATH = '/account'

const NAMES = {google: 'Google', github: 'GitHub', microsoft: 'Microsoft', apple: 'Apple'}
const PROVIDERS = Object.keys(NAMES)
const SIGN_IN = 'Sosyal hesap bağlamak için önce giriş yapın.'
const FAILED = 'İşlem tamamlanamadı. Biraz sonra yeniden deneyin.'
const LAST_PATH = 'Bu sizin tek giriş yolunuz. Kaldırmak için önce başka bir giriş yolu bağlayın.'
const opening = name => `${name} sayfası açılıyor. Bağlamayı orada onaylayın.`
const RESULTS = {
  linked: name => `${name} hesabı bağlandı. Artık ${name} ile de giriş yapabilirsiniz.`,
  cancelled: name => `${name} bağlamasını iptal ettiniz. Hesabınız değişmedi.`,
  refused: name => `${name} hesabı bağlanamadı. Bu hesap başka bir kullanıcıya ait olabilir. Hesabınız değişmedi.`,
}

// Keycloak is the keycloak-js class. url, realm and clientId come from your own deployment settings.
// returnTo must be this page's full address and a valid redirect address of the client.
export function mountLinkPage(Keycloak, {
  url, realm, clientId, returnTo, window = globalThis.window, fetch = window.fetch.bind(window),
}) {
  const {document} = window
  const status = document.getElementById('status')
  const list = document.getElementById('methods')
  const options = document.getElementById('link-options')
  const signIn = document.getElementById('sign-in')

  const adapter = new Keycloak({url, realm, clientId})
  // location and history let idpass remove code and kc_action from the address after the return.
  const auth = new Idpass(adapter, {returnTo, providers: PROVIDERS, location: window.location, history: window.history})
  const account = new KeycloakAccount(adapter, {fetch})
  const methods = new SignInMethods(auth, account, {returnTo})
  const name = alias => PROVIDERS.includes(alias) ? NAMES[alias] : alias

  function button(text, action) {
    const element = document.createElement('button')
    element.type = 'button'
    element.textContent = text
    element.addEventListener('click', () => {
      element.setAttribute('aria-busy', 'true')
      action().finally(() => element.removeAttribute('aria-busy'))
    })
    return element
  }

  function render(current, linkable) {
    signIn.hidden = true
    list.replaceChildren(...current.map(method => {
      const item = document.createElement('li')
      if (method.kind !== 'link') {
        item.textContent = method.label
        return item
      }
      item.textContent = method.label + ' '
      item.append(button('Kaldır', () => unlink(method.id)))
      return item
    }))
    options.replaceChildren(...linkable.map(alias => button(name(alias) + ' bağla', () => link(alias))))
  }

  function signedOut(text = SIGN_IN) {
    list.replaceChildren()
    options.replaceChildren()
    signIn.replaceChildren(button('Giriş yap', () => auth.login().catch(() => { status.textContent = FAILED })))
    signIn.hidden = false
    status.textContent = text
  }

  auth.subscribe(state => {
    if (!state.authenticated) signedOut()
  })

  async function refresh(ticket) {
    const linkable = await account.linkableProviders()
    if (!auth.isCurrent(ticket)) return
    render(methods.state.methods, linkable.filter(alias => PROVIDERS.includes(alias)))
  }

  async function link(alias) {
    const ticket = auth.ticket()
    if (ticket === undefined || !PROVIDERS.includes(alias)) return
    try {
      const state = await methods.link(alias)
      if (!auth.isCurrent(ticket)) return
      if (state.status === 'redirecting') {
        status.textContent = opening(name(alias))
        return
      }
      await refresh(ticket)
    } catch {
      if (auth.isCurrent(ticket)) status.textContent = FAILED
    }
  }

  async function unlink(alias) {
    const ticket = auth.ticket()
    if (ticket === undefined) return
    try {
      await methods.unlink(alias)
      if (!auth.isCurrent(ticket)) return
      status.textContent = ''
      await refresh(ticket)
    } catch (error) {
      if (!auth.isCurrent(ticket)) return
      status.textContent = error?.code === 'LAST_SIGN_IN_METHOD' ? LAST_PATH : FAILED
    }
  }

  async function show() {
    await auth.start()
    const ticket = auth.ticket()
    if (ticket === undefined) return signedOut()
    // Only the return from Keycloak carries a link result. Other visits just list the methods.
    const result = await methods.linkResult()
    if (!auth.isCurrent(ticket)) return
    if (!result) await methods.load()
    if (!auth.isCurrent(ticket)) return
    status.textContent = result ? RESULTS[result.status](name(result.provider)) : ''
    await refresh(ticket)
  }

  const ready = show().catch(() => signedOut(FAILED))
  return {ready, auth, methods}
}
