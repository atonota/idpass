// Single-page example connecting RTL language selection, two-organization account switching
// and verified LoginHelp links without caching previous accounts or organization help URLs.
import {Idpass, ThemeCatalog} from '@atonota/idpass'
import {LoginHelp} from '@atonota/idpass/login-help'
import {AppRegistration} from '@atonota/idpass/registration'

export const ACCOUNT_PATH = '/'
export const HELP_PATH = '/help'
export const CALLBACK_PATH = '/cb'

const LOCALE_STORAGE_KEY = 'idpass:login-help:locale'
const SUPPORTED_LOCALES = /^(?:tr|en|ar)(?:[-_][A-Za-z0-9]+)*$/i

export const DEFAULT_HELP = new LoginHelp({
  general: 'https://destek.idpass.local/giris',
  organizations: {
    'kurum-a': 'https://destek.kurum-a.example/giris',
    'kurum-b': 'https://destek.kurum-b.example/giris',
  },
})

export const DEFAULT_ENTERPRISES = Object.freeze({
  'kurum-a': 'kurum-a-sso',
  'kurum-b': 'kurum-b-sso',
})

export const DEFAULT_PROVIDERS = Object.freeze(['microsoft'])

export const DEFAULT_ORGANIZATIONS = Object.freeze({
  microsoft: Object.freeze(['kurum-c']),
})

const TEXTS = Object.freeze({
  tr: Object.freeze({
    pageTitle: 'Hesap ve kurum seçimi',
    accountLabel: 'Seçili hesap',
    guest: 'Oturum açık değil.',
    organizationLabel: 'Seçili kurum',
    codeLabel: 'Doğrulama kodu sırası',
    loginKurumA: 'Birinci kurumla giriş yap',
    loginKurumB: 'İkinci kurumla giriş yap',
    switchAccount: 'Hesap değiştir',
    openHelp: 'Yardım ekranını aç',
    returnFromHelp: 'Hesaba dön',
    signOut: 'Çıkış yap',
    themeToggle: 'Tema değiştir',
    cancelled: 'Giriş iptal edildi. Yeniden deneyebilirsiniz.',
    accountNotSelected: 'Hesap seçilmedi. Mevcut oturum korundu.',
    expired: 'Oturumunuzun süresi doldu. Devam etmek için yeniden giriş yapın.',
    failed: 'Kimlik işlemi tamamlanamadı. Yeniden deneyin.',
  }),
  en: Object.freeze({
    pageTitle: 'Account and organization',
    accountLabel: 'Selected account',
    guest: 'Not signed in.',
    organizationLabel: 'Selected organization',
    codeLabel: 'Verification code order',
    loginKurumA: 'Sign in with first organization',
    loginKurumB: 'Sign in with second organization',
    switchAccount: 'Switch account',
    openHelp: 'Open help screen',
    returnFromHelp: 'Return to account',
    signOut: 'Sign out',
    themeToggle: 'Switch theme',
    cancelled: 'Sign-in was cancelled. You can try again.',
    accountNotSelected: 'No account was selected. Current session kept.',
    expired: 'Your session has expired. Sign in again to continue.',
    failed: 'Sign-in action could not be completed. Try again.',
  }),
  ar: Object.freeze({
    pageTitle: 'اختيار الحساب والمؤسسة',
    accountLabel: 'الحساب المحدد',
    guest: 'لم يتم تسجيل الدخول.',
    organizationLabel: 'المؤسسة المحددة',
    codeLabel: 'ترتيب رمز التحقق',
    loginKurumA: 'تسجيل الدخول بالمؤسسة الأولى',
    loginKurumB: 'تسجيل الدخول بالمؤسسة الثانية',
    switchAccount: 'تبديل الحساب',
    openHelp: 'مساعدة تسجيل الدخول',
    returnFromHelp: 'العودة إلى الحساب',
    signOut: 'تسجيل الخروج',
    themeToggle: 'تبديل المظهر',
    cancelled: 'تم إلغاء تسجيل الدخول. يمكنك المحاولة مرة أخرى.',
    accountNotSelected: 'لم يتم اختيار حساب. تم الاحتفاظ بالجلسة الحالية.',
    expired: 'انتهت صلاحية الجلسة. سجّل الدخول مرة أخرى للمتابعة.',
    failed: 'تعذر إكمال عملية الهوية. حاول مرة أخرى.',
  }),
})

function normalizeLocale(value) {
  if (typeof value === 'string' && SUPPORTED_LOCALES.test(value.trim())) {
    return value.trim().slice(0, 2).toLowerCase()
  }
  return 'tr'
}

function readStoredLocale(storage) {
  try {
    const saved = storage?.getItem(LOCALE_STORAGE_KEY)
    return typeof saved === 'string' && SUPPORTED_LOCALES.test(saved) ? normalizeLocale(saved) : 'tr'
  } catch {
    return 'tr'
  }
}

export function mountPage(Keycloak, {
  registration,
  loginHelp = DEFAULT_HELP,
  enterprises = DEFAULT_ENTERPRISES,
  providers = DEFAULT_PROVIDERS,
  organizations = DEFAULT_ORGANIZATIONS,
  locale: initialLocale,
  theme: initialTheme = 'light',
  window = globalThis.window,
  storage = window.sessionStorage,
} = {}) {
  const {document, history} = window
  const place = window.location
  const verifiedHelp = loginHelp instanceof LoginHelp ? loginHelp : new LoginHelp(loginHelp)
  const reg = new AppRegistration({
    ...registration,
    redirectUri: registration?.redirectUri ?? (place.origin + CALLBACK_PATH),
  })
  const adapter = new Keycloak(reg.adapterConfig)

  const documentElement = document.documentElement
  const langTrBtn = document.getElementById('lang-tr')
  const langEnBtn = document.getElementById('lang-en')
  const langArBtn = document.getElementById('lang-ar')
  const themeToggleBtn = document.getElementById('theme-toggle')
  const statusEl = document.getElementById('status')
  const accountScreen = document.getElementById('account-screen')
  const pageTitle = document.getElementById('page-title')
  const accountLabel = document.getElementById('account-label')
  const currentAccount = document.getElementById('current-account')
  const organizationSummary = document.getElementById('organization-summary')
  const organizationLabel = document.getElementById('organization-label')
  const currentOrganization = document.getElementById('current-organization')
  const codeLabel = document.getElementById('code-label')
  const codeOrder = document.getElementById('code-order')
  const loginKurumABtn = document.getElementById('login-kurum-a')
  const loginKurumBBtn = document.getElementById('login-kurum-b')
  const switchAccountBtn = document.getElementById('switch-account')
  const openHelpBtn = document.getElementById('open-help')
  const signOutBtn = document.getElementById('sign-out')
  const helpScreen = document.getElementById('help-screen')
  const helpTitle = document.getElementById('help-title')
  const helpOrganization = document.getElementById('help-organization')
  const helpLinks = document.getElementById('help-links')
  const returnFromHelpBtn = document.getElementById('return-from-help')

  const location = {
    get href() { return place.href },
    get pathname() { return place.pathname },
    replace(url) { history.replaceState(history.state, '', url) },
  }

  let locale = initialLocale !== undefined ? normalizeLocale(initialLocale) : readStoredLocale(storage)
  let themeMode = initialTheme === 'dark' ? 'dark' : 'light'
  let screen = place.pathname === HELP_PATH ? 'help' : 'account'
  let statusNotice = ''
  let closed = false
  let client = null
  let view = null
  let unsubscribe = null
  let pendingWork = Promise.resolve()

  function saveLocale(next) {
    try { storage?.setItem(LOCALE_STORAGE_KEY, next) } catch {}
  }

  const providerStorageKey = 'idpass:provider:' + JSON.stringify([
    reg.config.url,
    reg.config.realm,
    reg.config.clientId,
    reg.config.redirectUri,
  ])

  function clearPendingProvider() {
    try { storage?.removeItem(providerStorageKey) } catch {}
  }

  function render() {
    if (closed || !client || !view) return
    if (client.state.status !== 'idle' && client.state.status !== 'login') {
      clearPendingProvider()
    }
    const t = TEXTS[locale]
    documentElement.setAttribute('lang', locale)
    documentElement.setAttribute('dir', client.direction)
    documentElement.setAttribute('data-theme', view.theme.mode)
    codeOrder.setAttribute('dir', client.codeDirection)

    pageTitle.textContent = t.pageTitle
    accountLabel.textContent = t.accountLabel
    organizationLabel.textContent = t.organizationLabel
    codeLabel.textContent = t.codeLabel
    loginKurumABtn.textContent = t.loginKurumA
    loginKurumBBtn.textContent = t.loginKurumB
    switchAccountBtn.textContent = t.switchAccount
    openHelpBtn.textContent = t.openHelp
    signOutBtn.textContent = t.signOut
    returnFromHelpBtn.textContent = t.returnFromHelp
    themeToggleBtn.textContent = t.themeToggle

    // Read account and organization strictly from the live verified session; never keep stale DOM copies.
    const identity = client.state.authenticated ? client.identity : null
    currentAccount.textContent = identity ? identity.subject : t.guest
    const activeOrg = identity?.organization ?? null
    currentOrganization.textContent = activeOrg ?? ''
    organizationSummary.hidden = activeOrg === null
    signOutBtn.hidden = identity === null

    // Rebuild verified help links from LoginHelp on every state change so previous organizations never linger.
    const help = view.loginHelp()
    helpTitle.textContent = help.title
    helpOrganization.textContent = help.organization ?? ''
    helpOrganization.hidden = help.organization === null
    const linkItems = help.links.map(item => {
      const li = document.createElement('li')
      const a = document.createElement('a')
      a.setAttribute('class', 'help-link')
      a.setAttribute('href', item.url)
      a.setAttribute('rel', 'noopener noreferrer')
      a.setAttribute('data-help-kind', item.kind)
      if (item.organization) a.setAttribute('data-help-org', item.organization)
      a.textContent = item.label
      li.appendChild(a)
      return li
    })
    helpLinks.replaceChildren(...linkItems)

    accountScreen.hidden = screen !== 'account'
    helpScreen.hidden = screen !== 'help'
    statusEl.textContent = statusNotice || (client.state.status === 'expired' ? t.expired : '')
  }

  function bindClient(nextLocale) {
    locale = normalizeLocale(nextLocale)
    saveLocale(locale)
    unsubscribe?.()
    view?.close()
    client = new Idpass(adapter, {
      returnTo: reg.config.redirectUri,
      locale,
      loginHelp: verifiedHelp,
      enterprises,
      providers,
      organizations,
      screens: [ACCOUNT_PATH, HELP_PATH],
      route(path) {
        screen = path === HELP_PATH ? 'help' : 'account'
        history.replaceState(history.state, '', path)
      },
      location,
      history,
      storage,
    })
    view = client.view({themes: ThemeCatalog.DEFAULT, theme: themeMode})
    unsubscribe = client.subscribe(() => render())
    return client.start().then(state => {
      render()
      return state
    })
  }

  function enqueue(work) {
    const run = pendingWork.then(work, work)
    pendingWork = run.catch(() => {})
    return run
  }

  function setLocale(nextLocale) {
    if (closed) return Promise.resolve()
    return enqueue(async () => {
      statusNotice = ''
      await bindClient(nextLocale)
    })
  }

  function openHelp() {
    if (closed) return
    screen = 'help'
    history.replaceState(history.state, '', HELP_PATH)
    render()
  }

  function closeHelp() {
    if (closed) return
    screen = 'account'
    history.replaceState(history.state, '', ACCOUNT_PATH)
    render()
  }

  function toggleTheme() {
    if (closed || !view) return
    themeMode = view.theme.mode === 'light' ? 'dark' : 'light'
    view.setTheme(themeMode)
    render()
  }

  function runAuthAction(action) {
    if (closed) return Promise.resolve()
    return enqueue(async () => {
      statusNotice = ''
      try {
        await action()
        statusNotice = client.state.status === 'cancelled' ? TEXTS[locale].cancelled : ''
      } catch (error) {
        if (error?.message === 'Hesap seçilmedi') {
          statusNotice = TEXTS[locale].accountNotSelected
        } else if (client?.state.status === 'cancelled') {
          statusNotice = TEXTS[locale].cancelled
        } else {
          statusNotice = TEXTS[locale].failed
        }
      }
      render()
    })
  }

  function switchAccount() {
    return runAuthAction(() => {
      clearPendingProvider()
      return client.switchAccount()
    })
  }

  const handlers = [
    [langTrBtn, () => setLocale('tr')],
    [langEnBtn, () => setLocale('en')],
    [langArBtn, () => setLocale('ar')],
    [themeToggleBtn, () => toggleTheme()],
    [loginKurumABtn, () => runAuthAction(() => client.loginToOrganization('kurum-a'))],
    [loginKurumBBtn, () => runAuthAction(() => client.loginToOrganization('kurum-b'))],
    [switchAccountBtn, () => switchAccount()],
    [openHelpBtn, () => openHelp()],
    [returnFromHelpBtn, () => closeHelp()],
    [signOutBtn, () => runAuthAction(() => view.logout())],
  ]
  for (const [el, fn] of handlers) el?.addEventListener('click', fn)

  const wasCallback = place.pathname === CALLBACK_PATH
  const ready = enqueue(async () => {
    try {
      const state = await bindClient(locale)
      if (wasCallback && place.pathname === CALLBACK_PATH) {
        history.replaceState(history.state, '', screen === 'help' ? HELP_PATH : ACCOUNT_PATH)
      } else if (place.pathname !== ACCOUNT_PATH && place.pathname !== HELP_PATH) {
        history.replaceState(history.state, '', ACCOUNT_PATH)
      }
      if (state.status === 'cancelled') statusNotice = TEXTS[locale].cancelled
    } catch {
      statusNotice = TEXTS[locale].failed
      if (wasCallback) history.replaceState(history.state, '', ACCOUNT_PATH)
    }
    render()
  })

  return Object.freeze({
    ready,
    idle: () => pendingWork,
    setLocale,
    openHelp,
    closeHelp,
    loginWith: provider => runAuthAction(() => client.loginWith(provider)),
    loginToOrganization: org => runAuthAction(() => client.loginToOrganization(org)),
    switchAccount,
    logout: () => runAuthAction(() => view.logout()),
    get client() { return client },
    get view() { return view },
    close() {
      if (closed) return
      closed = true
      for (const [el, fn] of handlers) el?.removeEventListener?.('click', fn)
      unsubscribe?.()
      view?.close()
      client?.close()
    },
  })
}
