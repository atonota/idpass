// ID-P302 (IP-P07): examples/login-help connects LoginHelp, RTL language selection and account switching
// on one screen inside a clean project consuming only the packed @atonota/idpass tarball.
// Keycloak is represented by an isolated test provider; this does not replace live Keycloak or browser verification.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {cpSync, existsSync, lstatSync, mkdtempSync, readFileSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {after, test} from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const exampleDir = join(root, 'examples/login-help')
const work = mkdtempSync(join(tmpdir(), 'id-p302-example-'))
after(() => rmSync(work, {recursive: true, force: true}))

function npm(cwd, ...args) {
  return execFileSync('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'],
    {cwd, encoding: 'utf8'})
}

assert.equal(existsSync(exampleDir), true, 'examples/login-help klasörü eksik')
const [pack] = JSON.parse(npm(root, 'pack', '--pack-destination', work, '--json'))
const app = join(work, 'app')
cpSync(exampleDir, app, {recursive: true, filter: path => !path.includes('node_modules')})
npm(app, 'install', '--legacy-peer-deps', join(work, pack.filename))

const {
  mountPage,
  ACCOUNT_PATH,
  HELP_PATH,
  CALLBACK_PATH,
  DEFAULT_HELP,
} = await import(pathToFileURL(join(app, 'page.mjs')))

const origin = 'https://portal.id-p302.example.test'
const authServerUrl = 'https://id.id-p302.example.test'
const realm = 'id-p302-deneme'
const clientId = 'portal-p302'
const issuer = `${authServerUrl}/realms/${realm}`
const registration = Object.freeze({
  url: authServerUrl,
  realm,
  clientId,
  redirectUri: origin + CALLBACK_PATH,
})

function createElement(tag = 'div') {
  const attrs = new Map()
  const el = Object.assign(new EventTarget(), {
    tagName: tag.toUpperCase(),
    hidden: false,
    textContent: '',
    lang: '',
    dir: '',
    href: '',
    children: [],
    dataset: {},
    setAttribute(name, value) {
      const str = String(value)
      attrs.set(name, str)
      if (name === 'lang') this.lang = str
      if (name === 'dir') this.dir = str
      if (name === 'href') this.href = str
      if (name.startsWith('data-')) {
        const prop = name.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase())
        this.dataset[prop] = str
      }
    },
    getAttribute(name) {
      return attrs.has(name) ? attrs.get(name) : null
    },
    removeAttribute(name) {
      attrs.delete(name)
      if (name === 'lang') this.lang = ''
      if (name === 'dir') this.dir = ''
      if (name === 'href') this.href = ''
      if (name.startsWith('data-')) {
        const prop = name.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase())
        delete this.dataset[prop]
      }
    },
    appendChild(child) {
      this.children.push(child)
      return child
    },
    replaceChildren(...next) {
      this.children = [...next]
    },
    click() {
      this.dispatchEvent(new Event('click'))
    },
  })
  return el
}

function createStore() {
  const items = new Map()
  return {
    getItem: key => (items.has(key) ? items.get(key) : null),
    setItem: (key, value) => items.set(key, String(value)),
    removeItem: key => items.delete(key),
    dump: () => Object.fromEntries(items),
  }
}

function createTrialSpace(href = origin + ACCOUNT_PATH, {storage = createStore(), callbackAccount = null} = {}) {
  const calls = []
  let issued = 0
  let nextAccount = null
  let activeProvider = null

  const documentElement = createElement('html')
  const ids = {
    'lang-tr': createElement('button'),
    'lang-en': createElement('button'),
    'lang-ar': createElement('button'),
    'theme-toggle': createElement('button'),
    status: createElement('p'),
    'account-screen': createElement('section'),
    'page-title': createElement('h1'),
    'account-label': createElement('span'),
    'current-account': createElement('strong'),
    'organization-summary': createElement('p'),
    'organization-label': createElement('span'),
    'current-organization': createElement('strong'),
    'code-label': createElement('span'),
    'code-order': createElement('code'),
    'login-kurum-a': createElement('button'),
    'login-kurum-b': createElement('button'),
    'switch-account': createElement('button'),
    'open-help': createElement('button'),
    'sign-out': createElement('button'),
    'help-screen': createElement('section'),
    'help-title': createElement('h2'),
    'help-organization': createElement('p'),
    'help-links': createElement('ul'),
    'return-from-help': createElement('button'),
  }

  const location = {
    url: new URL(href),
    get href() { return this.url.href },
    get pathname() { return this.url.pathname },
    get origin() { return this.url.origin },
  }
  const window = {
    location,
    history: {
      state: null,
      replaceState(_state, _title, url) {
        location.url = new URL(url, location.url)
      },
    },
    document: {
      documentElement,
      getElementById: id => ids[id] ?? null,
      createElement: tag => createElement(tag),
    },
  }

  function applyAccount(adapter, account) {
    const exp = Math.floor(Date.now() / 1000) + 300
    const seq = ++issued
    adapter.authenticated = true
    adapter.token = `deneme-erisim-${seq}`
    adapter.refreshToken = `deneme-yenileme-${seq}`
    adapter.tokenParsed = {
      iss: issuer,
      sub: account.subject,
      azp: clientId,
      exp,
      email_verified: true,
      ...(account.provider ? {identity_provider: account.provider} : {}),
      ...(account.organization ? {idp_tenant: account.organization} : {}),
    }
    adapter.idTokenParsed = {
      iss: issuer,
      sub: account.subject,
      aud: clientId,
      azp: clientId,
      exp,
      ...(account.provider ? {identity_provider: account.provider} : {}),
      ...(account.organization ? {idp_tenant: account.organization} : {}),
    }
  }

  class Provider {
    constructor({url, realm: r, clientId: c}) {
      this.authServerUrl = url
      this.realm = r
      this.clientId = c
      this.authenticated = false
    }

    async init(options) {
      activeProvider = this
      assert.equal(options.flow, 'standard')
      assert.equal(options.pkceMethod, 'S256')
      assert.equal(options.redirectUri, registration.redirectUri)
      const params = new URLSearchParams(location.url.hash.slice(1))
      if (params.has('error')) throw {error: params.get('error')}
      if (params.has('code') && callbackAccount) {
        applyAccount(this, callbackAccount)
        return true
      }
      return false
    }

    async login(options = {}) {
      assert.equal('password' in options, false)
      assert.equal('username' in options, false)
      calls.push(options)
      const chosen = typeof nextAccount === 'function' ? nextAccount(options) : nextAccount
      if (!chosen) return
      applyAccount(this, chosen)
    }

    async updateToken() {
      return false
    }

    clearToken() {
      this.authenticated = false
      this.token = undefined
      this.refreshToken = undefined
      this.tokenParsed = undefined
      this.idTokenParsed = undefined
    }

    async logout(options = {}) {
      calls.push({kind: 'logout', ...options})
      this.clearToken()
    }
  }

  const page = mountPage(Provider, {registration, loginHelp: DEFAULT_HELP, window, storage})

  function readHelpLinks() {
    return ids['help-links'].children.map(li => {
      const a = li.children[0]
      return {
        kind: a.getAttribute('data-help-kind'),
        organization: a.getAttribute('data-help-org'),
        label: a.textContent,
        href: a.getAttribute('href'),
      }
    })
  }

  function dumpDomText() {
    const links = readHelpLinks()
    const texts = Object.values(ids).map(el => el.textContent)
    return JSON.stringify({
      lang: documentElement.lang,
      dir: documentElement.dir,
      href: location.href,
      texts,
      links,
      storage: storage.dump(),
    })
  }

  return {
    ids,
    documentElement,
    location,
    storage,
    calls,
    page,
    chooseNext(accountOrPicker) { nextAccount = accountOrPicker },
    expireSession() { activeProvider?.onTokenExpired?.() },
    readHelpLinks,
    dumpDomText,
  }
}

test('ID-P302 örnek A: iki hesapla sağdan sola dil seçilir, yardım ekranından seçilen hesap ve kuruma doğru dilde dönülür', async () => {
  const hesapA = {subject: 'deneme-calisan-a', provider: 'kurum-a-sso', organization: 'kurum-a'}
  const hesapB = {subject: 'deneme-calisan-b', provider: 'kurum-b-sso', organization: 'kurum-b'}

  const space = createTrialSpace()
  await space.page.ready

  // 1. Select the right-to-left language (Arabic).
  await space.page.setLocale('ar-SA')
  assert.equal(space.documentElement.lang, 'ar')
  assert.equal(space.documentElement.dir, 'rtl')
  assert.equal(space.ids['code-order'].getAttribute('dir'), 'ltr')

  // 2. Sign in with the first organization account in Arabic.
  space.chooseNext(options => (options.idpHint === 'kurum-a-sso' ? hesapA : null))
  space.ids['login-kurum-a'].click()
  await space.page.idle()

  assert.equal(space.calls.at(-1).locale, 'ar')
  assert.equal(space.ids['current-account'].textContent, 'deneme-calisan-a')
  assert.equal(space.ids['current-organization'].textContent, 'kurum-a')
  assert.equal(space.ids['organization-summary'].hidden, false)
  assert.equal(space.documentElement.dir, 'rtl')

  // 3. Switch to the second account (second organization) through Keycloak's account chooser.
  space.chooseNext(options => (options.prompt === 'select_account' ? hesapB : null))
  space.ids['switch-account'].click()
  await space.page.idle()

  assert.equal(space.calls.at(-1).prompt, 'select_account')
  assert.equal(space.calls.at(-1).locale, 'ar')
  assert.equal(space.documentElement.lang, 'ar')
  assert.equal(space.documentElement.dir, 'rtl')
  assert.equal(space.ids['current-account'].textContent, 'deneme-calisan-b')
  assert.equal(space.ids['current-organization'].textContent, 'kurum-b')

  // 4. Open the sign-in help screen on the same page.
  space.ids['open-help'].click()
  assert.equal(space.location.pathname, HELP_PATH)
  assert.equal(space.ids['account-screen'].hidden, true)
  assert.equal(space.ids['help-screen'].hidden, false)
  assert.equal(space.ids['help-title'].textContent, 'مساعدة تسجيل الدخول')
  assert.equal(space.ids['help-organization'].textContent, 'kurum-b')
  assert.deepEqual(space.readHelpLinks(), [
    {
      kind: 'organization',
      organization: 'kurum-b',
      label: 'مساعدة تسجيل الدخول للمؤسسة',
      href: 'https://destek.kurum-b.example/giris',
    },
    {
      kind: 'general',
      organization: null,
      label: 'الدعم العام',
      href: 'https://destek.idpass.local/giris',
    },
  ])

  // Visual theme toggle stays isolated from language, session and help links (ID-58).
  space.ids['theme-toggle'].click()
  assert.equal(space.documentElement.getAttribute('data-theme'), 'dark')
  assert.equal(space.documentElement.dir, 'rtl')

  // 5. Return from the help screen: returns to the selected account and organization in Arabic (RTL).
  space.ids['return-from-help'].click()
  assert.equal(space.location.pathname, ACCOUNT_PATH)
  assert.equal(space.ids['help-screen'].hidden, true)
  assert.equal(space.ids['account-screen'].hidden, false)
  assert.equal(space.documentElement.lang, 'ar')
  assert.equal(space.documentElement.dir, 'rtl')
  assert.equal(space.ids['current-account'].textContent, 'deneme-calisan-b')
  assert.equal(space.ids['current-organization'].textContent, 'kurum-b')
  assert.match(space.ids['page-title'].textContent, /[؀-ۿ]/)

  // 6. Full browser callback return (/cb) also preserves the saved RTL language for the chosen account.
  const returned = createTrialSpace(`${registration.redirectUri}#state=s1&code=c1`, {
    storage: space.storage,
    callbackAccount: hesapB,
  })
  await returned.page.ready
  assert.equal(returned.location.pathname, ACCOUNT_PATH)
  assert.equal(returned.documentElement.lang, 'ar')
  assert.equal(returned.documentElement.dir, 'rtl')
  assert.equal(returned.ids['current-account'].textContent, 'deneme-calisan-b')
  assert.equal(returned.ids['current-organization'].textContent, 'kurum-b')

  // Raw tokens and one-time OIDC codes never enter DOM or storage.
  for (const snapshot of [space.dumpDomText(), returned.dumpDomText()]) {
    assert.doesNotMatch(snapshot, /deneme-erisim-|deneme-yenileme-|code=c1|state=s1/)
  }

  returned.page.close()
  space.page.close()
})

test('ID-P302 örnek B: kurum değişince, seçim iptal edilince veya çıkışta önceki hesap ve yardım bağlantısı gösterilmez', async () => {
  const injected = 'https://saldirgan.example/sahte-yardim'
  const hesapA = {subject: 'calisan-kurum-a', provider: 'kurum-a-sso', organization: 'kurum-a'}
  const hesapB = {subject: 'calisan-kurum-b', provider: 'kurum-b-sso', organization: 'kurum-b'}
  const hesapKayitsizKurum = {subject: 'calisan-kurum-c', provider: 'microsoft', organization: 'kurum-c'}

  // Untrusted query parameters in the browser address bar never select an organization, account or help link.
  const space = createTrialSpace(
    `${origin}${ACCOUNT_PATH}?help_url=${encodeURIComponent(injected)}&organization=kurum-a&account=sahte`,
  )
  await space.page.ready
  assert.equal(space.ids['organization-summary'].hidden, true)
  assert.equal(space.ids['current-organization'].textContent, '')
  assert.equal(space.readHelpLinks().length, 1)
  space.ids['lang-ar'].click()
  await space.page.idle()

  space.ids['open-help'].click()
  assert.deepEqual(space.readHelpLinks(), [
    {
      kind: 'general',
      organization: null,
      label: 'الدعم العام',
      href: 'https://destek.idpass.local/giris',
    },
  ])
  assert.doesNotMatch(space.dumpDomText(), /saldirgan|sahte-yardim|kurum-a/)
  space.ids['return-from-help'].click()

  // 1. First sign in as kurum-a and open help: kurum-a's link is shown.
  space.chooseNext(hesapA)
  space.ids['login-kurum-a'].click()
  await space.page.idle()
  space.ids['open-help'].click()
  assert.equal(space.ids['help-organization'].textContent, 'kurum-a')
  assert.equal(space.readHelpLinks()[0].href, 'https://destek.kurum-a.example/giris')

  // 2. Switch account to kurum-b: kurum-a's account and kurum-a's help link must disappear completely.
  space.ids['return-from-help'].click()
  space.chooseNext(options => (options.prompt === 'select_account' ? hesapB : null))
  space.ids['switch-account'].click()
  await space.page.idle()

  space.ids['open-help'].click()
  assert.equal(space.ids['current-account'].textContent, 'calisan-kurum-b')
  assert.equal(space.ids['current-organization'].textContent, 'kurum-b')
  assert.equal(space.ids['help-organization'].textContent, 'kurum-b')
  assert.deepEqual(space.readHelpLinks().map(link => link.href), [
    'https://destek.kurum-b.example/giris',
    'https://destek.idpass.local/giris',
  ])
  assert.doesNotMatch(space.dumpDomText(), /calisan-kurum-a|kurum-a|destek\.kurum-a\.example/)

  // 3. Cancelled account chooser keeps kurum-b and still never brings back kurum-a.
  space.ids['return-from-help'].click()
  space.chooseNext(() => null)
  space.ids['switch-account'].click()
  await space.page.idle()

  assert.equal(space.ids['current-account'].textContent, 'calisan-kurum-b')
  assert.equal(space.ids['current-organization'].textContent, 'kurum-b')
  assert.match(space.ids.status.textContent, /[؀-ۿ]/)
  space.ids['open-help'].click()
  assert.doesNotMatch(space.dumpDomText(), /calisan-kurum-a|kurum-a|destek\.kurum-a\.example/)

  // 4. Switching to an organization without a custom help URL hides kurum-b's help link too.
  space.chooseNext(options => (options.prompt === 'select_account' ? hesapKayitsizKurum : null))
  space.ids['switch-account'].click()
  await space.page.idle()

  assert.equal(space.ids['current-account'].textContent, 'calisan-kurum-c')
  assert.equal(space.ids['current-organization'].textContent, 'kurum-c')
  assert.equal(space.ids['help-organization'].hidden, true)
  assert.equal(space.ids['help-organization'].textContent, '')
  assert.deepEqual(space.readHelpLinks(), [
    {
      kind: 'general',
      organization: null,
      label: 'الدعم العام',
      href: 'https://destek.idpass.local/giris',
    },
  ])
  assert.doesNotMatch(
    space.dumpDomText(),
    /calisan-kurum-a|calisan-kurum-b|destek\.kurum-a\.example|destek\.kurum-b\.example/,
  )

  // 5. After sign-out, neither previous accounts nor previous organizations remain on either screen.
  space.ids['sign-out'].click()
  await space.page.idle()

  assert.equal(space.ids['organization-summary'].hidden, true)
  assert.equal(space.ids['current-organization'].textContent, '')
  assert.deepEqual(space.readHelpLinks(), [
    {
      kind: 'general',
      organization: null,
      label: 'الدعم العام',
      href: 'https://destek.idpass.local/giris',
    },
  ])
  assert.doesNotMatch(
    space.dumpDomText(),
    /calisan-kurum-a|calisan-kurum-b|calisan-kurum-c|kurum-a|kurum-b|kurum-c/,
  )

  // 6. Session expiry while the help screen is open also clears the previous account and organization help link.
  space.chooseNext(hesapB)
  space.ids['login-kurum-b'].click()
  await space.page.idle()
  assert.equal(space.readHelpLinks()[0].href, 'https://destek.kurum-b.example/giris')

  space.expireSession()
  assert.equal(space.ids['organization-summary'].hidden, true)
  assert.equal(space.ids['help-organization'].hidden, true)
  assert.deepEqual(space.readHelpLinks().map(link => link.href), ['https://destek.idpass.local/giris'])
  assert.match(space.ids.status.textContent, /[؀-ۿ]/)
  assert.doesNotMatch(space.dumpDomText(), /calisan-kurum-b|kurum-b|destek\.kurum-b\.example/)

  space.page.close()
})

test('ID-P302 örnek kurulum gerçek dağıtım paketini kullanır ve yerel sunucu dış dosyaları vermez', async t => {
  const installed = join(app, 'node_modules/@atonota/idpass')
  assert.equal(lstatSync(installed).isSymbolicLink(), false)
  assert.equal(JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')).version, pack.version)
  const html = readFileSync(join(app, 'index.html'), 'utf8')
  const map = JSON.parse(/<script type="importmap">([\s\S]*?)<\/script>/.exec(html)[1])
  for (const [name, target] of Object.entries(map.imports)) {
    if (name === 'keycloak-js') continue
    assert.ok(existsSync(join(app, target)), `${name} paketten çözülmeli`)
  }

  const server = spawn(process.execPath, ['server.mjs'], {cwd: app, env: {...process.env, PORT: '0'}})
  t.after(() => server.kill())
  const base = await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.stdout.once('data', chunk => resolve(new URL(/http:\/\/\S+/.exec(String(chunk))[0]).origin))
  })

  const malformed = await fetch(base + '//[')
  assert.equal(malformed.status, 404)
  await malformed.body?.cancel()
  for (const path of [ACCOUNT_PATH, HELP_PATH, CALLBACK_PATH]) {
    const res = await fetch(base + path)
    assert.equal(res.status, 200, path)
    assert.equal(res.headers.get('cache-control'), 'no-store')
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff')
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer')
    const body = await res.text()
    assert.match(body, /type="importmap"/)
    assert.match(body, /button\[hidden\]\s*\{\s*display:\s*none/)
  }

  const helpMod = await fetch(base + '/node_modules/@atonota/idpass/login-help.mjs')
  assert.equal(helpMod.status, 200)
  assert.match(helpMod.headers.get('content-type'), /^text\/javascript/)
  assert.match(await helpMod.text(), /export class LoginHelp/)

  for (const forbidden of ['/server.mjs', '/package.json', '/node_modules/%2e%2e/package.json', '/node_modules/other/x.js']) {
    const res = await fetch(base + forbidden)
    assert.equal(res.status, 404, forbidden)
    await res.body?.cancel()
  }
})
