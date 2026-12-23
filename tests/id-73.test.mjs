import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {AuthView, Idpass, LoginHelp, ThemeConfig} from '@atonota/idpass'
import {fromFrappe, themeFromFrappe} from '@atonota/idpass/frappe'
import {LoginHelp as SubpathLoginHelp} from '@atonota/idpass/login-help'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const origin = 'http://localhost:8080'

function parseProperties(text) {
  return Object.fromEntries(
    text
      .split(/\r?\n/)
      .filter(line => line && !line.startsWith('#') && line.includes('='))
      .map(line => [line.slice(0, line.indexOf('=')).trim(), line.slice(line.indexOf('=') + 1).trim()]),
  )
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
}

// Extracts the verified sign-in help rule directly from theme/login/footer.ftl and template.ftl.
function loginHelpThemeRule() {
  const template = read('theme/login/template.ftl')
  const footer = read('theme/login/footer.ftl')
  assert.match(template, /<#import "footer\.ftl" as loginFooter>/)
  assert.match(template, /<@loginFooter\.content\/>/)

  const clientAttribute = footer.match(/client\.attributes\["([^"]+)"\]/)?.[1]
  const prefix = footer.match(/properties\["([^"]+)" \+ atOrgKey\]/)?.[1]
  const defaultProperty = footer.match(/properties\["([^"]+\.default)"\]/)?.[1]
  const keyPattern = footer.match(/atOrgKey\?matches\("([^"]+)"\)/)?.[1]
  const urlPattern = footer.match(/<#assign atHelpPattern = "([^"]+)">/)?.[1]

  assert.ok(
    clientAttribute && prefix && defaultProperty && keyPattern && urlPattern,
    'footer.ftl must resolve help links from verified server records and theme.properties',
  )
  assert.match(footer, /organization\?\? && organization\.alias\?\?/)
  assert.doesNotMatch(
    footer,
    /helpUrl|help_url|help_uri|supportUri|support_uri|request\.|url\.query|param\.|login\.username/,
  )

  return {
    clientAttribute,
    prefix,
    defaultProperty,
    keyRegex: new RegExp(`^(?:${keyPattern})$`),
    urlRegex: new RegExp(`^(?:${urlPattern})$`),
  }
}

// Stands in for Keycloak 26.8 inside an isolated id-73 trial space.
// Evaluates the real theme/login/footer.ftl rule against theme/login/theme.properties.
class LocalKeycloak {
  realm = JSON.parse(read('keycloak.json'))
  properties = parseProperties(read('theme/login/theme.properties'))
  messages = {
    tr: parseProperties(read('theme/login/messages/messages_tr.properties')),
    en: parseProperties(read('theme/login/messages/messages_en.properties')),
    ar: parseProperties(read('theme/login/messages/messages_ar.properties')),
  }
  rule = loginHelpThemeRule()
  clients = new Map(this.realm.clients.map(client => [client.clientId, structuredClone(client)]))
  organizations = new Map()
  auditLog = []

  registerClient(client) {
    this.clients.set(client.clientId, structuredClone(client))
  }

  registerOrganization(alias, record = {}) {
    this.organizations.set(alias, Object.freeze({...record, alias}))
  }

  #resolveLocale(url) {
    const requested = url.searchParams.get('kc_locale') ?? url.searchParams.get('ui_locales')
    return requested && this.realm.supportedLocales.includes(requested)
      ? requested
      : this.realm.defaultLocale
  }

  openLogin(urlString, {resolvedOrganizationAlias} = {}) {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${this.realm.realm}/protocol/openid-connect/auth`)
    const clientId = url.searchParams.get('client_id')
    const client = this.clients.get(clientId)
    if (!client) return {status: 400, page: 'error.ftl', links: [], html: ''}

    const locale = this.#resolveLocale(url)
    const bundle = this.messages[locale] ?? this.messages[this.realm.defaultLocale]
    const serverOrganization = resolvedOrganizationAlias
      ? this.organizations.get(resolvedOrganizationAlias) ?? null
      : null

    let orgKey = (serverOrganization?.alias ?? '').trim()
    if (!orgKey && client.attributes) {
      orgKey = String(client.attributes[this.rule.clientAttribute] ?? '').trim()
    }

    let orgHelp = ''
    if (orgKey !== 'default' && this.rule.keyRegex.test(orgKey)) {
      const candidate = String(this.properties[this.rule.prefix + orgKey] ?? '').trim()
      if (this.rule.urlRegex.test(candidate)) orgHelp = candidate
    }

    let defaultHelp = ''
    const candidateDefault = String(this.properties[this.rule.defaultProperty] ?? '').trim()
    if (this.rule.urlRegex.test(candidateDefault)) defaultHelp = candidateDefault

    const links = []
    if (orgHelp) {
      links.push({
        id: 'at-org-login-help',
        kind: 'organization',
        organization: orgKey,
        label: bundle.atOrgLoginHelp,
        href: orgHelp,
      })
    }
    if (defaultHelp && defaultHelp !== orgHelp) {
      links.push({
        id: 'at-login-help',
        kind: 'general',
        label: bundle.atLoginHelp,
        href: defaultHelp,
      })
    }

    const itemsHtml = links
      .map(link => {
        const orgAttr = link.organization ? ` data-at-org="${escapeHtml(link.organization)}"` : ''
        return `<li><a id="${link.id}" class="at-help__link" href="${escapeHtml(link.href)}" rel="noopener noreferrer"${orgAttr} data-at-standalone>${escapeHtml(link.label)}</a></li>`
      })
      .join('')
    const html = links.length > 0
      ? `<nav id="at-login-help-nav" class="at-help" aria-label="${escapeHtml(bundle.atLoginHelpLabel)}"><ul class="at-help__list" role="list">${itemsHtml}</ul></nav>`
      : ''

    this.auditLog.push(Object.freeze({clientId, locale, organization: orgHelp ? orgKey : null}))
    return Object.freeze({
      status: 200,
      page: 'login.ftl',
      locale,
      navLabel: bundle.atLoginHelpLabel,
      organizationHelp: links.find(link => link.kind === 'organization') ?? null,
      generalHelp: links.find(link => link.kind === 'general') ?? null,
      links: Object.freeze(links),
      html,
    })
  }

  adapter(clientId, browser, {extraQuery = {}, resolvedOrganizationAlias, brokerSignIn} = {}) {
    const keycloak = this
    const issuer = `${origin}/realms/${this.realm.realm}`
    const adapter = {
      authServerUrl: origin,
      realm: this.realm.realm,
      clientId,
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        return false
      },
      async login(options = {}) {
        const url = new URL(`${origin}/realms/${keycloak.realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('code_challenge_method', 'S256')
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        if (options.idpHint) url.searchParams.set('kc_idp_hint', options.idpHint)
        for (const [name, value] of Object.entries(extraQuery)) url.searchParams.set(name, value)
        browser.lastUrl = url.href
        browser.screen = keycloak.openLogin(url.href, {resolvedOrganizationAlias})
        if (brokerSignIn) {
          const exp = Math.floor(Date.now() / 1000) + 300
          adapter.authenticated = true
          adapter.tokenParsed = {
            iss: issuer,
            sub: brokerSignIn.subject,
            azp: clientId,
            exp,
            email_verified: true,
            identity_provider: brokerSignIn.provider,
            idp_tenant: brokerSignIn.organization,
          }
          adapter.idTokenParsed = {
            iss: issuer,
            sub: brokerSignIn.subject,
            aud: clientId,
            azp: clientId,
            exp,
          }
        }
      },
      clearToken() {
        adapter.authenticated = false
        adapter.tokenParsed = undefined
        adapter.idTokenParsed = undefined
      },
      async logout() {
        adapter.clearToken()
      },
    }
    return adapter
  }
}

// Isolated trial space for id-73 so "recognized organization" and "user-supplied help address"
// never share Keycloak clients, browser state, help registries or sessions.
class Id73TrialSpace {
  constructor(spaceId) {
    this.spaceId = spaceId
    this.returnTo = `https://${spaceId}.id-73.example.test/`
    this.keycloak = new LocalKeycloak()
    this.loginHelp = LoginHelp.fromProperties(read('theme/login/theme.properties'))
    this.browser = {screen: null, lastUrl: null}
  }
}

test('ID-73-A tanınan kurum örneğinde kendi destek bağlantısı görünür ve genel destek korunur', async () => {
  assert.equal(SubpathLoginHelp, LoginHelp)
  const spaceA = new Id73TrialSpace('id-73-a')
  spaceA.keycloak.registerOrganization('ornek')
  spaceA.keycloak.registerClient({
    clientId: 'ornek-portal',
    attributes: {'idpass.organization': 'ornek', 'idpass.brand': 'ornek'},
  })

  const adapter = spaceA.keycloak.adapter('ornek-portal', spaceA.browser)
  const app = new Idpass(adapter, {
    returnTo: spaceA.returnTo,
    locale: 'tr-TR',
    loginHelp: spaceA.loginHelp,
    organization: 'ornek',
  })
  const view = app.view('light')
  assert.equal(view instanceof AuthView, true)

  await view.start()
  const helpBeforeRedirect = view.loginHelp()
  assert.equal(helpBeforeRedirect.organization, 'ornek')
  assert.equal(helpBeforeRedirect.url, 'https://destek.ornek.example/giris')
  assert.deepEqual(helpBeforeRedirect.organizationHelp, {
    kind: 'organization',
    organization: 'ornek',
    label: 'Kurum giriş yardımı',
    url: 'https://destek.ornek.example/giris',
  })
  assert.deepEqual(helpBeforeRedirect.general, {
    kind: 'general',
    label: 'Genel destek',
    url: 'https://destek.idpass.local/giris',
  })
  assert.deepEqual(
    helpBeforeRedirect.links.map(link => [link.kind, link.url]),
    [
      ['organization', 'https://destek.ornek.example/giris'],
      ['general', 'https://destek.idpass.local/giris'],
    ],
  )

  await view.login()
  assert.equal(spaceA.browser.screen.status, 200)
  assert.equal(spaceA.browser.screen.organizationHelp?.href, 'https://destek.ornek.example/giris')
  assert.equal(spaceA.browser.screen.organizationHelp?.organization, 'ornek')
  assert.equal(spaceA.browser.screen.generalHelp?.href, 'https://destek.idpass.local/giris')
  assert.match(spaceA.browser.screen.html, /id="at-org-login-help"[^>]*href="https:\/\/destek\.ornek\.example\/giris"/)
  assert.match(spaceA.browser.screen.html, /id="at-login-help"[^>]*href="https:\/\/destek\.idpass\.local\/giris"/)

  // Visual theme switch stays strictly in the visual layer without altering auth state or help links.
  view.setTheme('dark')
  assert.equal(view.theme.mode, 'dark')
  assert.deepEqual(app.state, {status: 'guest', authenticated: false})
  assert.deepEqual(view.loginHelp(), helpBeforeRedirect)

  // Server-resolved Keycloak organization context and verified corporate SSO identity also select the verified record.
  const ssoBrowser = {screen: null, lastUrl: null}
  const ssoAdapter = spaceA.keycloak.adapter('idpass-local', ssoBrowser, {
    resolvedOrganizationAlias: 'ornek',
    brokerSignIn: {subject: 'calisan-73', provider: 'microsoft', organization: 'ornek'},
  })
  const ssoApp = new Idpass(ssoAdapter, {
    returnTo: spaceA.returnTo,
    providers: ['microsoft'],
    organizations: {microsoft: ['ornek']},
    loginHelp: spaceA.loginHelp,
    locale: 'en-US',
  })
  await ssoApp.start()
  assert.equal(ssoApp.loginHelp().organization, null)
  assert.equal(ssoApp.loginHelp().url, 'https://destek.idpass.local/giris')
  await ssoApp.loginWith('microsoft')
  assert.equal(ssoApp.identity?.organization, 'ornek')
  assert.equal(ssoApp.loginHelp().organization, 'ornek')
  assert.equal(ssoApp.loginHelp().url, 'https://destek.ornek.example/giris')
  assert.equal(ssoApp.loginHelp().general.url, 'https://destek.idpass.local/giris')
  assert.equal(ssoBrowser.screen.organizationHelp?.href, 'https://destek.ornek.example/giris')
  assert.equal(ssoBrowser.screen.generalHelp?.href, 'https://destek.idpass.local/giris')

  ssoApp.close()
  view.close()
  app.close()
})

test('ID-73-B kullanıcıdan gelen yardım adresi ekrana konmaz ve yalıtılmış deneme alanında genel destek korunur', async () => {
  const spaceB = new Id73TrialSpace('id-73-b')
  // Confirms complete isolation from ID-73-A: "ornek-portal" does not exist in spaceB.
  assert.equal(spaceB.keycloak.clients.has('ornek-portal'), false)

  const injected = 'https://saldirgan.example/sahte-yardim'
  const scriptUrl = 'javascript:alert(1)'
  const traversal = '../../evil/help'

  spaceB.keycloak.registerClient({
    clientId: 'bozuk-istemci',
    attributes: {
      'idpass.organization': injected,
      helpUrl: injected,
      supportUri: injected,
    },
  })

  // 1. Untrusted query parameters and location URL during OIDC redirect to Keycloak.
  const adapter = spaceB.keycloak.adapter('idpass-local', spaceB.browser, {
    extraQuery: {
      help: injected,
      help_url: injected,
      helpUrl: injected,
      support: injected,
      support_uri: injected,
      organization: 'ornek',
    },
  })
  const app = new Idpass(adapter, {
    returnTo: spaceB.returnTo,
    loginHelp: spaceB.loginHelp,
    location: {href: `${spaceB.returnTo}?help_url=${encodeURIComponent(injected)}&organization=ornek`},
  })
  const view = app.view(ThemeConfig.LIGHT)
  await view.start()
  await view.login()

  for (const attempt of [
    view.loginHelp(),
    view.loginHelp(injected),
    view.loginHelp(scriptUrl),
    view.loginHelp(traversal),
    view.loginHelp({organization: injected}),
    view.loginHelp({organization: 'tanimsiz-kurum'}),
    view.loginHelp({helpUrl: injected, supportUrl: injected, url: injected, href: injected}),
  ]) {
    assert.equal(attempt.organization, null)
    assert.equal(attempt.organizationHelp, null)
    assert.equal(attempt.url, 'https://destek.idpass.local/giris')
    assert.deepEqual(attempt.links, [
      {
        kind: 'general',
        label: 'Genel destek',
        url: 'https://destek.idpass.local/giris',
      },
    ])
    assert.doesNotMatch(JSON.stringify(attempt), /saldirgan|javascript:|evil/)
  }

  assert.equal(spaceB.browser.screen.organizationHelp, null)
  assert.equal(spaceB.browser.screen.generalHelp?.href, 'https://destek.idpass.local/giris')
  assert.equal(spaceB.browser.screen.links.length, 1)
  assert.doesNotMatch(spaceB.browser.screen.html, /saldirgan|javascript:|evil|at-org-login-help/)

  // 2. Even if a client attribute carries a raw URL instead of a verified key, Keycloak theme rejects it.
  const badBrowser = {screen: null, lastUrl: null}
  const badApp = new Idpass(spaceB.keycloak.adapter('bozuk-istemci', badBrowser), {
    returnTo: spaceB.returnTo,
    loginHelp: spaceB.loginHelp,
  })
  await badApp.start()
  await badApp.login()
  assert.equal(badBrowser.screen.organizationHelp, null)
  assert.equal(badBrowser.screen.generalHelp?.href, 'https://destek.idpass.local/giris')
  assert.doesNotMatch(badBrowser.screen.html, /saldirgan/)
  badApp.close()

  // 3. Frappe boot data cannot inject an organization or help URL; only verified app options can.
  const untrustedBoot = {
    lang: 'ar_SA',
    desk_theme: 'Dark',
    help_url: injected,
    support_url: injected,
    organization: 'ornek',
  }
  const frappeApp = fromFrappe(
    spaceB.keycloak.adapter('idpass-local', {screen: null, lastUrl: null}),
    untrustedBoot,
    {returnTo: spaceB.returnTo, loginHelp: spaceB.loginHelp},
  )
  const frappeView = frappeApp.view(themeFromFrappe(untrustedBoot))
  assert.equal(frappeView.theme.mode, 'dark')
  const arabicHelp = frappeView.loginHelp()
  assert.equal(arabicHelp.locale, 'ar')
  assert.equal(arabicHelp.organization, null)
  assert.equal(arabicHelp.url, 'https://destek.idpass.local/giris')
  assert.doesNotMatch(JSON.stringify(arabicHelp), /saldirgan|ornek/)

  frappeView.close()
  frappeApp.close()
  view.close()
  app.close()
})

test('ID-73 tema, parola ve doğrulanmış kayıt sınırlarını korur', () => {
  const props = parseProperties(read('theme/login/theme.properties'))
  const rule = loginHelpThemeRule()
  for (const [name, value] of Object.entries(props)) {
    if (!name.startsWith(LoginHelp.PROPERTY_PREFIX)) continue
    assert.match(value, rule.urlRegex, `${name} must be a verified https:// help URL`)
  }

  for (const lang of ['tr', 'en', 'ar']) {
    const bundle = parseProperties(read(`theme/login/messages/messages_${lang}.properties`))
    for (const key of ['atLoginHelpLabel', 'atLoginHelp', 'atOrgLoginHelp']) {
      assert.ok(bundle[key], `${lang}: ${key}`)
    }
  }

  const css = read('theme/login/resources/css/identity.css')
  assert.match(css, /\.at-html a\.at-help__link\s*\{[^}]*min-block-size:\s*var\(--at-hit-target\)/)

  // Rejects non-https, embedded credentials, secret query params, theme fields and passwords.
  for (const unsafeUrl of [
    'http://destek.ornek.example/giris',
    'javascript:alert(1)',
    'data:text/html,merhaba',
    'https://kullanici:gizli@destek.ornek.example/giris',
    'https://destek.ornek.example/giris?password=gizli',
    'https://destek.ornek.example/giris?access_token=abc',
  ]) {
    assert.throws(() => new LoginHelp({general: unsafeUrl}), TypeError)
    assert.throws(
      () => new LoginHelp({general: 'https://destek.idpass.local/giris', organizations: {ornek: unsafeUrl}}),
      TypeError,
    )
  }

  assert.throws(
    () => new LoginHelp({general: 'https://destek.idpass.local/giris', theme: 'dark'}),
    {name: 'TypeError', message: 'Tema yapılandırması görsel katmanda tutulmalıdır'},
  )
  assert.throws(
    () => new LoginHelp({general: 'https://destek.idpass.local/giris', password: 'gizli'}),
    {name: 'TypeError', message: 'Arayüz parola veya kimlik bilgisi almaz'},
  )

  const help = LoginHelp.fromProperties(props)
  assert.throws(
    () => help.resolve({organization: 'ornek', password: 'gizli'}),
    {name: 'TypeError', message: 'Arayüz parola veya kimlik bilgisi almaz'},
  )
  assert.throws(
    () => help.resolve({organization: 'ornek', theme: 'light'}),
    {name: 'TypeError', message: 'Tema yapılandırması görsel katmanda tutulmalıdır'},
  )
})
