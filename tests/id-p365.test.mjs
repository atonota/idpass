// ID-P365 (SIZE-ID-08): theme/login/resources/css/identity.css is split by responsibility.
// A verifies the 999-line limit, responsibility split, theme.properties wiring and template output.
// B exercises the product entry points in an isolated size_id_08 trial with two separate companies
// and an unauthorized role, using an in-memory Keycloak stand-in without live network calls.
import assert from 'node:assert/strict'
import {existsSync, readFileSync, readdirSync} from 'node:fs'
import {join} from 'node:path'
import test from 'node:test'
import {fileURLToPath} from 'node:url'
import {Idpass} from '@atonota/idpass'
import {
  ADMIN_ROLE,
  IdentityConfigManager,
  MemoryConfigChangeLog,
  REDACTED,
  identityConfigHandler,
} from '@atonota/idpass/config-audit'
import {LoginHelp} from '@atonota/idpass/login-help'

const ROOT = fileURLToPath(new URL('../', import.meta.url))
const CSS_DIR = join(ROOT, 'theme/login/resources/css')
const MAX_LINES = 999
const ORIGIN = 'https://id.size-id-08.example.test'
const REALM = 'size_id_08'
const ISSUER = `${ORIGIN}/realms/${REALM}`
const RESOURCES_PATH = '/resources/size-id-08/login/identity'

const read = relativePath => readFileSync(join(ROOT, relativePath), 'utf8')

function countLines(text) {
  if (text.length === 0) return 0
  return text.split('\n').length - (text.endsWith('\n') ? 1 : 0)
}

function parseProperties(text) {
  return Object.fromEntries(
    text
      .split(/\r?\n/)
      .filter(line => line && !line.startsWith('#') && line.includes('='))
      .map(line => [line.slice(0, line.indexOf('=')).trim(), line.slice(line.indexOf('=') + 1).trim()]),
  )
}

function renderStyleLinks(templateText, stylesProperty, resourcesPath) {
  assert.match(
    templateText,
    /<#list properties\.styles\?split\(' '\) as style>\s*<link href="\$\{url\.resourcesPath\}\/\$\{style\}" rel="stylesheet" \/>\s*<\/#list>/,
  )
  return stylesProperty
    .split(/\s+/)
    .filter(Boolean)
    .map(style => `<link href="${resourcesPath}/${style}" rel="stylesheet" />`)
}

test('ID-P365-A identity.css ve parçaları 999 satırı aşmaz, sorumluluklar ve tema bağlantısı korunur', () => {
  const cssFiles = readdirSync(CSS_DIR).filter(name => name.endsWith('.css')).sort()
  assert.deepEqual(
    cssFiles,
    ['identity-focus.css', 'identity-layout.css', 'identity-screens.css', 'identity.css'],
    'identity.css sorumluluklarına göre bölünmedi',
  )
  for (const file of cssFiles) {
    const lines = countLines(readFileSync(join(CSS_DIR, file), 'utf8'))
    assert.ok(lines > 0 && lines <= MAX_LINES, `${file}: ${lines} satır`)
  }

  const props = parseProperties(read('theme/login/theme.properties'))
  const styles = props.styles.split(/\s+/).filter(Boolean)
  assert.deepEqual(styles, [
    'css/base.css',
    'css/identity.css',
    'css/identity-layout.css',
    'css/identity-screens.css',
    'css/identity-focus.css',
  ])
  for (const style of styles.slice(1)) {
    assert.ok(existsSync(join(ROOT, 'theme/login/resources', style)), `${style} eksik`)
  }

  const links = renderStyleLinks(read('theme/login/template.ftl'), props.styles, RESOURCES_PATH)
  assert.equal(links.length, 5)
  assert.equal(links[0], `<link href="${RESOURCES_PATH}/css/base.css" rel="stylesheet" />`)
  assert.equal(links[1], `<link href="${RESOURCES_PATH}/css/identity.css" rel="stylesheet" />`)

  const coreCss = read('theme/login/resources/css/identity.css')
  const layoutCss = read('theme/login/resources/css/identity-layout.css')
  const screensCss = read('theme/login/resources/css/identity-screens.css')
  const focusCss = read('theme/login/resources/css/identity-focus.css')

  // Core stylesheet keeps generated design tokens, typography, forms, buttons and live region.
  assert.match(coreCss, /\/\* tokens:start \*\/[\s\S]*\/\* tokens:end \*\//)
  assert.match(coreCss, /@font-face\s*\{[\s\S]*Outfit Variable/)
  assert.match(coreCss, /\.at-html \.at-c-form-control\s*\{/)
  assert.match(coreCss, /\.at-html \.at-c-button\s*\{/)
  assert.match(coreCss, /\.at-html a\.at-help__link\s*\{/)
  assert.match(coreCss, /\.at-html \.at-c-login__main > \.at-locale\s*\{/)
  assert.match(coreCss, /\.at-announce\s*\{/)

  // Layout stylesheet owns page frame, brand mark/logo, card container and attempted account header.
  assert.match(layoutCss, /\.at-html body\s*\{/)
  assert.match(layoutCss, /#at-header-wrapper\.at-brand\s*\{/)
  assert.match(layoutCss, /\.at-brand__logo\s*\{/)
  assert.match(layoutCss, /\.at-c-login__main\s*\{/)
  assert.match(layoutCss, /\.at-attempted\s*\{/)
  assert.match(layoutCss, /\[data-page-id="login-login-reset-password"\]/)

  // Screens stylesheet owns recovery codes, logout scopes, alerts, authenticator choices and passkey list.
  assert.match(screensCss, /\.at-html #kc-recovery-codes-list\s*\{/)
  assert.match(screensCss, /\.at-html \.at-logout-scopes\s*\{/)
  assert.match(screensCss, /\.at-html \.at-c-alert\s*\{/)
  assert.match(screensCss, /\.at-choice\s*\{/)
  assert.match(screensCss, /\.at-html \.at-c-data-list\s*\{/)
  assert.match(screensCss, /\.kc-qr-code img\s*\{/)

  // Focus stylesheet owns keyboard focus indicators and startup/reduced motion transitions.
  assert.match(focusCss, /html\[data-at-focus="keyboard"\]/)
  assert.match(focusCss, /var\(--at-focus-bar\)/)
  assert.match(focusCss, /@media \(forced-colors: active\)/)
  assert.match(focusCss, /:root:not\(\[data-at-motion\]\)/)
  assert.match(focusCss, /@media \(prefers-reduced-motion: reduce\)/)

  for (const [name, content] of [
    ['identity.css', coreCss],
    ['identity-layout.css', layoutCss],
    ['identity-screens.css', screensCss],
    ['identity-focus.css', focusCss],
  ]) {
    assert.doesNotMatch(content, /pf-v5-|pf-m-|\.login-pf(?![A-Za-z0-9_-])/, name)
  }
})

function createSizeId08Sandbox() {
  const baseProps = parseProperties(read('theme/login/theme.properties'))
  const propertiesText = [
    read('theme/login/theme.properties'),
    'atLoginHelp.size-id-08-a=https://destek.size-id-08-a.example.test/giris',
    'atLoginHelp.size-id-08-b=https://destek.size-id-08-b.example.test/giris',
  ].join('\n')
  const props = parseProperties(propertiesText)
  const templateText = read('theme/login/template.ftl')
  const footerText = read('theme/login/footer.ftl')
  assert.match(footerText, /client\.attributes\["idpass\.organization"\]/)

  const clients = new Map([
    [
      'portal-a',
      {
        clientId: 'portal-a',
        attributes: {'idpass.brand': 'idpass', 'idpass.organization': 'size-id-08-a'},
      },
    ],
    [
      'portal-b',
      {
        clientId: 'portal-b',
        attributes: {'idpass.brand': 'ornek', 'idpass.organization': 'size-id-08-b'},
      },
    ],
  ])

  const accounts = new Map([
    ['token-admin-a', {id: 'admin-a', roles: [ADMIN_ROLE], company: 'size-id-08-a'}],
    ['token-admin-b', {id: 'admin-b', roles: [ADMIN_ROLE], company: 'size-id-08-b'}],
    ['token-member-a', {id: 'member-a', roles: ['idpass-member'], company: 'size-id-08-a'}],
  ])
  const byId = new Map([...accounts.values()].map(account => [account.id, account]))
  const providers = new Map([
    [
      'size-id-08-a-sso',
      {alias: 'size-id-08-a-sso', providerId: 'oidc', enabled: true, config: {clientSecret: 'sec-a-1'}},
    ],
    [
      'size-id-08-b-sso',
      {alias: 'size-id-08-b-sso', providerId: 'oidc', enabled: true, config: {clientSecret: 'sec-b-1'}},
    ],
  ])
  let realmRecord = {realm: REALM, ssoSessionIdleTimeout: 1800, ssoSessionMaxLifespan: 36000}

  return {
    baseProps,
    loginHelp: LoginHelp.fromProperties(propertiesText),
    openAdapter(clientId, browser) {
      return {
        authServerUrl: ORIGIN,
        realm: REALM,
        clientId,
        authenticated: false,
        async init() {
          return false
        },
        async login(options = {}) {
          const authUrl = new URL(`${ISSUER}/protocol/openid-connect/auth`)
          authUrl.searchParams.set('client_id', clientId)
          authUrl.searchParams.set('redirect_uri', options.redirectUri)
          const client = clients.get(clientId)
          const brandKey = client?.attributes?.['idpass.brand'] ?? ''
          const orgKey = client?.attributes?.['idpass.organization'] ?? ''
          const logoFile = props[`atBrandLogo.${brandKey}`] ?? null
          const styleLinks = renderStyleLinks(templateText, baseProps.styles, RESOURCES_PATH)
          const combinedCss = baseProps.styles
            .split(/\s+/)
            .slice(1)
            .map(style => read(`theme/login/resources/${style}`))
            .join('\n')
          browser.screen = {
            url: authUrl.href,
            brandLogo: logoFile ? `${RESOURCES_PATH}/${logoFile}` : null,
            orgHelpUrl: props[`atLoginHelp.${orgKey}`] ?? null,
            defaultHelpUrl: props['atLoginHelp.default'],
            styleLinks,
            combinedCss,
          }
        },
      }
    },
    keycloakAdmin: {
      issuer: ISSUER,
      accounts: byId,
      providers,
      async accountOf(token) {
        return accounts.get(token)?.id ?? null
      },
      async signInMethods() {
        return ['pwd', 'otp']
      },
      async realmRoles(id) {
        return byId.get(id)?.roles ?? []
      },
      async user(id) {
        return byId.has(id) ? {id, enabled: true} : null
      },
      async realm() {
        return structuredClone(realmRecord)
      },
      async updateRealm(next) {
        realmRecord = structuredClone(next)
      },
      async identityProvider(alias) {
        if (!providers.has(alias)) throw new Error('404')
        return structuredClone(providers.get(alias))
      },
      async updateIdentityProvider(alias, next) {
        providers.set(alias, structuredClone(next))
      },
    },
  }
}

test('ID-P365-B size_id_08 iki ayrı şirket ve yetkisiz rol bölünmüş tema ve sözleşme sınırını korur', async () => {
  const sandbox = createSizeId08Sandbox()

  const browserA = {screen: null}
  const appA = new Idpass(sandbox.openAdapter('portal-a', browserA), {
    returnTo: 'https://app-a.size-id-08.example.test/',
    locale: 'tr-TR',
    loginHelp: sandbox.loginHelp,
    organization: 'size-id-08-a',
  })
  const viewA = appA.view('light')
  await viewA.start()
  assert.equal(viewA.loginHelp().url, 'https://destek.size-id-08-a.example.test/giris')
  await appA.login()
  viewA.close()
  appA.close()

  const browserB = {screen: null}
  const appB = new Idpass(sandbox.openAdapter('portal-b', browserB), {
    returnTo: 'https://app-b.size-id-08.example.test/',
    locale: 'tr-TR',
    loginHelp: sandbox.loginHelp,
    organization: 'size-id-08-b',
  })
  const viewB = appB.view('dark')
  await viewB.start()
  assert.equal(viewB.loginHelp().url, 'https://destek.size-id-08-b.example.test/giris')
  await appB.login()
  viewB.close()
  appB.close()

  assert.equal(browserA.screen.brandLogo, `${RESOURCES_PATH}/img/brands/idpass.svg`)
  assert.equal(browserB.screen.brandLogo, `${RESOURCES_PATH}/img/brands/ornek.svg`)
  assert.equal(browserA.screen.orgHelpUrl, 'https://destek.size-id-08-a.example.test/giris')
  assert.equal(browserB.screen.orgHelpUrl, 'https://destek.size-id-08-b.example.test/giris')
  assert.notEqual(browserA.screen.orgHelpUrl, browserB.screen.orgHelpUrl)

  for (const screen of [browserA.screen, browserB.screen]) {
    assert.equal(screen.styleLinks.length, 5)
    assert.match(screen.combinedCss, /\.at-brand__logo\s*\{/)
    assert.match(screen.combinedCss, /\.at-c-login__main\s*\{/)
    assert.match(screen.combinedCss, /\.at-html a\.at-help__link\s*\{/)
    assert.match(screen.combinedCss, /\.at-html \.at-c-alert\s*\{/)
    assert.match(screen.combinedCss, /:root:not\(\[data-at-motion\]\)/)
  }

  // Account and membership come from IDPass; each company admin only manages their own provider.
  const store = new MemoryConfigChangeLog()
  const manager = new IdentityConfigManager({
    keycloak: sandbox.keycloakAdmin,
    store,
    timeZone: 'UTC',
    idPrefix: 'size-id-08',
    now: () => Date.UTC(2026, 11, 29, 0, 30),
    authorize: async (actor, operation) => {
      const company = sandbox.keycloakAdmin.accounts.get(actor.subject)?.company
      return operation.action === 'update-provider' && operation.alias === `${company}-sso`
    },
  })
  const handler = identityConfigHandler(manager)
  const call = (token, method, path, body) =>
    handler(
      new Request(`${ORIGIN}/admin/identity-config${path}`, {
        method,
        headers: {authorization: `Bearer ${token}`, 'content-type': 'application/json'},
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    )

  const ownA = await call('token-admin-a', 'PUT', '/providers/size-id-08-a-sso', {
    config: {clientSecret: 'sec-a-2'},
  })
  assert.equal(ownA.status, 200)
  const ownABody = await ownA.json()
  assert.deepEqual(ownABody.entry.changes, [
    {setting: 'config.clientSecret', redacted: true, previous: REDACTED, next: REDACTED},
  ])

  const crossAB = await call('token-admin-a', 'PUT', '/providers/size-id-08-b-sso', {
    config: {clientSecret: 'hijack'},
  })
  assert.equal(crossAB.status, 403)
  assert.equal(sandbox.keycloakAdmin.providers.get('size-id-08-b-sso').config.clientSecret, 'sec-b-1')

  const ownB = await call('token-admin-b', 'PUT', '/providers/size-id-08-b-sso', {
    config: {clientSecret: 'sec-b-2'},
  })
  assert.equal(ownB.status, 200)

  const crossBA = await call('token-admin-b', 'PUT', '/providers/size-id-08-a-sso', {
    config: {clientSecret: 'hijack'},
  })
  assert.equal(crossBA.status, 403)
  assert.equal(sandbox.keycloakAdmin.providers.get('size-id-08-a-sso').config.clientSecret, 'sec-a-2')

  // Unauthorized member role and unauthenticated requests are rejected.
  assert.equal(
    (await call('token-member-a', 'PUT', '/providers/size-id-08-a-sso', {enabled: false})).status,
    403,
  )
  assert.equal((await call('token-member-a', 'GET', '/history')).status, 403)
  assert.equal((await call('invalid-token', 'GET', '/history')).status, 401)
})
