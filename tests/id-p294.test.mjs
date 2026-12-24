import assert from 'node:assert/strict'
import {generateKeyPairSync, sign} from 'node:crypto'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {crc32, deflateSync} from 'node:zlib'
import {Idpass} from '@atonota/idpass'
import {BRAND_TEXT, PlanVerifier, brandingFor, createBrandLogo, mountBrandedLogin} from '../cloud/badge.mjs'
import {AppLogos} from '../cloud/logo.mjs'
import {createLoginButton} from '../sdk/button.mjs'

// IP-U14 (ID-P294): isolated trial data only. No real account, customer or network call.
const ISSUER = 'https://cloud.idpass.example'
const ORIGIN = 'http://localhost:8080'
const RESOURCES = '/resources/v1/login/identity'
const NOW = Date.parse('2026-12-24T10:00:00.000Z')
const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
const {publicKey, privateKey} = generateKeyPairSync('ed25519')

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')

function planToken(payload, key = privateKey) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return body + '.' + sign(null, Buffer.from(body), key).toString('base64url')
}

function pngChunk(type, data = Buffer.alloc(0)) {
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data])
  const out = Buffer.alloc(12 + data.length)
  out.writeUInt32BE(data.length, 0)
  body.copy(out, 4)
  out.writeUInt32BE(crc32(body), 8 + data.length)
  return out
}

function trialPng(grey, extra = []) {
  const ihdr = Buffer.alloc(13)
  ihdr.writeUInt32BE(2, 0)
  ihdr.writeUInt32BE(2, 4)
  ihdr[8] = 8
  ihdr[9] = 6
  const row = Buffer.concat([Buffer.from([0]), Buffer.alloc(8, grey)])
  const idat = deflateSync(Buffer.concat([row, row]))
  return Buffer.concat([SIGNATURE, pngChunk('IHDR', ihdr), ...extra, pngChunk('IDAT', idat), pngChunk('IEND')])
}

function parseProperties(text) {
  return Object.fromEntries(text.split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1).trim()]))
}

function brandRule() {
  const template = read('theme/login/template.ftl')
  const attribute = template.match(/client\.attributes\["([^"]+)"\]/)?.[1]
  const prefix = template.match(/properties\["([^"]+)" \+ atBrandKey\]/)?.[1]
  const pattern = template.match(/atBrandKey\?matches\("([^"]+)"\)/)?.[1]
  assert.ok(attribute && prefix && pattern)
  return {attribute, prefix, key: new RegExp('^(?:' + pattern + ')$')}
}

function findElements(root, tag) {
  const target = tag.toUpperCase()
  const found = []
  const visit = node => {
    if (!node) return
    if (node.tagName === target) found.push(node)
    for (const child of node.children ?? []) visit(child)
  }
  visit(root)
  return found
}

// One browser context shared across sequential application visits.
function createBrowser() {
  const make = tag => {
    const attributes = new Map()
    const listeners = new Map()
    return {
      tagName: tag.toUpperCase(),
      children: [],
      textContent: '',
      setAttribute(name, value) { attributes.set(name, String(value)) },
      getAttribute(name) { return attributes.has(name) ? attributes.get(name) : null },
      hasAttribute(name) { return attributes.has(name) },
      removeAttribute(name) { attributes.delete(name) },
      appendChild(child) { this.children.push(child); return child },
      replaceChildren(...nodes) { this.children = [...nodes] },
      addEventListener(type, fn) { listeners.set(type, fn) },
      removeEventListener(type, fn) { if (!fn || listeners.get(type) === fn) listeners.delete(type) },
      dispatch(type) { listeners.get(type)?.({preventDefault() {}}) },
    }
  }
  const document = {createElement: make}
  const container = document.createElement('main')
  const data = new Map()
  const storage = {
    getItem: key => data.has(key) ? data.get(key) : null,
    setItem: (key, value) => { data.set(key, String(value)) },
    removeItem: key => { data.delete(key) },
  }
  return {document, container, storage, screen: null}
}

async function trialEnvironment() {
  const verifier = new PlanVerifier({publicKey: publicKey.export({format: 'jwk'}), issuer: ISSUER, now: () => NOW})
  const paid = new Set(['vitrin-uygulama'])
  const rawStore = new Map()
  const logos = new AppLogos({
    authorize: async ({token, application}) => token === 'deneme-yonetici' && application === 'vitrin-uygulama',
    entitled: async application => paid.has(application),
    store: {
      save: async (application, bytes) => { rawStore.set(application, Buffer.from(bytes)) },
      load: async application => rawStore.get(application) ?? null,
    },
  })
  const trackingNote = pngChunk('tEXt', Buffer.from('Comment\0https://izleme.example/piksel', 'latin1'))
  await logos.upload({
    token: 'deneme-yonetici',
    application: 'vitrin-uygulama',
    file: {name: 'vitrin.png', bytes: trialPng(0x3a, [trackingNote])},
  })

  const realm = JSON.parse(read('keycloak.json'))
  const properties = parseProperties(read('theme/login/theme.properties'))
  const rule = brandRule()
  const clients = new Map([
    ['vitrin-uygulama', {clientId: 'vitrin-uygulama', attributes: {'idpass.brand': 'ornek'}}],
    ['gunluk-ucretsiz', {clientId: 'gunluk-ucretsiz', attributes: {}}],
  ])

  const openKeycloakLogin = urlString => {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/auth`)
    const client = clients.get(url.searchParams.get('client_id'))
    if (!client) return {status: 400, page: 'error.ftl'}
    const key = client.attributes?.[rule.attribute] ?? ''
    const file = rule.key.test(key) ? properties[rule.prefix + key] ?? '' : ''
    const name = realm.displayName?.trim() || realm.realm
    return file
      ? {status: 200, page: 'login.ftl', clientId: client.clientId, logo: `${RESOURCES}/${file}`}
      : {status: 200, page: 'login.ftl', clientId: client.clientId, mark: name[0].toUpperCase()}
  }

  const connectClient = (browser, clientId, returnTo, extra = {}) => {
    const adapter = {
      authServerUrl: ORIGIN,
      realm: realm.realm,
      clientId,
      authenticated: false,
      init: async () => false,
      login: async options => {
        const url = new URL(`${ORIGIN}/realms/${realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('code_challenge_method', 'S256')
        for (const [name, value] of Object.entries(extra)) url.searchParams.set(name, value)
        browser.screen = openKeycloakLogin(url.href)
      },
    }
    const app = new Idpass(adapter, {returnTo, storage: browser.storage})
    return {adapter, app}
  }

  return {
    verifier,
    paid,
    rawStore,
    logos,
    cleanVitrinLogo: trialPng(0x3a),
    connectClient,
    tokens: {
      vitrinPaid: planToken({
        iss: ISSUER,
        tenant: 'vitrin-uygulama',
        plan: 'business',
        features: ['remove-branding'],
        exp: NOW / 1000 + 600,
      }),
      gunlukFree: planToken({
        iss: ISSUER,
        tenant: 'gunluk-ucretsiz',
        plan: 'free',
        features: [],
        exp: NOW / 1000 + 600,
      }),
    },
  }
}

test('ID-P294-A aynı tarayıcıda markalı ve ücretsiz uygulamalar sırayla açılınca her uygulama kendi izinli markasını gösterir', async () => {
  const env = await trialEnvironment()
  const browser = createBrowser()
  const expectedDataUri = 'data:image/png;base64,' + env.cleanVitrinLogo.toString('base64')

  const servedLogo = await env.logos.show('vitrin-uygulama')
  assert.equal(servedLogo.headers['Cache-Control'], 'no-store')

  // 1. Markalı (ücretli) uygulama aynı tarayıcıda açılır.
  const vitrin = env.connectClient(browser, 'vitrin-uygulama', 'http://localhost:5173/')
  await vitrin.app.start()
  const vitrinDecision = await brandingFor({
    verifier: env.verifier,
    planToken: env.tokens.vitrinPaid,
    tenant: 'vitrin-uygulama',
    logos: env.logos,
  })
  assert.equal(vitrinDecision.showBrand, false)
  assert.equal(vitrinDecision.hasLogo, true)
  assert.equal(vitrinDecision.tenant, 'vitrin-uygulama')

  const vitrinView = mountBrandedLogin({
    document: browser.document,
    container: browser.container,
    tenant: 'vitrin-uygulama',
    auth: vitrin.app,
    decision: vitrinDecision,
    createLoginButton,
  })
  assert.equal(vitrinView.badge, null)
  assert.ok(vitrinView.logo)
  assert.equal(vitrinView.logo.tagName, 'IMG')
  assert.equal(vitrinView.logo.getAttribute('data-idpass-logo'), 'vitrin-uygulama')
  assert.equal(vitrinView.logo.getAttribute('src'), expectedDataUri)
  assert.equal(vitrinView.logo.getAttribute('alt'), '')
  assert.equal(vitrinView.logo.getAttribute('aria-hidden'), 'true')
  assert.equal(vitrinView.logo.hasAttribute('tabindex'), false)
  assert.doesNotMatch(vitrinView.logo.getAttribute('src'), /izleme\.example/)
  assert.deepEqual(findElements(browser.container, 'img'), [vitrinView.logo])
  assert.deepEqual(findElements(browser.container, 'p'), [])

  vitrinView.button.element.dispatch('click')
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(browser.screen, {
    status: 200,
    page: 'login.ftl',
    clientId: 'vitrin-uygulama',
    logo: `${RESOURCES}/img/brands/ornek.svg`,
  })
  vitrin.app.close()

  // 2. Aynı tarayıcıda ardından ücretsiz uygulama açılır.
  const gunluk = env.connectClient(browser, 'gunluk-ucretsiz', 'http://localhost:5174/')
  await gunluk.app.start()
  const gunlukDecision = await brandingFor({
    verifier: env.verifier,
    planToken: env.tokens.gunlukFree,
    tenant: 'gunluk-ucretsiz',
    logos: env.logos,
  })
  assert.equal(gunlukDecision.showBrand, true)
  assert.equal(gunlukDecision.hasLogo, false)
  assert.equal(gunlukDecision.tenant, 'gunluk-ucretsiz')

  const gunlukView = mountBrandedLogin({
    document: browser.document,
    container: browser.container,
    tenant: 'gunluk-ucretsiz',
    auth: gunluk.app,
    decision: gunlukDecision,
    createLoginButton,
  })
  assert.equal(gunlukView.logo, null)
  assert.ok(gunlukView.badge)
  assert.equal(gunlukView.badge.textContent, BRAND_TEXT)
  assert.equal(gunlukView.element.children[0], gunlukView.button.element)
  assert.equal(gunlukView.element.children[1], gunlukView.badge)
  assert.deepEqual(findElements(browser.container, 'img'), [])
  assert.deepEqual(findElements(browser.container, 'p').map(node => node.textContent), ['Secured by idpass'])

  gunlukView.button.element.dispatch('click')
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(browser.screen, {
    status: 200,
    page: 'login.ftl',
    clientId: 'gunluk-ucretsiz',
    mark: 'I',
  })
  gunluk.app.close()

  // 3. Aynı tarayıcıda tekrar markalı uygulama açıldığında kendi logosunu geri alır.
  const vitrinAgain = env.connectClient(browser, 'vitrin-uygulama', 'http://localhost:5173/')
  await vitrinAgain.app.start()
  const vitrinAgainView = mountBrandedLogin({
    document: browser.document,
    container: browser.container,
    tenant: 'vitrin-uygulama',
    auth: vitrinAgain.app,
    decision: vitrinDecision,
    createLoginButton,
  })
  assert.equal(vitrinAgainView.badge, null)
  assert.equal(vitrinAgainView.logo?.getAttribute('src'), expectedDataUri)
  assert.deepEqual(findElements(browser.container, 'img'), [vitrinAgainView.logo])
  assert.deepEqual(findElements(browser.container, 'p'), [])
  vitrinAgain.app.close()
})

test('ID-P294-B ücretsiz uygulama aynı tarayıcıda diğer uygulamanın logosunu veya marka hakkını alamaz', async () => {
  const env = await trialEnvironment()
  const browser = createBrowser()

  // Önce markalı uygulama aynı tarayıcı kapsayıcısında açılır ve kendi logosunu gösterir.
  const vitrin = env.connectClient(browser, 'vitrin-uygulama', 'http://localhost:5173/')
  await vitrin.app.start()
  const vitrinDecision = await brandingFor({
    verifier: env.verifier,
    planToken: env.tokens.vitrinPaid,
    tenant: 'vitrin-uygulama',
    logos: env.logos,
  })
  mountBrandedLogin({
    document: browser.document,
    container: browser.container,
    tenant: 'vitrin-uygulama',
    auth: vitrin.app,
    decision: vitrinDecision,
    createLoginButton,
  })
  assert.equal(findElements(browser.container, 'img').length, 1)
  vitrin.app.close()

  // Ücretsiz uygulama aynı tarayıcıda önceki markalı uygulamanın karar nesnesini kullanmaya çalışır.
  const gunluk = env.connectClient(browser, 'gunluk-ucretsiz', 'http://localhost:5174/', {
    brand: 'ornek',
    logo_uri: 'https://saldirgan.example/vitrin.png',
  })
  await gunluk.app.start()
  assert.throws(() => mountBrandedLogin({
    document: browser.document,
    container: browser.container,
    tenant: 'gunluk-ucretsiz',
    auth: gunluk.app,
    decision: vitrinDecision,
    createLoginButton,
  }), /Geçersiz marka kararı/)
  // Reddedilen denemeden sonra bile önceki uygulamanın logosu ekranda kalmaz.
  assert.deepEqual(findElements(browser.container, 'img'), [])

  // İstemci kimliği farklı bir bağdaştırıcı da başka uygulamanın kararını kullanamaz.
  assert.throws(() => mountBrandedLogin({
    document: browser.document,
    auth: {clientId: 'gunluk-ucretsiz', login: async () => {}},
    decision: vitrinDecision,
    createLoginButton,
  }), /Geçersiz marka kararı/)

  // Ücretsiz uygulamanın adı altında depoda bayt bulunsa veya diğer uygulamanın imzalı jetonu gönderilse bile logo verilmez.
  env.rawStore.set('gunluk-ucretsiz', trialPng(0x77))
  for (const token of [env.tokens.vitrinPaid, env.tokens.gunlukFree, undefined]) {
    const decision = await brandingFor({
      verifier: env.verifier,
      planToken: token,
      tenant: 'gunluk-ucretsiz',
      logos: env.logos,
      request: {hideBrand: true, logo: 'https://saldirgan.example/logo.png'},
    })
    assert.equal(decision.showBrand, true)
    assert.equal(decision.hasLogo, false)
    assert.equal(createBrandLogo(browser.document, decision), null)

    const view = mountBrandedLogin({
      document: browser.document,
      container: browser.container,
      tenant: 'gunluk-ucretsiz',
      auth: gunluk.app,
      decision,
      createLoginButton,
    })
    assert.equal(view.logo, null)
    assert.equal(view.badge?.textContent, BRAND_TEXT)
    assert.deepEqual(findElements(browser.container, 'img'), [])
  }

  // Sunucuda marka hakkı sona erdiğinde eski imzalı jetonla bile logo gösterilmez.
  env.paid.delete('vitrin-uygulama')
  const revokedLogoDecision = await brandingFor({
    verifier: env.verifier,
    planToken: env.tokens.vitrinPaid,
    tenant: 'vitrin-uygulama',
    logos: env.logos,
  })
  assert.equal(revokedLogoDecision.hasLogo, false)
  assert.equal(createBrandLogo(browser.document, revokedLogoDecision), null)

  // Keycloak yönlendirmesinde eklenen brand/logo_uri parametreleri ücretsiz uygulamaya diğer uygulamanın logosunu vermez.
  await gunluk.app.login()
  assert.equal(browser.screen.logo, undefined)
  assert.equal(browser.screen.mark, 'I')
  gunluk.app.close()
})
