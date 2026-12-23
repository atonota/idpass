import assert from 'node:assert/strict'
import {existsSync, readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const origin = 'http://localhost:8080'
const resourcesPath = '/resources/v1/login/identity'

function parseProperties(text) {
  return Object.fromEntries(text.split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1).trim()]))
}

// Reads the brand rule from the real template, so a changed template changes this stand-in too.
function brandRule() {
  const template = read('theme/login/template.ftl')
  const attribute = template.match(/client\.attributes\["([^"]+)"\]/)?.[1]
  const prefix = template.match(/properties\["([^"]+)" \+ atBrandKey\]/)?.[1]
  const pattern = template.match(/atBrandKey\?matches\("([^"]+)"\)/)?.[1]
  assert.ok(attribute && prefix && pattern, 'template must choose the logo from the client attribute')
  assert.match(template, /src="\$\{url\.resourcesPath\}\/\$\{atBrandLogo\}"/)
  assert.doesNotMatch(template, /logoUri|logo_uri|client\.baseUrl/)
  return {attribute, prefix, key: new RegExp('^(?:' + pattern + ')$')}
}

// Stands in for Keycloak 26.8: the login page uses the registered client of the request.
class LocalKeycloak {
  realm = JSON.parse(read('keycloak.json'))
  properties = parseProperties(read('theme/login/theme.properties'))
  rule = brandRule()
  clients = new Map(this.realm.clients.map(client => [client.clientId, client]))

  registerClient(client) { this.clients.set(client.clientId, client) }

  openLogin(urlString) {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${this.realm.realm}/protocol/openid-connect/auth`)
    const client = this.clients.get(url.searchParams.get('client_id'))
    if (!client) return {status: 400, page: 'error.ftl'}
    const key = client.attributes?.[this.rule.attribute] ?? ''
    const file = this.rule.key.test(key) ? this.properties[this.rule.prefix + key] ?? '' : ''
    const name = this.realm.displayName?.trim() || this.realm.realm
    return file
      ? {status: 200, page: 'login.ftl', logo: `${resourcesPath}/${file}`, file}
      : {status: 200, page: 'login.ftl', mark: name[0].toUpperCase()}
  }

  // keycloak-js stand-in. It builds the same authorization address for its own client.
  adapter(clientId, browser, extra = {}) {
    const keycloak = this
    return {
      authServerUrl: origin, realm: this.realm.realm, clientId, authenticated: false,
      init: async () => false,
      login: async options => {
        const url = new URL(`${origin}/realms/${keycloak.realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('code_challenge_method', 'S256')
        for (const [name, value] of Object.entries(extra)) url.searchParams.set(name, value)
        browser.screen = keycloak.openLogin(url.href)
      },
    }
  }
}

async function openLogin(keycloak, clientId, extra) {
  const browser = {screen: null}
  const app = new Idpass(keycloak.adapter(clientId, browser, extra), {returnTo: 'http://localhost:5173/'})
  await app.start()
  await app.login()
  app.close()
  return browser.screen
}

test('ID-70-A iki farklı uygulama kendi logosunu gösterir', async () => {
  const keycloak = new LocalKeycloak()
  keycloak.registerClient({clientId: 'ornek-uygulama', attributes: {'idpass.brand': 'ornek'}})

  const first = await openLogin(keycloak, 'idpass-local')
  const second = await openLogin(keycloak, 'ornek-uygulama')
  assert.equal(first.logo, `${resourcesPath}/img/brands/idpass.svg`)
  assert.equal(second.logo, `${resourcesPath}/img/brands/ornek.svg`)
  assert.notEqual(first.logo, second.logo)
  for (const screen of [first, second]) {
    assert.ok(existsSync(new URL('../theme/login/resources/' + screen.file, import.meta.url)))
  }

  // Undefined client brand: the base theme mark stays.
  keycloak.registerClient({clientId: 'markasiz', attributes: {}})
  keycloak.registerClient({clientId: 'bilinmeyen', attributes: {'idpass.brand': 'yok'}})
  for (const clientId of ['markasiz', 'bilinmeyen']) {
    const screen = await openLogin(keycloak, clientId)
    assert.equal(screen.logo, undefined)
    assert.equal(screen.mark, 'I')
  }
})

test('ID-70-B istenen keyfi logo adresi harici logo eklemez', async () => {
  const keycloak = new LocalKeycloak()
  const external = 'https://saldirgan.example/logo.svg'
  keycloak.registerClient({clientId: 'adresli', attributes: {'idpass.brand': external, logoUri: external}})
  keycloak.registerClient({clientId: 'yol', attributes: {'idpass.brand': '../../evil'}})

  const screens = [
    await openLogin(keycloak, 'adresli'),
    await openLogin(keycloak, 'yol'),
    await openLogin(keycloak, 'idpass-local', {logo_uri: external, logo: external, brand: 'ornek'}),
  ]
  assert.equal(screens[0].logo, undefined)
  assert.equal(screens[1].logo, undefined)
  // The request cannot change the logo of the registered client.
  assert.equal(screens[2].logo, `${resourcesPath}/img/brands/idpass.svg`)
  for (const screen of screens) assert.doesNotMatch(JSON.stringify(screen), /saldirgan|evil/)

  // Every configured logo is a file inside this theme.
  for (const [name, file] of Object.entries(keycloak.properties)) {
    if (!name.startsWith(keycloak.rule.prefix)) continue
    assert.match(file, /^img\/brands\/[a-z0-9-]+\.svg$/)
    assert.doesNotMatch(read('theme/login/resources/' + file), /<script|href=/i)
  }
})
