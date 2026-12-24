import assert from 'node:assert/strict'
import test from 'node:test'
import {AppRegistration, connect} from '@atonota/idpass/registration'

const webApp = Object.freeze({
  url: 'http://localhost:8080/',
  realm: 'idpass-local',
  clientId: 'idpass-local',
  redirectUri: 'http://localhost:5173/',
})

// Stands in for keycloak-js and the network. Each example gets its own sandbox.
function sandbox() {
  const network = []
  const adapters = []
  class Keycloak {
    constructor(config) {
      this.config = config
      adapters.push(this)
    }
    async init(options) {
      network.push(['init', this.config, options])
      return false
    }
    async login(options) { network.push(['login', options]) }
  }
  return {Keycloak, network, adapters}
}

test('id-92.test.mjs#bir: tam tanımlı web uygulamasının istemci yapılandırması okunur', async () => {
  const {Keycloak, network, adapters} = sandbox()
  assert.deepEqual(AppRegistration.read(webApp), {
    url: 'http://localhost:8080',
    realm: 'idpass-local',
    clientId: 'idpass-local',
    redirectUri: 'http://localhost:5173/',
  })
  assert.ok(Object.isFrozen(AppRegistration.read(webApp)))

  const auth = connect(webApp, Keycloak)
  assert.equal(adapters.length, 1)
  assert.deepEqual(adapters[0].config, {url: 'http://localhost:8080', realm: 'idpass-local', clientId: 'idpass-local'})
  assert.equal((await auth.start()).status, 'guest')
  await auth.login()
  assert.deepEqual(network, [
    ['init', adapters[0].config, {flow: 'standard', pkceMethod: 'S256', redirectUri: 'http://localhost:5173/', checkLoginIframe: false}],
    ['login', {redirectUri: 'http://localhost:5173/'}],
  ])
  auth.close()
})

test('id-92.test.mjs#iki: eksik uygulama kimliğinde ağ isteği başlamaz', async t => {
  const {Keycloak, network, adapters} = sandbox()
  let fetched = 0
  t.mock.method(globalThis, 'fetch', async () => { fetched++; throw new Error('ağ yok') })
  const {clientId, ...missing} = webApp
  for (const definition of [missing, {...webApp, clientId: ''}, {...webApp, clientId: '   '}]) {
    assert.throws(() => connect(definition, Keycloak), {name: 'TypeError', message: /uygulama kimliği/i})
  }
  assert.deepEqual(adapters, [])
  assert.deepEqual(network, [])
  assert.equal(fetched, 0)
})

test('id-92: dönüş adresi zorunlu ve güvenli olmalıdır', () => {
  const {Keycloak, adapters} = sandbox()
  const {redirectUri, ...missing} = webApp
  for (const definition of [
    missing,
    {...webApp, redirectUri: 'http://example.test/'},
    {...webApp, redirectUri: 'https://app.example.test/?next=/x'},
    {...webApp, url: 'http://kimlik.example.test'},
    {...webApp, realm: '../master'},
    {...webApp, clientSecret: 'private'},
    null,
  ]) {
    assert.throws(() => connect(definition, Keycloak), TypeError)
  }
  assert.deepEqual(adapters, [])
})
