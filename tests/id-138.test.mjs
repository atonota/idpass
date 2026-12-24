import test from 'node:test'
import assert from 'node:assert/strict'
import {connectFromIssuer} from '@atonota/idpass/registration'

const issuer = 'https://login.example.org/auth/realms/demo'
const app = {issuer, clientId: 'portal', redirectUri: 'https://app.example.org/callback'}
const endpoint = issuer + '/protocol/openid-connect/'
const metadata = {issuer, authorization_endpoint: endpoint + 'auth', token_endpoint: endpoint + 'token',
  jwks_uri: endpoint + 'certs', code_challenge_methods_supported: ['S256']}

test('ID-138-A doğrulanmış alanla kod akışını başlatır', async t => {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.equal(url, issuer + '/.well-known/openid-configuration')
    assert.equal(init.redirect, 'error')
    assert.equal(init.credentials, 'omit')
    return Response.json(metadata)
  })
  class Adapter {
    constructor(config) { calls.push(config) }
    async init(options) { calls.push(options); return false }
    async login(options) { calls.push(options) }
  }
  const auth = await connectFromIssuer(app, Adapter)
  await auth.start()
  await auth.login()
  assert.deepEqual(calls, [
    {url: 'https://login.example.org/auth', realm: 'demo', clientId: 'portal'},
    {flow: 'standard', pkceMethod: 'S256', redirectUri: app.redirectUri, checkLoginIframe: false},
    {redirectUri: app.redirectUri},
  ])
  auth.close()
})

test('ID-138-B yanlış alan veya uç nokta ile istemci oluşturmaz', async t => {
  let attempts = 0
  class Adapter { constructor() { attempts++ } }
  let response
  const fetch = t.mock.method(globalThis, 'fetch', async () => response)
  for (const data of [{issuer: issuer + '/'}, {token_endpoint: 'https://other.test/token'},
    {authorization_endpoint: endpoint + 'wrong'}, {jwks_uri: null}, {code_challenge_methods_supported: ['plain']}]) {
    response = Response.json({...metadata, ...data})
    await assert.rejects(connectFromIssuer(app, Adapter), TypeError)
  }
  response = Response.json(metadata, {status: 404})
  await assert.rejects(connectFromIssuer(app, Adapter), TypeError)
  const before = fetch.mock.callCount()
  for (const options of [{issuer:'http://example.org/realms/demo'}, {issuer:issuer+'?bad'},
    {issuer:issuer+'/..'}, {issuer:'https://test@demo.org/realms/demo'}, {clientSecret:'x'}, {redirectUri:'file:///index'}]) {
    await assert.rejects(connectFromIssuer({...app, ...options}, Adapter), TypeError)
  }
  const hidden = Object.defineProperty({...app}, 'clientSecret', {value: 'x'})
  await assert.rejects(connectFromIssuer(hidden, Adapter), TypeError)
  assert.equal(fetch.mock.callCount(), before)
  assert.equal(attempts, 0)
})
