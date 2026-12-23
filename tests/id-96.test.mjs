import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {claims} from './provider.mjs'

// Each example gets its own provider and its own client. Nothing is shared between them.
function sandbox({verified, locale}) {
  const calls = []
  const token = {...claims('kisi-96', verified).tokenParsed, name: 'Ayşe Yılmaz', email: 'ayse@example.test'}
  const provider = {
    ...claims('kisi-96', verified),
    authenticated: false,
    init: async () => false,
    login: async options => { calls.push(options); provider.authenticated = true; provider.tokenParsed = token },
    register: async options => { calls.push(options) },
    updateToken: async () => true,
  }
  delete provider.tokenParsed
  const app = new Idpass(provider, {
    returnTo: 'http://localhost:5173/', locale,
    scopes: {
      profile: {required: true, purpose: 'Siparişte adınızı gösteririz.'},
      email: {required: false},
    },
  })
  return {app, calls, provider}
}

test('ID-96-A ad ve isteğe bağlı e-posta', async () => {
  const {app, calls} = sandbox({verified: true})
  const before = app.disclosure()
  assert.deepEqual(before, {
    required: [{scope: 'profile', label: 'Adınız ve soyadınız', requirement: 'Zorunlu', purpose: 'Siparişte adınızı gösteririz.'}],
    optional: [{scope: 'email', label: 'E-posta adresiniz', requirement: 'İsteğe bağlı', purpose: 'Uygulama size e-posta ile ulaşır.'}],
  })
  assert.ok(Object.isFrozen(before) && Object.isFrozen(before.required[0]))
  assert.equal(app.sharedData(), null)
  await app.login()
  await app.register()
  assert.deepEqual(calls.map(c => c.scope), ['profile email', 'profile email'])
  assert.equal(app.state.status, 'authenticated')
  assert.deepEqual(app.sharedData(), {name: 'Ayşe Yılmaz', email: 'ayse@example.test'})
  assert.equal(new Idpass({}, {returnTo: 'http://localhost:5173/', locale: 'en', scopes: {email: {required: false}}})
    .disclosure().optional[0].label, 'Your email address')
})

test('ID-96-B onaylanmamış e-posta', async () => {
  const {app, provider} = sandbox({verified: false})
  await app.login()
  assert.equal(app.state.status, 'authenticated')
  const shared = app.sharedData()
  assert.deepEqual(shared, {name: 'Ayşe Yılmaz'})
  assert.equal('email' in shared, false)
  assert.ok(!JSON.stringify(app.state).includes('ayse@'))
  provider.tokenParsed.email_verified = 'true'
  assert.equal('email' in app.sharedData(), false)
})

test('ID-96 zorunlu e-posta onaysızsa giriş tamamlanmaz', async () => {
  const provider = {...claims('kisi-96', false), authenticated: true, init: async () => true}
  const app = new Idpass(provider, {returnTo: 'http://localhost:5173/', scopes: {email: {required: true}}})
  await app.start()
  assert.equal(app.state.status, 'unverified')
  assert.equal(app.sharedData(), null)
})

test('ID-96 bilinmeyen veya bozuk kapsam reddedilir', () => {
  for (const scopes of [{phone: {required: true}}, {email: {required: 'evet'}}, {email: {required: true, purpose: ''}}, []]) {
    assert.throws(() => new Idpass({}, {returnTo: 'http://localhost:5173/', scopes}), TypeError)
  }
})
