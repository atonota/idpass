import assert from 'node:assert/strict'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const returnTo = 'https://portal.example.test/'

// Each example gets its own Keycloak stand-in. Nothing is shared between them.
function provider() {
  const calls = []
  const client = {
    init: async () => false,
    login: async request => calls.push(['login', request]),
    register: async request => calls.push(['register', request]),
  }
  return {client, calls}
}

test('ID-44-A kayda açık uygulamada kayıt eylemi sunulur ve kayıt akışına gider', async () => {
  const {client, calls} = provider()
  const app = new Idpass(client, {returnTo})
  await app.start()

  assert.deepEqual(app.actions, ['login', 'register', 'resetPassword'])
  assert.ok(Object.isFrozen(app.actions))
  await app.register()

  assert.deepEqual(calls, [['register', {redirectUri: returnTo}]])
  assert.equal(calls.some(([name]) => name === 'login'), false)
  for (const [, request] of calls) {
    assert.equal(Object.keys(request).some(key => /pass|secret|token/i.test(key)), false)
  }
  app.close()
})

test('ID-44-B kapalı kayıt özelliğinde kayıt eylemi sunulmaz', async () => {
  const {client, calls} = provider()
  const app = new Idpass(client, {returnTo, registration: false})
  await app.start()

  assert.deepEqual(app.actions, ['login', 'resetPassword'])
  await assert.rejects(app.register(), /Kayıt kapalı/)
  assert.deepEqual(calls, [])
  assert.deepEqual(app.state, {status: 'guest', authenticated: false})

  const view = fromFrappe(provider().client, {lang: 'tr'}, {returnTo, registration: false})
  assert.equal(view.actions.includes('register'), false)
  view.close()
  app.close()
})

test('ID-44-B kayıt işlevi olmayan sağlayıcıda kayıt eylemi sunulmaz', async () => {
  const app = new Idpass({init: async () => false, login: async () => {}}, {returnTo})
  assert.equal(app.actions.includes('register'), false)
  await assert.rejects(app.register(), /Kayıt kapalı/)
})

test('Kayıt ayarı yalnız açık doğru ya da yanlış değeri kabul eder', () => {
  assert.throws(() => new Idpass(provider().client, {returnTo, registration: 'false'}), TypeError)
})
