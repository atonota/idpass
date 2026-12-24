import assert from 'node:assert/strict'
import {getEventListeners} from 'node:events'
import test from 'node:test'
import {connect} from '../registration.mjs'
import {claims} from './provider.mjs'

async function setup(t, options) {
  const page = new EventTarget()
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'window')
  Object.defineProperty(globalThis, 'window', {configurable: true, value: page})
  t.after(() => {
    if (previous) Object.defineProperty(globalThis, 'window', previous)
    else delete globalThis.window
  })
  const attempts = []
  class LocalProvider {
    async init() { return false }
    login() {
      const attempt = Promise.withResolvers()
      attempts.push(() => {
        Object.assign(this, claims('test-276'), {authenticated: true})
        attempt.resolve()
      })
      return attempt.promise
    }
  }
  const auth = connect({
    url: 'http://localhost:8080', realm: 'idpass-local',
    clientId: 'idpass-local', redirectUri: 'http://localhost:5173/',
  }, LocalProvider, options)
  t.after(() => auth.close())
  await auth.start()
  const login = auth.login()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(attempts.length, 1)
  const show = persisted => page.dispatchEvent(Object.assign(new Event('pageshow'), {persisted}))
  return {auth, login, attempts, show, page}
}

test('ID-P276-A normal sayfa açılışı girişi kesmez', async t => {
  const {login, attempts, show, page} = await setup(t)
  show(false)
  attempts[0]()
  assert.equal((await login).status, 'authenticated')
  assert.equal(getEventListeners(page, 'pageshow').length, 0)
})

test('ID-P276-B önbellekten geri dönüş girişi iptal eder ve yeniden giriş çalışır', async t => {
  const {auth, login, attempts, show, page} = await setup(t)
  const cancelled = assert.rejects(login, /Giriş iptal edildi/)
  show(true)
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(auth.state.status, 'cancelled')
  assert.equal(auth.state.authenticated, false)
  assert.ok(auth.state.options.includes('login'))
  await cancelled
  assert.equal(getEventListeners(page, 'pageshow').length, 0)
  const retry = auth.login()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(attempts.length, 2)
  attempts[1]()
  assert.equal((await retry).status, 'authenticated')
})

test('ID-P276 istemci kapanınca geri dönüşü izlemeyi bırakır', async t => {
  const {auth, page} = await setup(t)
  assert.equal(getEventListeners(page, 'pageshow').length, 1)
  auth.close()
  assert.equal(getEventListeners(page, 'pageshow').length, 0)
})

test('ID-P276 giriş süresi dolunca geri dönüşü izlemeyi bırakır', async t => {
  t.mock.timers.enable({apis: ['setTimeout']})
  const {login, page} = await setup(t, {loginTimeout: 2000})
  assert.equal(getEventListeners(page, 'pageshow').length, 1)
  t.mock.timers.tick(2000)
  await assert.rejects(login)
  assert.equal(getEventListeners(page, 'pageshow').length, 0)
})
