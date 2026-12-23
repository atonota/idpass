import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, ProtectedPage} from '../headless.mjs'
import {claims} from './provider.mjs'

function provider(sub) {
  const calls = []
  const {tokenParsed, ...base} = claims(sub)
  const client = {
    ...base, calls, authenticated: false,
    init: async () => { calls.push('init'); return false },
    login: async () => { calls.push('login'); client.authenticated = true; client.tokenParsed = {...tokenParsed} },
    register: async () => { calls.push('register') },
    resetPassword: async () => { calls.push('resetPassword') },
    updateToken: async () => { calls.push('updateToken'); return true },
    logout: async () => { calls.push('logout'); client.authenticated = false; client.tokenParsed = undefined },
    clearToken: () => { calls.push('clearToken'); client.authenticated = false; client.tokenParsed = undefined },
  }
  return client
}

test('ID-47-A iki farklı uygulama örneği: ilk uygulamanın sonucu ikincisini etkilemez', async () => {
  const p1 = provider('user-1'), p2 = provider('user-2')
  const first = new Idpass(p1, {returnTo: 'http://localhost:5173/'})
  const second = new Idpass(p2, {returnTo: 'http://localhost:5174/'})
  const seen1 = [], seen2 = []
  first.subscribe(s => seen1.push(s.status))
  second.subscribe(s => seen2.push(s.status))
  await second.start()

  await first.login()
  assert.equal(first.state.authenticated, true)
  assert.equal(first.identity.subject, 'user-1')
  assert.equal(second.state.status, 'guest')
  assert.equal(second.identity, null)
  assert.deepEqual(seen2, ['idle', 'guest'])
  assert.equal(p2.calls.includes('login'), false)

  // A session event on the first adapter reaches only the first application.
  p1.onTokenExpired()
  assert.equal(first.state.status, 'expired')
  assert.equal(second.state.status, 'guest')

  await second.login()
  assert.equal(second.identity.subject, 'user-2')
  first.close()
  assert.equal(second.state.authenticated, true)
  assert.equal(typeof p2.onAuthLogout, 'function')
  assert.equal(seen1.includes('authenticated') && !seen1.some(s => s === undefined), true)
  assert.equal(seen2.at(-1), 'authenticated')

  // One adapter cannot serve two live applications. The newer one takes over and the older one closes.
  const shared = provider('user-3')
  const owner = new Idpass(shared, {returnTo: 'http://localhost:5175/'})
  const ownerSeen = []
  owner.subscribe(s => ownerSeen.push(s.status))
  await owner.login()
  const next = new Idpass(shared, {returnTo: 'http://localhost:5176/'})
  const nextHook = shared.onAuthLogout
  assert.equal(owner.state.status, 'closed')
  assert.deepEqual(ownerSeen, ['idle', 'guest', 'login', 'authenticated', 'closed'])
  const calls = shared.calls.length
  await assert.rejects(owner.logout(), {message: 'İstemci kapalı'})
  owner.close()
  assert.equal(shared.calls.length, calls)
  assert.equal(shared.onAuthLogout, nextHook)
  await next.start()
  assert.equal(next.state.authenticated, true)
  shared.onAuthLogout()
  assert.equal(next.state.status, 'guest')
  assert.equal(owner.state.status, 'closed')
})

test('ID-47-B kapatılmış istemci: yeni eylem kabul edilmez', async () => {
  const p = provider('user-1')
  const app = new Idpass(p, {returnTo: 'http://localhost:5173/', navigate: () => {}})
  await app.login()
  const page = new ProtectedPage(app, async () => 'gizli')
  await page.open()
  const seen = []
  app.subscribe(s => seen.push(s.status))
  app.close()
  assert.equal(page.content, null)
  const before = [...p.calls]

  for (const action of ['start', 'login', 'register', 'resetPassword', 'refresh', 'authorize', 'logout']) {
    await assert.rejects(app[action](), {message: 'İstemci kapalı'}, action)
  }
  assert.throws(() => app.subscribe(() => {}), {message: 'İstemci kapalı'})
  await assert.rejects(page.open(), {message: 'İstemci kapalı'})
  assert.deepEqual(p.calls, before)
  assert.equal(app.state.status, 'closed')
  assert.equal(app.identity, null)
  assert.equal(app.ticket(), undefined)
  assert.deepEqual(seen, ['authenticated', 'closed'])
})
