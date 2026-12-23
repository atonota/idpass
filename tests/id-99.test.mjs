import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {DesktopLogin} from '../desktop.mjs'
import {claims} from './provider.mjs'

// Each window owns its own keycloak-js adapter, Idpass client and loopback flow.
// The system browser is represented by fetch calls to the loopback address.
function windowFixture(name, {timeoutMs, opening} = {}) {
  const opened = [], resumed = [], inits = []
  let browserOpened
  const browser = new Promise(resolve => { browserOpened = resolve })
  const provider = {
    ...claims('user-' + name),
    authenticated: false,
    init: async config => { inits.push(config); return false },
    login: async () => { throw new Error('Gömülü görünüm kullanılmamalı') },
    createLoginUrl: async options => 'http://localhost:8080/realms/idpass-local/protocol/openid-connect/auth?' +
      new URLSearchParams({client_id: 'idpass-local', redirect_uri: options.redirectUri, state: 'state-' + name,
        response_mode: 'query', response_type: 'code', scope: 'openid',
        code_challenge: 'challenge', code_challenge_method: 'S256'}),
  }
  const desktop = new DesktopLogin({
    timeoutMs,
    openBrowser: url => { opened.push(url); browserOpened(url); return opening },
    // The window hands the callback to its keycloak-js adapter, which exchanges the code with PKCE.
    resume: url => { resumed.push(url); provider.authenticated = true },
  })
  const app = new Idpass(provider, {returnTo: 'http://localhost:5173/', desktop})
  return {app, provider, opened, resumed, inits, browser}
}

const callback = (url, query) => {
  const target = new URL(new URL(url).searchParams.get('redirect_uri'))
  target.search = new URLSearchParams(query).toString()
  return target.href
}

async function assertClosed(url) {
  const target = new URL(url).searchParams.get('redirect_uri')
  await assert.rejects(fetch(target, {signal: AbortSignal.timeout(2000)}))
}

test('ID-99-A tek masaüstü giriş işlemi sonucu doğru pencereye ulaştırır', async () => {
  const first = windowFixture('a'), second = windowFixture('b')
  await Promise.all([first.app.start(), second.app.start()])
  assert.equal(first.inits[0].responseMode, 'query')

  const login = first.app.login()
  const url = await first.browser
  const redirect = new URL(new URL(url).searchParams.get('redirect_uri'))
  assert.equal(redirect.hostname, '127.0.0.1')
  assert.notEqual(redirect.port, '')
  assert.equal(new URL(url).searchParams.get('code_challenge_method'), 'S256')

  // A second login while the first is waiting reuses the same flow.
  assert.equal(first.app.login(), login)

  // Wrong state, wrong path and the other window's state do not end the flow.
  for (const target of [
    callback(url, {state: 'state-b', code: 'abc'}),
    callback(url, {state: 'baska', code: 'abc'}),
    callback(url, {state: 'state-a'}),
    redirect.origin + '/baska?state=state-a&code=abc',
  ]) {
    const response = await fetch(target)
    assert.ok(response.status >= 400, target)
    await response.text()
  }
  assert.deepEqual(first.resumed, [])

  const done = await fetch(callback(url, {state: 'state-a', code: 'abc'}))
  assert.equal(done.status, 200)
  assert.equal(done.headers.get('cache-control'), 'no-store')
  assert.doesNotMatch(await done.text(), /abc/)

  assert.deepEqual(await login, {status: 'authenticated', authenticated: true})
  assert.deepEqual(first.resumed, [callback(url, {state: 'state-a', code: 'abc'})])
  assert.deepEqual(second.resumed, [])
  assert.deepEqual(second.opened, [])
  assert.equal(second.app.state.status, 'guest')
  assert.deepEqual(first.app.identity, {issuer: 'http://localhost:8080/realms/idpass-local', subject: 'user-a'})
  await assertClosed(url)
  first.app.close()
  second.app.close()
})

test('ID-99-B iptal edilen giriş dinleyiciyi açık bırakmaz', async () => {
  // The application cancels the waiting sign-in.
  const cancelled = windowFixture('b1')
  const login = cancelled.app.login()
  const url = await cancelled.browser
  cancelled.app.cancelLogin()
  assert.deepEqual(await login, {status: 'guest', authenticated: false})
  assert.deepEqual(cancelled.resumed, [])
  await assertClosed(url)

  // The person presses "Cancel" in Keycloak, which returns an error to the loopback address.
  const denied = windowFixture('b2')
  const deniedLogin = denied.app.login()
  const deniedUrl = await denied.browser
  const response = await fetch(callback(deniedUrl, {state: 'state-b2', error: 'access_denied'}))
  assert.equal(response.status, 200)
  await response.text()
  assert.deepEqual(await deniedLogin, {status: 'guest', authenticated: false})
  assert.deepEqual(denied.resumed, [])
  await assertClosed(deniedUrl)

  // The browser never returns. The listener closes after the time limit.
  const abandoned = windowFixture('b3', {timeoutMs: 50})
  const abandonedLogin = abandoned.app.login()
  const abandonedUrl = await abandoned.browser
  assert.deepEqual(await abandonedLogin, {status: 'guest', authenticated: false})
  await assertClosed(abandonedUrl)

  // Closing the window ends the flow too.
  const closed = windowFixture('b4')
  const closedLogin = closed.app.login()
  const closedUrl = await closed.browser
  closed.app.close()
  await closedLogin
  await assertClosed(closedUrl)

  // The system browser cannot be opened.
  let port
  const broken = new DesktopLogin({
    openBrowser: url => { port = new URL(url).searchParams.get('redirect_uri'); throw new Error('açılamadı') },
    resume: () => {},
  })
  const failed = new Idpass({...windowFixture('b5').provider}, {returnTo: 'http://localhost:5173/', desktop: broken})
  await assert.rejects(failed.login(), {message: 'Kimlik işlemi tamamlanamadı'})
  await assert.rejects(fetch(port, {signal: AbortSignal.timeout(2000)}))

  // A login address that does not return to the loopback listener is refused before the browser opens.
  const wrong = windowFixture('b6')
  wrong.provider.createLoginUrl = async () => 'https://evil.example.com/realms/x/protocol/openid-connect/auth?redirect_uri=http://127.0.0.1:1/callback'
  await assert.rejects(wrong.app.login())
  assert.deepEqual(wrong.opened, [])
})

test('Pencere kapandıktan sonra tarayıcı giriş sonucunu kullanamaz', async () => {
  const pending = Promise.withResolvers()
  const win = windowFixture('delayed', {opening: pending.promise})
  const attempt = win.app.login().catch(() => {})
  const url = await win.browser
  const response = await fetch(callback(url, {state: 'state-delayed', code: 'example'}))
  assert.equal(response.status, 200)
  win.app.close()
  pending.resolve()
  await attempt
  assert.deepEqual(win.resumed, [])
})
