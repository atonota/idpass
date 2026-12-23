import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, ProtectedPage} from '../headless.mjs'

const returnTo = 'http://localhost:5173/'

// In-memory stand-in for Keycloak: one SSO session per browser.
function keycloakServer() {
  const sessions = new Set()
  const redirects = []
  let next = 0
  return {
    sessions, redirects,
    browser() {
      const adapter = {
        authenticated: false,
        token: undefined,
        async init() {
          const token = 'session-' + (++next)
          sessions.add(token)
          Object.assign(adapter, claims(token))
          adapter.token = token
          adapter.authenticated = true
          return true
        },
        login(options) { redirects.push({to: 'login', ...options}) },
        logout(options) {
          redirects.push({to: 'logout', idTokenHint: adapter.token, ...options})
          sessions.delete(adapter.token)
        },
        clearToken() {
          const was = adapter.authenticated
          adapter.token = undefined
          adapter.authenticated = false
          if (was) adapter.onAuthLogout?.()
        }
      }
      return adapter
    },
    page(token) {
      if (!sessions.has(token)) throw new Error('401')
      return 'Hesap özeti'
    }
  }
}

function device(server) {
  const adapter = server.browser()
  const auth = new Idpass(adapter, {returnTo})
  const page = new ProtectedPage(auth, async () => server.page(adapter.token))
  return {adapter, auth, page}
}

test('ID-04-A Çıkış yapınca korunan sayfa giriş ekranına döner', async () => {
  const server = keycloakServer()
  const first = device(server)
  const second = device(server)
  assert.equal(await first.page.open(), 'Hesap özeti')
  assert.equal(await second.page.open(), 'Hesap özeti')
  const shown = []
  first.page.subscribe(content => shown.push(content))

  await first.auth.logout()

  assert.equal(first.adapter.authenticated, false)
  assert.equal(first.adapter.token, undefined)
  assert.equal(first.auth.state.status, 'guest')
  assert.equal(first.page.content, null)
  assert.deepEqual(shown, ['Hesap özeti', null])
  const logout = server.redirects.find(r => r.to === 'logout')
  assert.equal(logout.redirectUri, returnTo)
  assert.equal(logout.idTokenHint, 'session-1')

  assert.equal(await first.page.open(), null)
  assert.deepEqual(server.redirects.at(-1), {to: 'login', redirectUri: returnTo})

  // Kapsam dışı: ikinci cihazın oturumu açık kalır.
  assert.equal(second.auth.state.authenticated, true)
  assert.equal(await second.page.open(), 'Hesap özeti')
})

test('ID-04-B Çıkıştan önceki oturumla korunan içerik alınamaz', async () => {
  const server = keycloakServer()
  const first = device(server)
  await first.page.open()
  const oldToken = first.adapter.token

  let release
  const late = new ProtectedPage(first.auth, async () => {
    const content = server.page(oldToken)
    await new Promise(resolve => { release = resolve })
    return content
  })
  const pending = late.open()
  await new Promise(resolve => setImmediate(resolve))

  await first.auth.logout()
  release()

  assert.equal(await pending, null)
  assert.equal(late.content, null)
  assert.throws(() => server.page(oldToken), /401/)
  assert.equal(first.auth.ticket(), undefined)
})

test('Sağlayıcı çıkışı hata verse de yerel oturum kapanır', async () => {
  const server = keycloakServer()
  const first = device(server)
  await first.page.open()
  first.adapter.logout = () => { throw new Error('ağ') }
  await assert.rejects(first.auth.logout())
  assert.equal(first.adapter.token, undefined)
  assert.equal(first.page.content, null)
})

test('İstemci kapanınca korunan içeriği siler', async () => {
  const first = device(keycloakServer())
  await first.page.open()
  assert.notEqual(first.page.content, null)
  first.auth.close()
  assert.equal(first.page.content, null)
  assert.equal(first.auth.ticket(), undefined)
})
