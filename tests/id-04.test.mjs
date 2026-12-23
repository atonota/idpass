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
        async updateToken() { return true },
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

test('Çıkıştan sonraki başlatma eski oturumu döndürmez', async () => {
  const {auth} = device(keycloakServer())
  await auth.start()
  await auth.logout()
  assert.equal((await auth.start()).authenticated, false)
})

test('İçerik yenilenmiş kimliğe göre açılır', async () => {
  const {adapter, auth, page} = device(keycloakServer())
  adapter.updateToken = async () => { adapter.tokenParsed.email_verified = false }
  await assert.rejects(page.open(), /Giriş gerekli/)
  assert.equal(auth.state.status, 'unverified')
  assert.equal(page.content, null)
})

test('Çıkış gecikmiş yenilemeyi geçersiz kılar', async () => {
  const {adapter, auth} = device(keycloakServer())
  await auth.start()
  const gate = Promise.withResolvers()
  adapter.updateToken = () => gate.promise
  const request = auth.authorize()
  await new Promise(resolve => setImmediate(resolve))
  await auth.logout()
  Object.assign(adapter, claims('session-1'), {authenticated: true})
  gate.resolve(true)
  await assert.rejects(request)
  await assert.rejects(auth.authorize())
  await assert.rejects(auth.refresh())
  assert.equal(auth.state.status, 'guest')
  assert.equal(auth.identity, null)
})

test('Kullanıcı değişince eski sayfanın yanıtı atılır', async () => {
  const {adapter, auth} = device(keycloakServer())
  const gate = Promise.withResolvers()
  const page = new ProtectedPage(auth, () => gate.promise)
  const load = page.open()
  await new Promise(resolve => setImmediate(resolve))
  adapter.updateToken = async () => Object.assign(adapter, claims('another'))
  await auth.refresh()
  gate.resolve('Önceki hesap')
  assert.equal(await load, null)
  assert.equal(page.content, null)
})

test('Aynı kullanıcı ikinci sayfayı açınca ilk sayfanın verisi korunur', async () => {
  const {auth, page} = device(keycloakServer())
  await page.open()
  const ticket = auth.ticket()
  const other = new ProtectedPage(auth, async () => 'İkinci sayfa')
  await other.open()
  assert.equal(page.content, 'Hesap özeti')
  assert.equal(auth.isCurrent(ticket), true)
})
