import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, ProtectedPage} from '../headless.mjs'
import {fromFrappe} from '../frappe.mjs'

const returnTo = 'http://localhost:5173/'

// Each test gets its own channel prefix, so the examples stay isolated.
let area = 0
function sandbox() {
  const prefix = 'id-54-' + (++area) + ':'
  const opened = []
  const sent = []
  const tabs = name => {
    const channel = new BroadcastChannel(prefix + name)
    const post = channel.postMessage.bind(channel)
    channel.postMessage = message => { sent.push(message); post(message) }
    opened.push(channel)
    return channel
  }
  return {tabs, sent, prefix, opened}
}

// In-memory Keycloak: one SSO session shared by the tabs of one browser.
function browserTab(sub, client = {}, tabs) {
  const adapter = {
    authenticated: false,
    async init() {
      Object.assign(adapter, claims(sub), client, {token: 'token-' + sub, authenticated: true})
      if (client.clientId) adapter.tokenParsed.azp = client.clientId
      return true
    },
    async updateToken() { return true },
    login() {},
    logout() {},
    clearToken() {
      const was = adapter.authenticated
      adapter.token = undefined
      adapter.authenticated = false
      if (was) adapter.onAuthLogout?.()
    },
  }
  const auth = new Idpass(adapter, {returnTo, tabs})
  const page = new ProtectedPage(auth, async () => 'Hesap özeti')
  return {adapter, auth, page}
}

const delivered = () => new Promise(resolve => setTimeout(resolve, 20))

test('ID-54-A İki açık sekmede çıkış ikinci sekmeyi de misafire döndürür', async t => {
  const {tabs, sent, opened} = sandbox()
  const first = browserTab('user-1', {}, tabs)
  const second = browserTab('user-1', {}, tabs)
  t.after(() => { first.auth.close(); second.auth.close() })
  assert.equal(await first.page.open(), 'Hesap özeti')
  assert.equal(await second.page.open(), 'Hesap özeti')

  const notice = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Çıkış bildirimi gelmedi')), 2000)
    opened.at(-1).addEventListener('message', () => { clearTimeout(timer); resolve() }, {once: true})
  })
  await first.auth.logout()
  await notice

  assert.equal(second.auth.state.status, 'guest')
  assert.equal(second.auth.state.authenticated, false)
  assert.equal(second.adapter.authenticated, false)
  assert.equal(second.adapter.token, undefined)
  assert.equal(second.page.content, null)
  await assert.rejects(second.auth.authorize(), /Giriş gerekli/)
  await assert.rejects(second.auth.refresh(), /Giriş gerekli/)

  // Only a state event crosses the tabs. No token, subject or address.
  assert.deepEqual(sent, [{type: 'idpass:state', status: 'guest'}])
  assert.doesNotMatch(JSON.stringify(sent), /token|user-1|localhost/)
})

test('ID-54-B Başka istemciye ait olay ilgisiz oturumu kapatmaz', async t => {
  const {tabs, opened} = sandbox()
  const app = browserTab('user-1', {}, tabs)
  const other = browserTab('user-1', {clientId: 'baska-uygulama'}, tabs)
  t.after(() => { app.auth.close(); other.auth.close() })
  assert.equal(await app.page.open(), 'Hesap özeti')
  assert.equal(await other.page.open(), 'Hesap özeti')

  await other.auth.logout()
  await delivered()

  assert.equal(app.auth.state.status, 'authenticated')
  assert.equal(app.adapter.authenticated, true)
  assert.equal(app.page.content, 'Hesap özeti')

  // Malformed events on the app's own channel are ignored too.
  const own = opened[0].name
  const intruder = new BroadcastChannel(own)
  for (const message of ['guest', {type: 'idpass:state', status: 'authenticated'},
    {type: 'logout'}, {type: 'idpass:state', status: 'guest', token: 'x'}]) intruder.postMessage(message)
  intruder.close()
  await delivered()
  assert.equal(app.auth.state.status, 'authenticated')
  assert.equal(await app.page.open(), 'Hesap özeti')
})

test('Kanal adı uygulamaya göre ayrılır ve kapanınca bırakılır', async () => {
  const {tabs, opened, prefix} = sandbox()
  const a = browserTab('user-1', {}, tabs)
  const b = browserTab('user-1', {clientId: 'baska-uygulama'}, tabs)
  await a.auth.start(); await b.auth.start()
  assert.equal(opened.length, 2)
  assert.notEqual(opened[0].name, opened[1].name)
  for (const channel of opened) assert.ok(channel.name.startsWith(prefix + 'idpass:'))
  a.auth.close(); b.auth.close()
})

test('Kanal kapalıyken çıkış yine çalışır', async () => {
  const tab = browserTab('user-1', {}, false)
  await tab.page.open()
  await tab.auth.logout()
  assert.equal(tab.auth.state.status, 'guest')
  assert.throws(() => new Idpass({}, {returnTo, tabs: 'evet'}), TypeError)
})

test('Frappe bağlantısı sekme kanalını iletir', async () => {
  const {tabs, opened} = sandbox()
  const adapter = {authenticated: false, async init() {}, ...claims('user-1')}
  const auth = fromFrappe(adapter, {lang: 'tr'}, {returnTo, tabs})
  await auth.start()
  assert.equal(opened.length, 1)
  auth.close()
})
