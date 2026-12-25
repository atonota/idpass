// ID-P246: examples/login-audit shows the safe sign-in log from the packed fromFrappe client.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {cpSync, existsSync, mkdtempSync, readFileSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {after, test} from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const work = mkdtempSync(join(tmpdir(), 'id-p246-example-'))
after(() => rmSync(work, {recursive: true, force: true}))
function npm(cwd, ...args) {
  return execFileSync('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'],
    {cwd, encoding: 'utf8'})
}
const [pack] = JSON.parse(npm(root, 'pack', '--pack-destination', work, '--json'))
const app = join(work, 'app')
cpSync(join(root, 'examples/login-audit'), app, {recursive: true, filter: path => !path.includes('node_modules')})
// keycloak-js is replaced by a test provider, so it is not downloaded here.
npm(app, 'install', '--legacy-peer-deps', join(work, pack.filename))
const {mountAudit, AUDIT_KEY} = await import(pathToFileURL(join(app, 'page.mjs')))

// Marked trial values. None of them may reach the page, the storage or the application log.
const MARK = 'DENEME-P246'
const requestId = '7c1e5a40-9b2d-4f6e-8a31-2d4c6b8e0f46'
const origin = 'http://localhost:5173'
const config = {url: 'http://localhost:8080', realm: 'idpass-local', clientId: 'idpass-local'}

function element() {
  return Object.assign(new EventTarget(), {
    hidden: false, textContent: '', children: [], dataset: {},
    setAttribute() {}, removeAttribute() {},
    append(...children) { this.children.push(...children) },
    replaceChildren(...children) { this.children = children },
  })
}

function store() {
  const items = new Map()
  return {
    items,
    getItem: key => items.get(key) ?? null,
    setItem: (key, value) => items.set(key, String(value)),
    removeItem: key => items.delete(key),
  }
}

function text(node) {
  return [node.textContent, ...node.children.map(text)].join(' ')
}

// One browser tab on the example page. callback decides what Keycloak returns on load.
function tab(href, storage, callback) {
  const ids = {status: element(), 'sign-in': element(), audit: element(), empty: element()}
  const location = {url: new URL(href), get href() { return this.url.href }, get origin() { return this.url.origin }}
  const window = {
    location,
    history: {state: null, replaceState(state, title, url) { location.url = new URL(url, location.url) }},
    document: {getElementById: id => ids[id], createElement: () => element()},
  }
  class Provider {
    constructor({url, realm, clientId}) { Object.assign(this, {authServerUrl: url, realm, clientId, authenticated: false}) }
    async init() { return callback(this) }
    login() { return new Promise(() => {}) }
    async logout() {}
    async updateToken() { return false }
    clearToken() {}
  }
  const log = []
  const page = mountAudit(Provider, {config, boot: {lang: 'tr'}, window, storage, log: entry => log.push(entry)})
  return {...ids, page, log}
}

function signedIn(provider) {
  provider.authenticated = true
  provider.token = MARK + '-erisim'
  provider.refreshToken = MARK + '-yenileme'
  provider.sessionId = MARK + '-oturum'
  provider.tokenParsed = {
    sub: 'kullanici-p246', iss: config.url + '/realms/' + config.realm, azp: config.clientId,
    exp: Math.floor(Date.now() / 1000) + 300, email_verified: true,
    jti: 'onrtac:' + requestId, sid: MARK + '-oturum', session_state: MARK + '-oturum',
  }
  return true
}

function assertClean(page, storage) {
  assert.ok(!text(page.audit).includes(MARK), 'sayfa işaretli değer göstermemeli')
  assert.ok(!JSON.stringify(page.log).includes(MARK), 'uygulama kaydı işaretli değer taşımamalı')
  assert.ok(![...storage.items.values()].join(' ').includes(MARK), 'depo işaretli değer taşımamalı')
}

test('ID-P246 örnek paketteki fromFrappe yolunu kullanır', () => {
  const source = readFileSync(join(app, 'page.mjs'), 'utf8')
  assert.match(source, /from '@atonota\/idpass\/frappe'/)
  const html = readFileSync(join(app, 'index.html'), 'utf8')
  const map = JSON.parse(/<script type="importmap">([\s\S]*?)<\/script>/.exec(html)[1])
  for (const [name, target] of Object.entries(map.imports)) {
    if (name === 'keycloak-js') continue
    assert.ok(existsSync(join(app, target)), name + ' paketten çözülmeli')
  }
})

test('ID-P246 örnek A başarılı giriş istek numarasıyla görünür, oturum bilgisi görünmez', async () => {
  const storage = store()
  const page = tab(origin + '/#state=deneme&code=' + MARK, storage, signedIn)
  await page.page.ready
  assert.equal(page.page.auth.state.status, 'authenticated')
  assert.deepEqual(page.log, [{code: 'login_succeeded', transactionId: requestId}])
  assert.equal(page.audit.children.length, 1)
  assert.equal(page.audit.children[0].dataset.result, 'success')
  assert.match(text(page.audit), /Giriş başarılı/)
  assert.match(text(page.audit), new RegExp(requestId))
  assert.equal(page.empty.hidden, true)
  assertClean(page, storage)
  page.page.auth.close()
})

test('ID-P246 örnek B hatalı giriş hata koduyla görünür, parola ve oturum bilgisi görünmez', async () => {
  const storage = store()
  const page = tab(origin + '/#error=server_error&state=deneme', storage, () => Promise.reject({
    error: 'server_error', error_description: MARK + '-parola', transactionId: requestId,
    session_state: MARK + '-oturum', headers: {Authorization: 'Bearer ' + MARK},
  }))
  await page.page.ready
  assert.equal(page.page.auth.state.status, 'error')
  assert.deepEqual(page.log, [{code: 'server_error', transactionId: requestId}])
  assert.equal(page.audit.children[0].dataset.result, 'failure')
  assert.match(text(page.audit), /Giriş başarısız/)
  assert.match(text(page.audit), /server_error/)
  assert.match(text(page.audit), new RegExp(requestId))
  assertClean(page, storage)
  page.page.auth.close()
})

test('ID-P246 örnek kayıt yalnız izinli alanları saklar ve bozuk eski kaydı atar', async () => {
  const storage = store()
  storage.setItem(AUDIT_KEY, JSON.stringify([
    {at: '2026-12-24T10:00:00.000Z', code: 'login_succeeded', transactionId: requestId},
    {at: '2026-12-24T10:01:00.000Z', code: MARK, transactionId: MARK, password: MARK},
    {at: MARK, code: 'invalid_grant'},
  ]))
  const page = tab(origin + '/', storage, () => false)
  await page.page.ready
  page.page.record({code: 'invalid_grant', transactionId: 'onrtac:' + MARK, password: MARK, headers: {cookie: MARK}})
  assert.equal(page.audit.children.length, 2)
  assert.deepEqual(page.log, [{code: 'invalid_grant'}])
  const saved = JSON.parse(storage.getItem(AUDIT_KEY))
  for (const row of saved) assert.deepEqual(Object.keys(row).sort(), Object.keys(row).filter(key => ['at', 'code', 'transactionId'].includes(key)).sort())
  assert.equal(saved.length, 2)
  assertClean(page, storage)
  page.page.auth.close()
})

test('ID-P246 örnek kayıt yokken boş durum metnini gösterir', async () => {
  const storage = store()
  const page = tab(origin + '/', storage, () => false)
  await page.page.ready
  assert.equal(page.audit.children.length, 0)
  assert.equal(page.empty.hidden, false)
  assert.deepEqual(page.log, [])
  page.page.auth.close()
})

test('ID-P246 süresi dolmuş dönüşü yerel istek numarasıyla bir kez kaydeder', async () => {
  const expired = provider => {
    provider.onAuthError()
    throw new Error(MARK)
  }
  for (const separator of ['#', '?']) {
    const storage = store()
    const page = tab(origin + '/' + separator + 'state=deneme&code=' + MARK, storage, expired)
    await page.page.ready
    assert.equal(page.page.auth.state.status, 'expired')
    assert.equal(page.log.length, 1)
    assert.equal(page.log[0].code, 'session_expired')
    assert.match(page.log[0].transactionId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
    const rows = JSON.parse(storage.getItem(AUDIT_KEY))
    assert.equal(rows.length, 1)
    assert.equal(rows[0].transactionId, page.log[0].transactionId)
    assert.ok(text(page.audit).includes(page.log[0].transactionId))
    assertClean(page, storage)
    page.page.auth.close()
    const reload = tab(origin + '/', storage, expired)
    await reload.page.ready
    assert.deepEqual(reload.log, [])
    assert.equal(reload.audit.children.length, 1)
    reload.page.auth.close()
  }
})

test('ID-P246 hata dönüşünde kimlik yoksa uygulama bir numara üretir', async () => {
  const storage = store()
  const page = tab(origin + '/#state=deneme&error=server_error', storage, () => Promise.reject({
    error: 'server_error', error_description: MARK,
  }))
  await page.page.ready
  assert.equal(page.log.length, 1)
  assert.equal(page.log[0].code, 'server_error')
  assert.match(page.log[0].transactionId, /^[0-9a-f-]{36}$/)
  assertClean(page, storage)
  page.page.auth.close()
})
