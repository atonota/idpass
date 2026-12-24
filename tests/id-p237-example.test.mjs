// ID-P237: examples/button runs on the packed package in a clean project.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {cpSync, existsSync, lstatSync, mkdtempSync, readFileSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {after, test} from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const work = mkdtempSync(join(tmpdir(), 'id-p237-example-'))
after(() => rmSync(work, {recursive: true, force: true}))
function npm(cwd, ...args) {
  return execFileSync('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'],
    {cwd, encoding: 'utf8'})
}
const [pack] = JSON.parse(npm(root, 'pack', '--pack-destination', work, '--json'))
const app = join(work, 'app')
cpSync(join(root, 'examples/button'), app, {recursive: true, filter: path => !path.includes('node_modules')})
// keycloak-js is replaced by a test provider, so it is not downloaded here.
npm(app, 'install', '--legacy-peer-deps', join(work, pack.filename))
const {mountPage, PROFILE_PATH} = await import(pathToFileURL(join(app, 'page.mjs')))

const origin = 'https://portal.example'
const config = {clientId: 'portal', issuer: 'https://pass.idpass.dev/realms/demo', redirectUri: origin + '/cb'}

function element() {
  return Object.assign(new EventTarget(), {
    hidden: false, textContent: '', children: [],
    setAttribute() {}, removeAttribute() {},
    replaceChildren(...children) { this.children = children },
  })
}

// One browser tab. The same storage survives the trip to Keycloak and back.
function tab(href, storage, redirects, {failRefresh = false} = {}) {
  let provider
  const ids = {status: element(), profile: element(), 'sign-in': element()}
  const location = {
    get href() { return this.url.href }, get pathname() { return this.url.pathname },
    get origin() { return this.url.origin }, url: new URL(href),
  }
  const window = {
    location,
    history: {state: null, replaceState(state, title, url) { location.url = new URL(url, location.url) }},
    document: {getElementById: id => ids[id], createElement: () => element()},
  }
  class Provider {
    constructor({url, realm, clientId}) { Object.assign(this, {authServerUrl: url, realm, clientId}) }
    init() {
      provider = this
      const params = new URLSearchParams(location.url.hash.slice(1))
      if (params.has('error')) return Promise.reject({error: params.get('error')})
      if (!params.has('code')) return false
      const claims = {iss: config.issuer, sub: 'demo', exp: Math.floor(Date.now() / 1000) + 300}
      this.authenticated = true
      this.token = 'test-session'
      this.tokenParsed = {...claims, azp: this.clientId, email_verified: true}
      this.idTokenParsed = {...claims, aud: this.clientId}
      return true
    }
    async updateToken() {
      if (failRefresh) throw new Error('refresh failed')
      return false
    }
    login({redirectUri}) { redirects.push(redirectUri) }
  }
  const page = mountPage(Provider, {
    clientId: 'portal', window, storage, fetch: async () => Response.json(config),
  })
  return {...ids, location, page, expire: () => provider.onTokenExpired()}
}

function store() {
  const items = new Map()
  return {
    getItem: key => items.get(key) ?? null,
    setItem: (key, value) => items.set(key, value),
    removeItem: key => items.delete(key),
  }
}

async function click(button, redirects, count) {
  button.element.dispatchEvent(new Event('click'))
  for (let i = 0; i < 100 && (redirects.length < count || button.pending); i++) {
    await new Promise(resolve => setImmediate(resolve))
  }
}

test('ID-P237 örnek kurulum gerçek dağıtım paketini kullanır', () => {
  const installed = join(app, 'node_modules/@atonota/idpass')
  assert.equal(lstatSync(installed).isSymbolicLink(), false)
  assert.equal(JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')).version, pack.version)
  const html = readFileSync(join(app, 'index.html'), 'utf8')
  const map = JSON.parse(/<script type="importmap">([\s\S]*?)<\/script>/.exec(html)[1])
  for (const [name, target] of Object.entries(map.imports)) {
    if (name === 'keycloak-js') continue
    assert.ok(existsSync(join(app, target)), name + ' paketten çözülmeli')
  }
})

test('ID-P237 örnek A düğmeyle girişten sonra korumalı profil açılır', async () => {
  const storage = store(), redirects = []
  const first = tab(origin + PROFILE_PATH, storage, redirects)
  await first.page.ready
  assert.equal(first.profile.hidden, true)
  assert.equal(first['sign-in'].children[0], first.page.button.element)
  await click(first.page.button, redirects, 1)
  assert.deepEqual(redirects, [config.redirectUri])

  const back = tab(config.redirectUri + '#state=test&code=ok', storage, redirects)
  await back.page.ready
  assert.equal(back.location.href, origin + PROFILE_PATH)
  assert.equal(back.profile.hidden, false)
  assert.match(back.profile.textContent, /korumalı profil/)
  assert.equal(back['sign-in'].hidden, true)
  assert.deepEqual(redirects, [config.redirectUri])
})

test('ID-P237 oturum süresi dolunca profil silinir ve düğme yeniden çalışır', async () => {
  const storage = store(), redirects = []
  const first = tab(origin + PROFILE_PATH, storage, redirects)
  await click(first.page.button, redirects, 1)
  const back = tab(config.redirectUri + '#state=test&code=ok', storage, redirects)
  await back.page.ready
  assert.equal(back.profile.hidden, false)
  back.expire()
  assert.equal(back.profile.textContent, '')
  assert.equal(back.profile.hidden, true)
  assert.equal(back['sign-in'].hidden, false)
  await click(back.page.button, redirects, 2)
  assert.deepEqual(redirects, [config.redirectUri, config.redirectUri])
})

test('ID-P237 profil açılırken doğrulama başarısız olursa kullanıcı yeniden deneyebilir', async () => {
  const storage = store(), redirects = []
  const first = tab(origin + PROFILE_PATH, storage, redirects)
  await click(first.page.button, redirects, 1)
  const back = tab(config.redirectUri + '#state=test&code=ok', storage, redirects, {failRefresh: true})
  await back.page.ready
  assert.equal(back.profile.hidden, true)
  assert.equal(back.profile.textContent, '')
  assert.equal(back['sign-in'].hidden, false)
  assert.match(back.status.textContent, /yeniden deneyin/)
  await click(back.page.button, redirects, 2)
  assert.deepEqual(redirects, [config.redirectUri, config.redirectUri])
})

test('ID-P237 örnek B iptalden sonra düğme yeniden giriş başlatır', async () => {
  const storage = store(), redirects = []
  const first = tab(origin + PROFILE_PATH, storage, redirects)
  await first.page.ready
  await click(first.page.button, redirects, 1)

  const back = tab(config.redirectUri + '#state=test&error=access_denied', storage, redirects)
  await back.page.ready
  assert.equal(back.profile.hidden, true)
  assert.equal(back['sign-in'].hidden, false)
  assert.match(back.status.textContent, /iptal/)
  assert.equal(back.location.href, origin + PROFILE_PATH)
  assert.equal(back.page.button.pending, false)
  await click(back.page.button, redirects, 2)
  assert.deepEqual(redirects, [config.redirectUri, config.redirectUri])
  assert.equal(back.profile.hidden, true)
})

test('ID-P237 örnek sunucu sayfayı ve paketi verir, dışarıdaki dosyayı vermez', async t => {
  const server = spawn(process.execPath, ['server.mjs'], {cwd: app, env: {...process.env, PORT: '0'}})
  t.after(() => server.kill())
  const base = await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.stdout.once('data', chunk => resolve(new URL(/http:\/\/\S+/.exec(String(chunk))[0]).origin))
  })
  const page = await fetch(base + PROFILE_PATH)
  assert.equal(page.status, 200)
  assert.match(await page.text(), /type="importmap"/)
  const callback = await fetch(base + '/cb')
  assert.equal(callback.status, 200)
  await callback.body?.cancel()
  const button = await fetch(base + '/node_modules/@atonota/idpass/sdk/button.mjs')
  assert.equal(button.status, 200)
  assert.match(button.headers.get('content-type'), /^text\/javascript/)
  assert.match(await button.text(), /createLoginButton/)
  for (const path of ['/server.mjs', '/package.json', '/node_modules/%2e%2e/package.json', '/node_modules/other/x.js']) {
    const response = await fetch(base + path)
    assert.equal(response.status, 404, path)
    await response.body?.cancel()
  }
})
