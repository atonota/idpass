import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawn, spawnSync} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:http'
import {homedir, tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'
import {Idpass} from '../headless.mjs'

// ID-P234 (IP-B22): the session lifetime is tried in a real client.
// A real Chromium page runs keycloak-js with the Idpass client from headless.mjs.
// Keycloak runs in a throwaway local container with a short-lived trial session:
//   the access token lives 8 seconds and the whole session lives 40 seconds.
// bir: the token has expired. Two protected requests start at the same time.
//      Only one refresh request reaches Keycloak and both requests go on.
// iki: the browser goes offline and the session ends meanwhile.
//      When the connection returns, the session does not open again.
// Every realm, person and password is made for this run. No production service or real data is used.
//
// IDPASS_P234_CANLI=1     runs the live trial. Without it both tests are skipped, never passed.
// IDPASS_KEYCLOAK_IMAGE   optional Keycloak image
// IDPASS_CHROME           optional Chromium path

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const DEPENDENCIES = ['keycloak-js@26.2.5', 'esbuild@0.28.2']
const TOKEN_SECONDS = 8
const SESSION_SECONDS = 40

test('ID-P234: Idpass uzaktan çıkış denetimini açık tutar', async () => {
  for (const options of [{}, {sharedSession: true, silentCheckUri: 'http://localhost:5173/sessiz.html'}]) {
    const seen = []
    const adapter = {init: async init => { seen.push(init); return false }, login: async () => {}, clearToken() {}}
    const app = new Idpass(adapter, {returnTo: 'http://localhost:5173/', ...options})
    assert.equal((await app.start()).status, 'guest')
    assert.equal(seen.length, 1)
    assert.notEqual(seen[0].checkLoginIframe, false)
    assert.equal(seen[0].pkceMethod, 'S256')
    app.close()
  }
})

function findChrome() {
  if (process.env.IDPASS_CHROME) return existsSync(process.env.IDPASS_CHROME) ? process.env.IDPASS_CHROME : null
  const found = []
  const cache = process.platform === 'darwin' ? join(homedir(), 'Library/Caches/ms-playwright') : join(homedir(), '.cache/ms-playwright')
  if (existsSync(cache)) {
    for (const dir of readdirSync(cache).filter(name => /^chromium-\d+$/.test(name)).sort().reverse()) {
      found.push(join(cache, dir, 'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing'),
        join(cache, dir, 'chrome-mac/Chromium.app/Contents/MacOS/Chromium'), join(cache, dir, 'chrome-linux64/chrome'),
        join(cache, dir, 'chrome-linux/chrome'))
    }
  }
  found.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium')
  return found.find(path => existsSync(path)) ?? null
}

const live = process.env.IDPASS_P234_CANLI === '1'
const chrome = live ? findChrome() : null
const dockerReady = live && spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0
const skip = !live ? 'IDPASS_P234_CANLI=1 verilmedi. Gerçek Keycloak ve tarayıcı denemesi yapılmadı.'
  : !dockerReady ? 'Docker çalışmıyor. Gerçek Keycloak denemesi yapılmadı.'
    : !chrome ? 'Chromium bulunamadı. Gerçek tarayıcı denemesi yapılmadı.' : false

const run = (command, args, options = {}) =>
  execFileSync(command, args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options})
const wait = ms => new Promise(done => setTimeout(done, ms))

async function until(check, what, tries = 600) {
  let last
  for (let i = 0; i < tries; i++) {
    try {
      const value = await check()
      if (value) return value
    } catch (error) { last = error }
    await wait(100)
  }
  throw new Error(`Beklenen durum gelmedi: ${what}${last ? ` (${last.message})` : ''}`)
}

// The page a developer writes: keycloak-js and the Idpass client, with window as the network source.
const PAGE_SOURCE = idpass => `
import Keycloak from 'keycloak-js'
import {Idpass} from ${JSON.stringify(idpass)}

const keycloak = new Keycloak({url: IDPASS_KEYCLOAK, realm: IDPASS_REALM, clientId: IDPASS_CLIENT})
const app = new Idpass(keycloak, {returnTo: location.origin + '/', network: window})
const statuses = []
app.subscribe(state => statuses.push(state.status))
window.trial = {app, keycloak, statuses}
window.trialReady = app.start().then(state => state.status, error => 'error: ' + error.message)
`

function buildPage(work, trial) {
  const project = join(work, 'page')
  mkdirSync(project)
  writeFileSync(join(project, 'package.json'), JSON.stringify({name: 'id-p234-page', private: true, type: 'module'}))
  run('npm', ['install', '--no-audit', '--no-fund', '--ignore-scripts', '--save-exact', ...DEPENDENCIES], {cwd: project, timeout: 300000})
  writeFileSync(join(project, 'main.js'), PAGE_SOURCE(join(ROOT, 'headless.mjs')))
  const out = join(project, 'dist')
  run(join(project, 'node_modules/.bin/esbuild'), ['main.js', '--bundle', '--format=esm', '--platform=browser',
    `--outfile=${join(out, 'app.js')}`, `--define:IDPASS_KEYCLOAK=${JSON.stringify(trial.keycloak)}`,
    `--define:IDPASS_REALM=${JSON.stringify(trial.realm)}`, `--define:IDPASS_CLIENT=${JSON.stringify(trial.clientId)}`], {cwd: project})
  writeFileSync(join(out, 'index.html'), '<!doctype html><html lang="tr"><meta charset="utf-8"><title>ID-P234</title>' +
    '<script type="module" src="/app.js"></script></html>')
  const keycloakJs = JSON.parse(readFileSync(join(project, 'node_modules/keycloak-js/package.json'), 'utf8')).version
  return {out, keycloakJs}
}

function serve(dir) {
  const server = createServer((req, res) => {
    const asset = new URL(req.url, 'http://localhost').pathname === '/app.js'
    res.writeHead(200, {'content-type': asset ? 'text/javascript' : 'text/html; charset=utf-8', 'cache-control': 'no-store'})
    res.end(readFileSync(join(dir, asset ? 'app.js' : 'index.html')))
  })
  return new Promise(done => server.listen(0, '127.0.0.1', () => done(server)))
}

// A real Chromium driven over the DevTools protocol. No extra package is needed.
async function launchChrome(work) {
  const profile = join(work, 'chrome')
  mkdirSync(profile)
  const proc = spawn(chrome, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', 'about:blank'], {stdio: 'ignore'})
  const portFile = join(profile, 'DevToolsActivePort')
  await until(() => existsSync(portFile), 'Chromium')
  const [port, path] = readFileSync(portFile, 'utf8').trim().split('\n')
  const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`)
  await new Promise((done, fail) => { socket.onopen = done; socket.onerror = fail })
  let next = 0
  const waiting = new Map()
  const events = new Set()
  socket.onmessage = ({data}) => {
    const message = JSON.parse(data)
    if (!message.id) {
      for (const listener of events) listener(message)
      return
    }
    const entry = waiting.get(message.id)
    waiting.delete(message.id)
    if (message.error) entry.fail(new Error(message.error.message))
    else entry.done(message.result)
  }
  const send = (method, params = {}, sessionId) => new Promise((done, fail) => {
    const id = ++next
    waiting.set(id, {done, fail})
    socket.send(JSON.stringify({id, method, params, sessionId}))
  })
  return {
    // Each person gets a fresh browser profile with its own cookies and storage.
    async tab() {
      const {browserContextId} = await send('Target.createBrowserContext')
      const {targetId} = await send('Target.createTarget', {url: 'about:blank', browserContextId})
      const {sessionId} = await send('Target.attachToTarget', {targetId, flatten: true})
      const call = (method, params) => send(method, params, sessionId)
      // Every refresh request the page sends to the Keycloak token endpoint, with its answer.
      const refreshes = new Map()
      events.add(message => {
        if (message.sessionId !== sessionId) return
        const {requestId, request, response, errorText} = message.params ?? {}
        if (message.method === 'Network.requestWillBeSent' && request.method === 'POST' &&
            request.url.endsWith('/protocol/openid-connect/token') && /grant_type=refresh_token/.test(request.postData ?? '')) {
          refreshes.set(requestId, {status: null})
        } else if (message.method === 'Network.responseReceived' && refreshes.has(requestId)) {
          refreshes.get(requestId).status = response.status
        } else if (message.method === 'Network.loadingFailed' && refreshes.has(requestId)) {
          refreshes.get(requestId).status = errorText
        }
      })
      await call('Runtime.enable')
      await call('Network.enable')
      const evaluate = async expression => {
        const {result, exceptionDetails} = await call('Runtime.evaluate', {expression, returnByValue: true, awaitPromise: true})
        if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text)
        return result.value
      }
      return {
        evaluate,
        refreshes: () => [...refreshes.values()].map(entry => entry.status),
        go: url => call('Page.navigate', {url}),
        forgetSession: () => call('Network.deleteCookies', {name: 'KEYCLOAK_SESSION', url: trial.keycloak + '/realms/' + trial.realm + '/'}),
        network: offline => call('Network.emulateNetworkConditions', {offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1}),
        close: () => send('Target.disposeBrowserContext', {browserContextId}).catch(() => {}),
      }
    },
    async close() {
      socket.close()
      proc.kill()
      await new Promise(done => proc.once('exit', done))
    },
  }
}

let trial = null

test.before(async () => {
  if (skip) return
  const work = mkdtempSync(join(tmpdir(), 'idpass-p234-'))
  const tag = randomBytes(4).toString('hex')
  const container = `idpass-p234-kc-${tag}`
  const adminPassword = randomBytes(18).toString('base64url')
  trial = {work, container}
  // The admin password travels through the environment, never through a command argument.
  run('docker', ['run', '-d', '--rm', '--name', container, '-p', '127.0.0.1::8080',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=deneme-yonetici', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD', IMAGE, 'start-dev'],
  {env: {...process.env, KC_BOOTSTRAP_ADMIN_PASSWORD: adminPassword}})
  const port = run('docker', ['port', container, '8080/tcp']).trim().split('\n')[0].split(':').pop()
  trial.keycloak = `http://localhost:${port}`
  await until(async () => (await fetch(`${trial.keycloak}/realms/master`)).ok, 'Keycloak', 1800)
  const token = await (await fetch(`${trial.keycloak}/realms/master/protocol/openid-connect/token`, {method: 'POST',
    body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'deneme-yonetici', password: adminPassword})})).json()
  const api = async (path, method = 'GET', body) => {
    const response = await fetch(`${trial.keycloak}/admin/realms${path}`, {method,
      headers: {authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
    if (!response.ok) throw new Error(`Keycloak ${method} ${path}: ${response.status}`)
    return response
  }
  trial.realm = `p234-${tag}`
  trial.clientId = 'p234-istemci'
  // The short trial session: the token ends after 8 seconds, the whole session after 40 seconds.
  await api('', 'POST', {realm: trial.realm, enabled: true, sslRequired: 'none', accessTokenLifespan: TOKEN_SECONDS,
    ssoSessionMaxLifespan: SESSION_SECONDS, ssoSessionIdleTimeout: 1800})

  const page = buildPage(work, trial)
  const server = await serve(page.out)
  trial.server = server
  trial.app = `http://localhost:${server.address().port}/`
  await api(`/${trial.realm}/clients`, 'POST', {clientId: trial.clientId, protocol: 'openid-connect', publicClient: true,
    standardFlowEnabled: true, directAccessGrantsEnabled: false, implicitFlowEnabled: false,
    redirectUris: [trial.app + '*'], webOrigins: ['+'], attributes: {'pkce.code.challenge.method': 'S256'}})

  trial.people = {}
  for (const name of ['ayse', 'berk']) {
    const password = randomBytes(18).toString('base64url')
    await api(`/${trial.realm}/users`, 'POST', {username: name, email: `${name}@deneme.test`, emailVerified: true,
      firstName: name, lastName: 'Deneme', enabled: true, credentials: [{type: 'password', value: password, temporary: false}]})
    trial.people[name] = {password}
  }
  trial.browser = await launchChrome(work)
  trial.versions = {idpass: JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version, keycloak: IMAGE,
    keycloakJs: page.keycloakJs, chromium: run(chrome, ['--version']).trim(), node: process.version,
    tokenSeconds: TOKEN_SECONDS, sessionSeconds: SESSION_SECONDS}
  console.log(`ID-P234 ortam: ${JSON.stringify(trial.versions)}`)
})

test.after(async () => {
  if (!trial) return
  await trial.browser?.close().catch(() => {})
  trial.server?.close()
  spawnSync('docker', ['rm', '-f', trial.container], {stdio: 'ignore'})
  rmSync(trial.work, {recursive: true, force: true})
})

const STATE = `({status: trial.app.state.status, reason: trial.app.state.reason ?? null,
  authenticated: trial.app.state.authenticated, adapter: trial.keycloak.authenticated === true,
  token: trial.keycloak.token ?? null, statuses: [...trial.statuses]})`

// The person opens the app, presses sign-in and types the trial password into the real Keycloak page.
// Returns the time the session started.
async function signIn(tab, name) {
  await tab.go(trial.app)
  await until(() => tab.evaluate(`window.trialReady`), 'uygulama')
  assert.equal(await tab.evaluate('window.trialReady'), 'guest')
  await tab.evaluate('void trial.app.login().catch(() => {})')
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.keycloak)}) &&
    document.readyState === 'complete' && !!document.querySelector('#username')`), 'Keycloak giriş formu')
  const started = Date.now()
  await tab.evaluate(`(() => {
    document.querySelector('#username').value = ${JSON.stringify(name)}
    document.querySelector('#password').value = ${JSON.stringify(trial.people[name].password)}
    document.querySelector('#kc-form-login').requestSubmit()
  })()`)
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.app)}) && !!window.trialReady`), 'uygulamaya dönüş')
  assert.equal(await tab.evaluate('window.trialReady'), 'authenticated')
  return started
}

test('id-p234.test.mjs#bir: süresi dolan anahtarla eşzamanlı iki istek tek yenileme yapar', {skip}, async () => {
  const tab = await trial.browser.tab()
  try {
    const started = await signIn(tab, 'ayse')
    const before = await tab.evaluate(STATE)
    assert.equal(before.status, 'authenticated')
    // The access token expires. The session itself is still open.
    await until(() => tab.evaluate(`trial.keycloak.isTokenExpired()`), 'anahtarın süresinin dolması', 200)
    assert.deepEqual(tab.refreshes(), [])

    const results = await tab.evaluate(`Promise.all([trial.app.authorize(), trial.app.authorize()])
      .then(states => states.map(state => state.status), error => ['hata: ' + error.message])`)
    const after = await tab.evaluate(STATE)
    const elapsed = (Date.now() - started) / 1000
    assert.ok(elapsed < SESSION_SECONDS, 'deneme oturumun ömrü içinde yapıldı')
    assert.deepEqual(results, ['authenticated', 'authenticated'])
    assert.deepEqual(tab.refreshes(), [200], 'Keycloak yalnız bir yenileme isteği aldı')
    assert.equal(after.status, 'authenticated')
    assert.notEqual(after.token, before.token, 'yeni erişim anahtarı geldi')
    assert.equal(await tab.evaluate('trial.keycloak.isTokenExpired()'), false)
    console.log(`ID-P234 bir: ${JSON.stringify({elapsed, results, refreshes: tab.refreshes(), status: after.status})}`)
  } finally {
    await tab.close()
  }
})

test('id-p234.test.mjs#iki: süresi dolan oturum çevrimdışı dönüşte açılmaz', {skip}, async () => {
  const tab = await trial.browser.tab()
  try {
    const started = await signIn(tab, 'berk')
    await tab.network(true)
    await until(async () => (await tab.evaluate(STATE)).status === 'offline', 'çevrimdışı durumu')
    const offline = await tab.evaluate(STATE)
    assert.equal(offline.authenticated, false)

    // The whole session ends at Keycloak while the browser is offline.
    await wait(Math.max(0, started + (SESSION_SECONDS + 3) * 1000 - Date.now()))
    const mark = (await tab.evaluate(STATE)).statuses.length
    const reconnected = Date.now()
    await tab.network(false)
    await until(async () => !['offline', 'reconnecting'].includes((await tab.evaluate(STATE)).status), 'bağlantı dönüşü')
      .catch(async error => { throw new Error(`${error.message}: ${JSON.stringify({...(await tab.evaluate(STATE)), token: undefined,
        online: await tab.evaluate('navigator.onLine'), refreshes: tab.refreshes()})}`) })

    const back = await tab.evaluate(STATE)
    const afterReturn = back.statuses.slice(mark)
    assert.equal(back.status, 'expired')
    assert.equal(back.reason, 'session-expired')
    assert.equal(back.authenticated, false)
    assert.equal(back.adapter, false, 'eski anahtar istemcide kalmadı')
    assert.equal(back.token, null)
    assert.equal(afterReturn.includes('authenticated'), false, 'oturum bir an bile açılmadı')
    // With the session iframe enabled, a lost reply can prevent the HTTP request.
    // Either Keycloak rejected the refresh or the bounded wait forced a fresh login.
    const refreshes = tab.refreshes()
    if (refreshes.length) assert.deepEqual(refreshes, [400], 'Keycloak yenilemeyi reddetti')
    else assert.ok(Date.now() - reconnected >= 9900 && Date.now() - reconnected < 15000, 'oturum denetimi zamanında sonlandı')
    const blocked = await tab.evaluate(`trial.app.authorize().then(() => 'açıldı', error => error.message)`)
    assert.equal(blocked, 'Yeniden giriş gerekli')
    assert.deepEqual(tab.refreshes(), refreshes, 'kapalı oturum için yeni yenileme gönderilmedi')
    console.log(`ID-P234 iki: ${JSON.stringify({offline: offline.status, afterReturn, refreshes: tab.refreshes(),
      status: back.status, reason: back.reason, blocked})}`)
  } finally {
    await tab.close()
  }
})

test('ID-P234: Keycloak oturum çerezi silinince istemci çıkış yapar', {skip}, async () => {
  const tab = await trial.browser.tab()
  try {
    await signIn(tab, 'ayse')
    assert.equal((await tab.evaluate(STATE)).status, 'authenticated')
    await tab.forgetSession()
    await until(async () => (await tab.evaluate(STATE)).status === 'guest', 'uzaktan çıkış', 125)
    const after = await tab.evaluate(STATE)
    assert.equal(after.authenticated, false)
    assert.equal(after.adapter, false)
    assert.equal(after.token, null)
    assert.equal(after.reason, 'signed-out')
    assert.deepEqual(tab.refreshes(), [])
  } finally {
    await tab.close()
  }
})

test('ID-P234: yanıtsız oturum denetimi eski yetkiyi geri vermez', async () => {
  const network = new EventTarget()
  let expire, finish
  const clock = {setTimeout(fn) { expire = fn; return 1 }, clearTimeout() { expire = undefined }}
  const client = {
    ...claims('user'), authenticated: true, init: async () => true, login() {},
    clearToken() { this.authenticated = false },
    async updateToken(validity) {
      assert.equal(validity, -1)
      await new Promise(resolve => { finish = resolve })
      this.authenticated = true
      return true
    },
  }
  const app = new Idpass(client, {returnTo: 'http://localhost:5173/', network, clock})
  await app.start()
  network.dispatchEvent(new Event('offline'))
  network.dispatchEvent(new Event('online'))
  await wait(0)
  assert.equal(app.state.status, 'reconnecting')
  assert.equal(typeof expire, 'function')
  client.onTokenExpired()
  assert.equal(app.state.status, 'reconnecting')
  expire()
  await wait(0)
  assert.equal(app.state.reason, 'session-expired')
  assert.equal(client.authenticated, false)
  await assert.rejects(app.login(), /Sayfayı yenileyin/)
  assert.throws(() => new Idpass(client, {returnTo: 'http://localhost:5173/'}), /Sayfayı yenileyin/)
  const fresh = {...claims('new-user'), authenticated: true, init: async () => true, login() {}}
  const next = new Idpass(fresh, {returnTo: 'http://localhost:5173/'})
  await next.start()
  assert.equal(next.identity.subject, 'new-user')
  finish()
  await wait(0)
  assert.equal(client.authenticated, false)
  await assert.rejects(app.authorize(), /Yeniden giriş gerekli/)
  assert.equal(next.identity.subject, 'new-user')
  next.close()
  app.close()
  assert.equal(expire, undefined)
})

test('ID-P234: bağlantı dönünce geçerli oturumu Keycloak yeniden doğrular', {skip}, async () => {
  const tab = await trial.browser.tab()
  try {
    await signIn(tab, 'berk')
    const before = await tab.evaluate(STATE)
    assert.equal(before.status, 'authenticated')
    await tab.network(true)
    await until(async () => (await tab.evaluate(STATE)).status === 'offline', 'çevrimdışı durumu')
    assert.deepEqual(tab.refreshes(), [])
    await tab.network(false)
    await until(async () => (await tab.evaluate(STATE)).status === 'authenticated', 'oturumu doğrulama')
    const after = await tab.evaluate(STATE)
    assert.equal(after.authenticated, true)
    assert.notEqual(after.token, before.token)
    assert.deepEqual(tab.refreshes(), [200])
  } finally {
    await tab.close()
  }
})
