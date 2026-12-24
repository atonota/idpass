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

// ID-P316 (IP-P21): the packed @atonota/idpass is installed into a clean Vue project.
// The sdk/vue sample is bundled there and opened in a real Chromium against a real Keycloak.
// Keycloak runs in a throwaway local container. Every realm, person and password is made for this run.
// No production service, real account or customer data is used.
//
// IDPASS_P316_CANLI=1     runs the live trial. Without it both tests are skipped, never passed.
// IDPASS_KEYCLOAK_IMAGE   optional Keycloak image, for example the one built from this repository
// IDPASS_CHROME           optional Chromium path

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
// Exact versions, so the clean project is the same on every run.
const DEPENDENCIES = ['vue@3.5.48', 'keycloak-js@26.2.5', 'jose@6.3.1', 'esbuild@0.28.2']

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

const live = process.env.IDPASS_P316_CANLI === '1'
const chrome = live ? findChrome() : null
const dockerReady = live && spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0
const skip = !live ? 'IDPASS_P316_CANLI=1 verilmedi. Gerçek Keycloak ve tarayıcı denemesi yapılmadı.'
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

// The Vue sample written by a developer who follows the sdk/vue comments.
// The profile component uses the composable. The app can close and reopen the profile component.
const APP_SOURCE = `
import * as Vue from 'vue'
import Keycloak from 'keycloak-js'
import * as jose from 'jose'
import {IdentityTokenVerifier} from '@atonota/idpass'
import {VueLogin, useIdpassLogin} from '@atonota/idpass/sdk/vue/login'

const {createApp, defineComponent, h, ref} = Vue
const app = {url: IDPASS_URL, realm: IDPASS_REALM, clientId: IDPASS_CLIENT, redirectUri: location.origin + '/'}
const verifier = new IdentityTokenVerifier({issuer: app.url + '/realms/' + app.realm, clientId: app.clientId, library: jose})
const login = new VueLogin({app, Keycloak, verifier})
window.p316 = {renders: [], listeners: () => login.listenerCount, status: () => login.snapshot.status}

const Profile = defineComponent({
  setup() {
    const session = useIdpassLogin(Vue, login)
    return () => {
      const s = session.value
      window.p316.renders.push(s.status)
      return h('section', {id: 'profil', 'data-status': s.status}, [
        h('h1', 'Profil'),
        s.authenticated
          ? h('p', ['Giriş yapan kişi: ', h('span', {id: 'kisi'}, s.identity.subject)])
          : h('button', {id: 'giris', onClick: () => login.signIn()}, 'Giriş yap'),
      ])
    }
  },
})

createApp(defineComponent({
  setup() {
    const open = ref(true)
    return () => h('main', [
      h('nav', [
        h('button', {id: 'kapat', onClick: () => { open.value = false }}, 'Profili kapat'),
        h('button', {id: 'ac', onClick: () => { open.value = true }}, 'Profili aç'),
      ]),
      open.value ? h(Profile) : h('p', {id: 'kapali'}, 'Profil kapalı'),
    ])
  },
})).mount('#kok')
`

// npm pack is what a registry would ship. The clean project installs only that file.
function cleanProject(work, keycloak, realm, clientId) {
  const project = join(work, 'vue-app')
  mkdirSync(project)
  const [pack] = JSON.parse(run('npm', ['pack', '--json', '--pack-destination', work], {cwd: ROOT}))
  writeFileSync(join(project, 'package.json'), JSON.stringify({name: 'id-p316-vue-app', private: true, type: 'module'}))
  run('npm', ['install', '--no-audit', '--no-fund', '--ignore-scripts', '--save-exact', join(work, pack.filename), ...DEPENDENCIES],
    {cwd: project, timeout: 300000})
  const installed = JSON.parse(readFileSync(join(project, 'node_modules/@atonota/idpass/package.json'), 'utf8'))
  const files = pack.files.map(file => file.path)
  // Without the Vue file the sample cannot be bundled. The tests report this instead of a build stack.
  if (!files.includes('sdk/vue/login.mjs')) return {version: installed.version, files}
  mkdirSync(join(project, 'src'))
  writeFileSync(join(project, 'src/main.js'), APP_SOURCE)
  const out = join(project, 'dist')
  run(join(project, 'node_modules/.bin/esbuild'), ['src/main.js', '--bundle', '--format=esm', '--platform=browser',
    `--outfile=${join(out, 'app.js')}`, `--define:IDPASS_URL=${JSON.stringify(keycloak)}`,
    `--define:IDPASS_REALM=${JSON.stringify(realm)}`, `--define:IDPASS_CLIENT=${JSON.stringify(clientId)}`,
    '--define:process.env.NODE_ENV="production"', '--define:__VUE_OPTIONS_API__=false',
    '--define:__VUE_PROD_DEVTOOLS__=false', '--define:__VUE_PROD_HYDRATION_MISMATCH_DETAILS__=false'], {cwd: project})
  writeFileSync(join(out, 'index.html'), '<!doctype html><html lang="tr"><meta charset="utf-8"><title>ID-P316</title>' +
    '<div id="kok"></div><script type="module" src="/app.js"></script></html>')
  return {out, version: installed.version, files}
}

// Serves the built sample on a loopback port. Every path that is not the bundle gets the page.
function serve(dir) {
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://localhost').pathname
    const asset = path === '/app.js'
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
      await call('Runtime.enable')
      const evaluate = async expression => {
        const {result, exceptionDetails} = await call('Runtime.evaluate', {expression, returnByValue: true})
        if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text)
        return result.value
      }
      return {
        evaluate,
        // Holds every request whose address matches the pattern until release() is called.
        async hold(urlPattern) {
          const held = []
          events.add(message => {
            if (message.sessionId === sessionId && message.method === 'Fetch.requestPaused') held.push(message.params.requestId)
          })
          await call('Fetch.enable', {patterns: [{urlPattern}]})
          return {
            held: () => held.length,
            async release() {
              for (const requestId of held.splice(0)) await call('Fetch.continueRequest', {requestId})
              await call('Fetch.disable')
            },
          }
        },
        go: url => call('Page.navigate', {url}),
        click: selector => evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`),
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
  const work = mkdtempSync(join(tmpdir(), 'idpass-p316-'))
  const tag = randomBytes(4).toString('hex')
  const container = `idpass-p316-kc-${tag}`
  const adminPassword = randomBytes(18).toString('base64url')
  trial = {work, container, steps: []}
  // The admin password travels through the environment, never through a command argument.
  run('docker', ['run', '-d', '--rm', '--name', container, '-p', '127.0.0.1::8080',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=deneme-yonetici', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD', IMAGE, 'start-dev'],
  {env: {...process.env, KC_BOOTSTRAP_ADMIN_PASSWORD: adminPassword}})
  const port = run('docker', ['port', container, '8080/tcp']).trim().split('\n')[0].split(':').pop()
  const keycloak = `http://localhost:${port}`
  trial.keycloak = keycloak
  await until(async () => (await fetch(`${keycloak}/realms/master`)).ok, 'Keycloak', 1800)
  const token = await (await fetch(`${keycloak}/realms/master/protocol/openid-connect/token`, {method: 'POST',
    body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'deneme-yonetici', password: adminPassword})})).json()
  const api = async (path, method = 'GET', body) => {
    const response = await fetch(`${keycloak}/admin/realms${path}`, {method,
      headers: {authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
    if (!response.ok) throw new Error(`Keycloak ${method} ${path}: ${response.status}`)
    return response
  }
  trial.api = api
  trial.realm = `p316-${tag}`
  trial.clientId = 'p316-vue'
  await api('', 'POST', {realm: trial.realm, enabled: true, sslRequired: 'external'})

  const project = cleanProject(work, keycloak, trial.realm, trial.clientId)
  trial.project = project
  if (!project.out) return
  const server = await serve(project.out)
  trial.server = server
  trial.app = `http://localhost:${server.address().port}/`
  await api(`/${trial.realm}/clients`, 'POST', {clientId: trial.clientId, protocol: 'openid-connect', publicClient: true,
    standardFlowEnabled: true, directAccessGrantsEnabled: false, implicitFlowEnabled: false,
    redirectUris: [trial.app], webOrigins: ['+'], attributes: {'pkce.code.challenge.method': 'S256'}})
  const [client] = await (await api(`/${trial.realm}/clients?clientId=${trial.clientId}`)).json()
  trial.client = client

  trial.people = {}
  for (const name of ['ayse', 'berk']) {
    const password = randomBytes(18).toString('base64url')
    const created = await api(`/${trial.realm}/users`, 'POST', {username: name, email: `${name}@deneme.test`, emailVerified: true,
      firstName: name, lastName: 'Deneme', enabled: true, credentials: [{type: 'password', value: password, temporary: false}]})
    trial.people[name] = {password, id: created.headers.get('location').split('/').pop()}
  }
  trial.browser = await launchChrome(work)
  trial.versions = {
    idpass: project.version, keycloak: IMAGE, node: process.version,
    chromium: run(chrome, ['--version']).trim(), dependencies: DEPENDENCIES,
  }
  console.log(`ID-P316 ortam: ${JSON.stringify(trial.versions)}`)
})

test.after(async () => {
  if (!trial) return
  await trial.browser?.close().catch(() => {})
  trial.server?.close()
  spawnSync('docker', ['rm', '-f', trial.container], {stdio: 'ignore'})
  rmSync(trial.work, {recursive: true, force: true})
})

// Reads what the page shows. The profile component may be closed.
const SCREEN = `({status: document.querySelector('#profil')?.dataset.status ?? null,
  person: document.querySelector('#kisi')?.textContent ?? null, button: !!document.querySelector('#giris'),
  closed: !!document.querySelector('#kapali'), text: document.body.innerText, renders: [...window.p316.renders],
  listeners: window.p316.listeners(), login: window.p316.status(), href: location.href})`

// Opens the sample, waits for the first decision and returns what the profile screen shows.
async function profileScreen(tab) {
  await until(() => tab.evaluate(`!!window.p316 && !!document.querySelector('#profil') &&
    !['idle', 'loading'].includes(document.querySelector('#profil').dataset.status)`), 'profil ekranı')
  return tab.evaluate(SCREEN)
}

// The person presses the sign-in button and types the trial name and password into the real Keycloak page.
async function typePassword(tab, name) {
  await tab.click('#giris')
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.keycloak)}) &&
    document.readyState === 'complete' && !!document.querySelector('#username')`), 'Keycloak giriş formu')
  await tab.evaluate(`(() => {
    document.querySelector('#username').value = ${JSON.stringify(name)}
    document.querySelector('#password').value = ${JSON.stringify(trial.people[name].password)}
    document.querySelector('#kc-form-login').requestSubmit()
  })()`)
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.app)}) && !!window.p316`), 'uygulamaya dönüş')
}

test('id-p316.test.mjs#bir: Vue örneği gerçek Keycloak girişinden sonra yeni sayfada geçerli oturumu gösterir', {skip}, async () => {
  assert.ok(trial.project.files.includes('sdk/vue/login.mjs'), 'Dağıtılan pakette sdk/vue/login.mjs yok')
  for (const name of ['ayse', 'berk']) {
    const tab = await trial.browser.tab()
    try {
      await tab.go(trial.app)
      const before = await profileScreen(tab)
      assert.equal(before.status, 'guest')
      assert.equal(before.button, true)

      await typePassword(tab, name)
      // The return from Keycloak is a new page load. It starts again from an empty Vue app.
      const back = await profileScreen(tab)
      assert.equal(back.status, 'authenticated', `${name}: giriş tamamlandı`)
      assert.equal(back.person, trial.people[name].id, `${name}: kendi Keycloak kimliği görünür`)
      assert.equal(back.renders[0], 'loading', 'yeni sayfa önce bekleme durumunu gösterir')
      assert.equal(back.listeners, 1)
      // The callback data was removed from the address bar.
      assert.equal(back.href, trial.app)
      trial.steps.push({name, before: before.status, afterSignIn: back.status, person: back.person})
    } finally {
      await tab.close()
    }
  }
  assert.notEqual(trial.people.ayse.id, trial.people.berk.id)
  console.log(`ID-P316 bir: ${JSON.stringify(trial.steps)}`)
})

test('id-p316.test.mjs#iki: doğrulama sürerken kapatılan profil bileşeni sonucu ekrana yazmaz', {skip}, async () => {
  assert.ok(trial.project.files.includes('sdk/vue/login.mjs'), 'Dağıtılan pakette sdk/vue/login.mjs yok')
  const tab = await trial.browser.tab()
  try {
    await tab.go(trial.app)
    await profileScreen(tab)
    // The key download is held. The new page waits on it before it trusts the sign-in.
    const keys = await tab.hold('*/protocol/openid-connect/certs*')
    await typePassword(tab, 'ayse')
    await until(() => keys.held() > 0, 'anahtar isteği')
    const waiting = await tab.evaluate(SCREEN)
    assert.equal(waiting.status, 'loading')
    assert.equal(waiting.listeners, 1)

    // The person closes the profile while the result is still on its way.
    await tab.click('#kapat')
    await until(() => tab.evaluate(`!!document.querySelector('#kapali')`), 'profil kapandı')
    const closedRenders = (await tab.evaluate(SCREEN)).renders.length
    await keys.release()
    await until(() => tab.evaluate(`!['idle', 'loading'].includes(window.p316.status())`), 'giriş sonucu')
    assert.equal(await tab.evaluate(`window.p316.status()`), 'authenticated')
    await wait(500)

    const closed = await tab.evaluate(SCREEN)
    assert.equal(closed.listeners, 0, 'kapanan bileşenin dinleyicisi kalmadı')
    assert.equal(closed.closed, true)
    assert.equal(closed.status, null)
    assert.equal(closed.person, null)
    assert.equal(closed.text.includes(trial.people.ayse.id), false, 'kapanan bileşen sonucu ekrana yazmadı')
    assert.equal(closed.renders.length, closedRenders, 'kapanan bileşen yeniden çizilmedi')

    // Opening the profile again shows the session that is valid now.
    await tab.click('#ac')
    const reopened = await profileScreen(tab)
    assert.equal(reopened.status, 'authenticated')
    assert.equal(reopened.person, trial.people.ayse.id)
    assert.equal(reopened.listeners, 1)
    console.log(`ID-P316 iki: ${JSON.stringify({waiting: waiting.status, closed: closed.closed, afterResult: closed.login,
      listenersWhileClosed: closed.listeners, reopened: reopened.status})}`)
  } finally {
    await tab.close()
  }
})
