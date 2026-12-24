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

// ID-P315 (IP-P20): the packed @atonota/idpass is installed into a clean React project.
// The sdk/react sample is bundled there and opened in a real Chromium against a real Keycloak.
// Keycloak runs in a throwaway local container. Every realm, person and password is made for this run.
// No production service, real account or customer data is used.
//
// IDPASS_P315_CANLI=1     runs the live trial. Without it both tests are skipped, never passed.
// IDPASS_KEYCLOAK_IMAGE   optional Keycloak image, for example the one built from this repository
// IDPASS_CHROME           optional Chromium path

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
// Exact versions, so the clean project is the same on every run.
const DEPENDENCIES = ['react@19.3.1', 'react-dom@19.3.1', 'keycloak-js@26.2.5', 'jose@6.3.1', 'esbuild@0.28.2']
const SHORT_TOKEN_SECONDS = 15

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

const live = process.env.IDPASS_P315_CANLI === '1'
const chrome = live ? findChrome() : null
const dockerReady = live && spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0
const skip = !live ? 'IDPASS_P315_CANLI=1 verilmedi. Gerçek Keycloak ve tarayıcı denemesi yapılmadı.'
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

// The React sample written by a developer who follows the sdk/react comments.
// The profile screen uses the hook. The settings screen does not.
const APP_SOURCE = `
import React, {useEffect, useState} from 'react'
import {createRoot} from 'react-dom/client'
import Keycloak from 'keycloak-js'
import * as jose from 'jose'
import {IdentityTokenVerifier} from '@atonota/idpass'
import {ReactLogin, useIdpassLogin} from '@atonota/idpass/sdk/react/login'

const app = {url: IDPASS_URL, realm: IDPASS_REALM, clientId: IDPASS_CLIENT, redirectUri: location.origin + '/'}
const verifier = new IdentityTokenVerifier({issuer: app.url + '/realms/' + app.realm, clientId: app.clientId, library: jose})
const login = new ReactLogin({app, Keycloak, verifier})
window.p315 = {mounts: 0}

function Profile() {
  const session = useIdpassLogin(React, login)
  useEffect(() => { window.p315.mounts++ }, [])
  return (
    <section id="profil" data-status={session.status}>
      <h1>Profil</h1>
      {session.authenticated
        ? <p>Giriş yapan kişi: <span id="kisi">{session.identity.subject}</span></p>
        : <button id="giris" onClick={() => login.signIn()}>Giriş yap</button>}
    </section>
  )
}

function Settings() {
  return <section id="ayarlar"><h1>Ayarlar</h1></section>
}

function App() {
  const [screen, setScreen] = useState('profil')
  return (
    <>
      <nav>
        <button id="ekran-profil" onClick={() => setScreen('profil')}>Profil</button>
        <button id="ekran-ayarlar" onClick={() => setScreen('ayarlar')}>Ayarlar</button>
      </nav>
      {screen === 'profil' ? <Profile /> : <Settings />}
    </>
  )
}

createRoot(document.getElementById('kok')).render(<App />)
`

// npm pack is what a registry would ship. The clean project installs only that file.
function cleanProject(work, keycloak, realm, clientId) {
  const project = join(work, 'react-app')
  mkdirSync(project)
  const [pack] = JSON.parse(run('npm', ['pack', '--json', '--pack-destination', work], {cwd: ROOT}))
  writeFileSync(join(project, 'package.json'), JSON.stringify({name: 'id-p315-react-app', private: true, type: 'module'}))
  run('npm', ['install', '--no-audit', '--no-fund', '--ignore-scripts', '--save-exact', join(work, pack.filename), ...DEPENDENCIES],
    {cwd: project, timeout: 300000})
  const installed = JSON.parse(readFileSync(join(project, 'node_modules/@atonota/idpass/package.json'), 'utf8'))
  const files = pack.files.map(file => file.path)
  // Without the React file the sample cannot be bundled. The tests report this instead of a build stack.
  if (!files.includes('sdk/react/login.mjs')) return {version: installed.version, files}
  mkdirSync(join(project, 'src'))
  writeFileSync(join(project, 'src/main.jsx'), APP_SOURCE)
  const out = join(project, 'dist')
  run(join(project, 'node_modules/.bin/esbuild'), ['src/main.jsx', '--bundle', '--format=esm', '--platform=browser',
    '--jsx=automatic', `--outfile=${join(out, 'app.js')}`, `--define:IDPASS_URL=${JSON.stringify(keycloak)}`,
    `--define:IDPASS_REALM=${JSON.stringify(realm)}`, `--define:IDPASS_CLIENT=${JSON.stringify(clientId)}`,
    '--define:process.env.NODE_ENV="production"'], {cwd: project})
  writeFileSync(join(out, 'index.html'), '<!doctype html><html lang="tr"><meta charset="utf-8"><title>ID-P315</title>' +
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
  socket.onmessage = ({data}) => {
    const message = JSON.parse(data)
    if (!message.id) return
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
  const work = mkdtempSync(join(tmpdir(), 'idpass-p315-'))
  const tag = randomBytes(4).toString('hex')
  const container = `idpass-p315-kc-${tag}`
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
  trial.realm = `p315-${tag}`
  trial.clientId = 'p315-react'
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
  console.log(`ID-P315 ortam: ${JSON.stringify(trial.versions)}`)
})

test.after(async () => {
  if (!trial) return
  await trial.browser?.close().catch(() => {})
  trial.server?.close()
  spawnSync('docker', ['rm', '-f', trial.container], {stdio: 'ignore'})
  rmSync(trial.work, {recursive: true, force: true})
})

// Opens the sample, waits for the first decision and returns what the profile screen shows.
async function profileScreen(tab) {
  await until(() => tab.evaluate(`!!document.querySelector('#profil') &&
    !['idle', 'loading'].includes(document.querySelector('#profil').dataset.status)`), 'profil ekranı')
  return tab.evaluate(`({status: document.querySelector('#profil').dataset.status,
    person: document.querySelector('#kisi')?.textContent ?? null, button: !!document.querySelector('#giris'),
    mounts: window.p315.mounts, href: location.href})`)
}

// The person presses the sign-in button and types the trial name and password into the real Keycloak page.
async function signIn(tab, name) {
  await tab.click('#giris')
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.keycloak)}) &&
    document.readyState === 'complete' && !!document.querySelector('#username')`), 'Keycloak giriş formu')
  await tab.evaluate(`(() => {
    document.querySelector('#username').value = ${JSON.stringify(name)}
    document.querySelector('#password').value = ${JSON.stringify(trial.people[name].password)}
    document.querySelector('#kc-form-login').requestSubmit()
  })()`)
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.app)})`), 'uygulamaya dönüş')
  return profileScreen(tab)
}

// Leaves the profile screen for the settings screen inside the app, then comes back.
async function leaveAndReturn(tab, pause = 0) {
  await tab.click('#ekran-ayarlar')
  await until(() => tab.evaluate(`!!document.querySelector('#ayarlar') && !document.querySelector('#profil')`), 'ayarlar ekranı')
  if (pause) await wait(pause)
  await tab.click('#ekran-profil')
  return profileScreen(tab)
}

async function setTokenLifespan(seconds) {
  const attributes = {...trial.client.attributes, 'access.token.lifespan': String(seconds)}
  await trial.api(`/${trial.realm}/clients/${trial.client.id}`, 'PUT', {...trial.client, attributes})
}

test('id-p315.test.mjs#bir: React örneği gerçek Keycloak girişinden sonra ekrana dönünce doğru profili gösterir', {skip}, async () => {
  assert.ok(trial.project.files.includes('sdk/react/login.mjs'), 'Dağıtılan pakette sdk/react/login.mjs yok')
  await setTokenLifespan(300)
  for (const name of ['ayse', 'berk']) {
    const tab = await trial.browser.tab()
    try {
      await tab.go(trial.app)
      const before = await profileScreen(tab)
      assert.equal(before.status, 'guest')
      assert.equal(before.button, true)

      const back = await signIn(tab, name)
      assert.equal(back.status, 'authenticated', `${name}: giriş tamamlandı`)
      assert.equal(back.person, trial.people[name].id, `${name}: kendi Keycloak kimliği görünür`)
      // The callback data was removed from the address bar.
      assert.equal(back.href, trial.app)

      const returned = await leaveAndReturn(tab)
      assert.equal(returned.mounts, back.mounts + 1, 'profil ekranı yeniden açıldı')
      assert.equal(returned.status, 'authenticated')
      assert.equal(returned.person, trial.people[name].id, `${name}: ekrana dönünce yine kendi profili görünür`)
      trial.steps.push({name, before: before.status, afterSignIn: back.person, afterReturn: returned.person})
    } finally {
      await tab.close()
    }
  }
  assert.notEqual(trial.people.ayse.id, trial.people.berk.id)
  console.log(`ID-P315 bir: ${JSON.stringify(trial.steps)}`)
})

test('id-p315.test.mjs#iki: süresi geçen oturum ekrana dönünce ve sayfa yenilenince yeniden gösterilmez', {skip}, async () => {
  assert.ok(trial.project.files.includes('sdk/react/login.mjs'), 'Dağıtılan pakette sdk/react/login.mjs yok')
  await setTokenLifespan(SHORT_TOKEN_SECONDS)
  const tab = await trial.browser.tab()
  try {
    await tab.go(trial.app)
    await profileScreen(tab)
    const back = await signIn(tab, 'ayse')
    assert.equal(back.status, 'authenticated')
    assert.equal(back.person, trial.people.ayse.id)

    // The person stays on the settings screen longer than the token lives.
    const returned = await leaveAndReturn(tab, (SHORT_TOKEN_SECONDS + 3) * 1000)
    assert.equal(returned.status, 'guest', 'süresi geçen oturum ekrana dönünce kapalı')
    assert.equal(returned.person, null, 'eski profil gösterilmez')
    assert.equal(returned.button, true)

    // A full page load does not bring the old person back either.
    await tab.go(trial.app)
    const reloaded = await profileScreen(tab)
    assert.equal(reloaded.status, 'guest')
    assert.equal(reloaded.person, null)
    console.log(`ID-P315 iki: ${JSON.stringify({afterSignIn: back.status, afterReturn: returned.status, afterReload: reloaded.status})}`)
  } finally {
    await tab.close()
    await setTokenLifespan(300)
  }
})
