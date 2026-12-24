import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawn, spawnSync} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:https'
import {homedir, tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'

// ID-P322 (IP-P27): the packed @atonota/idpass is installed into a clean TypeScript project.
// The project type checks the sdk/typescript sample, compiles it and opens it in a real Chromium.
// signIn accepts only HTTPS, so Keycloak and the sample both use a throwaway self-signed certificate.
// Keycloak runs in a throwaway local container. Every realm, person and password is made for this run.
// No production service, real account or customer data is used.
//
// IDPASS_P322_CANLI=1     runs the live trial. Without it both tests are skipped, never passed.
// IDPASS_KEYCLOAK_IMAGE   optional Keycloak image, for example the one built from this repository
// IDPASS_CHROME           optional Chromium path

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
// Exact versions, so the clean project is the same on every run.
const DEPENDENCIES = ['typescript@7.1.2', 'keycloak-js@26.2.5', 'jose@6.3.1', 'esbuild@0.28.2']
const ENTRY = 'sdk/typescript/login.ts'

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

const live = process.env.IDPASS_P322_CANLI === '1'
const chrome = live ? findChrome() : null
const dockerReady = live && spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0
const opensslReady = live && spawnSync('openssl', ['version'], {stdio: 'ignore'}).status === 0
const skip = !live ? 'IDPASS_P322_CANLI=1 verilmedi. Gerçek Keycloak ve tarayıcı denemesi yapılmadı.'
  : !dockerReady ? 'Docker çalışmıyor. Gerçek Keycloak denemesi yapılmadı.'
    : !opensslReady ? 'openssl bulunamadı. Deneme sertifikası üretilemedi.'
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

// The TypeScript sample written by a developer who follows the sdk/typescript comments.
// signIn runs on every page load. A null result means the page is a guest or navigation started.
const APP_SOURCE = `
import Keycloak from 'keycloak-js'
import * as jose from 'jose'
import {signIn} from '@atonota/idpass/sdk/typescript/login'

declare const IDPASS_ISSUER: string
declare const IDPASS_CLIENT: string

type Screen = {status: 'loading' | 'guest' | 'authenticated' | 'error', subject?: string}
const registration = {issuer: IDPASS_ISSUER, clientId: IDPASS_CLIENT, redirectUri: location.origin + '/'}
const root = document.querySelector<HTMLElement>('#kok')!

function show(screen: Screen): void {
  root.dataset.status = screen.status
  root.replaceChildren()
  if (screen.status === 'authenticated') {
    const line = document.createElement('p')
    const person = document.createElement('span')
    person.id = 'kisi'
    person.textContent = screen.subject ?? ''
    line.append('Giriş yapan kişi: ', person)
    root.append(line)
    return
  }
  if (screen.status === 'error') {
    const line = document.createElement('p')
    line.id = 'hata'
    line.textContent = 'Giriş tamamlanamadı.'
    root.append(line)
  }
  const button = document.createElement('button')
  button.id = 'giris'
  button.textContent = 'Giriş yap'
  button.addEventListener('click', () => { void start() })
  root.append(button)
}

async function start(): Promise<void> {
  show({status: 'loading'})
  try {
    const identity = await signIn(registration, Keycloak, jose)
    if (identity) show({status: 'authenticated', subject: identity.subject})
  } catch {
    show({status: 'error'})
  }
}

const returning = ['state', 'code', 'error', 'iss'].some(name => new URLSearchParams(location.search).has(name))
if (returning) void start()
else show({status: 'guest'})
`

const TSCONFIG = {
  compilerOptions: {
    target: 'ES2022', module: 'ESNext', moduleResolution: 'bundler', lib: ['ES2022', 'DOM', 'DOM.Iterable'],
    strict: true, noEmit: true, skipLibCheck: true, types: [],
  },
  include: ['src'],
}

// A throwaway certificate for localhost. Keycloak and the sample both use it.
function certificate(work) {
  const dir = join(work, 'cert')
  mkdirSync(dir)
  run('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')])
  // docker cp keeps these modes. The Keycloak user in the container must read the throwaway files.
  chmodSync(dir, 0o755)
  for (const file of ['key.pem', 'cert.pem']) chmodSync(join(dir, file), 0o644)
  return {dir, key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem'))}
}

// npm pack is what a registry would ship. The clean project installs only that file.
function cleanProject(work, issuer, clientId) {
  const project = join(work, 'ts-app')
  mkdirSync(project)
  const [pack] = JSON.parse(run('npm', ['pack', '--json', '--pack-destination', work], {cwd: ROOT}))
  writeFileSync(join(project, 'package.json'), JSON.stringify({name: 'id-p322-ts-app', private: true, type: 'module'}))
  run('npm', ['install', '--no-audit', '--no-fund', '--ignore-scripts', '--save-exact', join(work, pack.filename), ...DEPENDENCIES],
    {cwd: project, timeout: 300000})
  const installed = JSON.parse(readFileSync(join(project, 'node_modules/@atonota/idpass/package.json'), 'utf8'))
  const files = pack.files.map(file => file.path)
  const result = {version: installed.version, files, project}
  // Without the TypeScript file the sample cannot be checked. The tests report this instead of a compiler stack.
  if (!files.includes(ENTRY)) return result
  mkdirSync(join(project, 'src'))
  writeFileSync(join(project, 'src/main.ts'), APP_SOURCE)
  writeFileSync(join(project, 'tsconfig.json'), JSON.stringify(TSCONFIG))
  const check = spawnSync(join(project, 'node_modules/.bin/tsc'), ['-p', 'tsconfig.json', '--pretty', 'false'],
    {cwd: project, encoding: 'utf8'})
  result.typecheck = {status: check.status, output: (check.stdout + check.stderr).trim()}
  if (check.status !== 0) return result
  const out = join(project, 'dist')
  run(join(project, 'node_modules/.bin/esbuild'), ['src/main.ts', '--bundle', '--format=esm', '--platform=browser',
    `--outfile=${join(out, 'app.js')}`, `--define:IDPASS_ISSUER=${JSON.stringify(issuer)}`,
    `--define:IDPASS_CLIENT=${JSON.stringify(clientId)}`], {cwd: project})
  writeFileSync(join(out, 'index.html'), '<!doctype html><html lang="tr"><meta charset="utf-8"><title>ID-P322</title>' +
    '<div id="kok" data-status="idle"></div><script type="module" src="/app.js"></script></html>')
  result.out = out
  return result
}

// Serves the compiled sample over HTTPS on a loopback port. Every path that is not the bundle gets the page.
function serve(dir, tls) {
  const server = createServer({key: tls.key, cert: tls.cert}, (req, res) => {
    const path = new URL(req.url, 'https://localhost').pathname
    const asset = path === '/app.js'
    res.writeHead(200, {'content-type': asset ? 'text/javascript' : 'text/html; charset=utf-8', 'cache-control': 'no-store'})
    res.end(readFileSync(join(dir, asset ? 'app.js' : 'index.html')))
  })
  return new Promise(done => server.listen(0, '127.0.0.1', () => done(server)))
}

// A real Chromium driven over the DevTools protocol. No extra package is needed.
// The throwaway certificate is not trusted by the system, so this browser ignores certificate errors.
async function launchChrome(work) {
  const profile = join(work, 'chrome')
  mkdirSync(profile)
  const proc = spawn(chrome, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--ignore-certificate-errors', '--no-first-run', '--no-default-browser-check', 'about:blank'], {stdio: 'ignore'})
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
        // Changes the body of every response whose address matches the pattern.
        async rewrite(urlPattern, change) {
          const changed = []
          events.add(async message => {
            if (message.sessionId !== sessionId || message.method !== 'Fetch.requestPaused') return
            const {requestId, request, responseStatusCode, responseHeaders} = message.params
            if (request.method !== 'POST' || responseStatusCode === undefined) {
              await call('Fetch.continueRequest', {requestId})
              return
            }
            const {body, base64Encoded} = await call('Fetch.getResponseBody', {requestId})
            const text = base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body
            const next = change(text)
            changed.push(next !== text)
            await call('Fetch.fulfillRequest', {requestId, responseCode: responseStatusCode,
              responseHeaders: responseHeaders.filter(h => h.name.toLowerCase() !== 'content-length'),
              body: Buffer.from(next).toString('base64')})
          })
          await call('Fetch.enable', {patterns: [{urlPattern, requestStage: 'Response'}]})
          return {changed: () => changed.filter(Boolean).length}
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
  const work = mkdtempSync(join(tmpdir(), 'idpass-p322-'))
  const tag = randomBytes(4).toString('hex')
  const container = `idpass-p322-kc-${tag}`
  const adminPassword = randomBytes(18).toString('base64url')
  trial = {work, container, steps: []}
  const tls = certificate(work)
  // The admin password travels through the environment, never through a command argument.
  // The certificate is copied into the container before it starts. No host folder is shared.
  run('docker', ['create', '--rm', '--name', container, '-p', '127.0.0.1::8080', '-p', '127.0.0.1::8443',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=deneme-yonetici', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD', IMAGE, 'start-dev',
    '--https-certificate-file=/tmp/p322/cert.pem', '--https-certificate-key-file=/tmp/p322/key.pem'],
  {env: {...process.env, KC_BOOTSTRAP_ADMIN_PASSWORD: adminPassword}})
  run('docker', ['cp', tls.dir + '/.', `${container}:/tmp/p322`])
  run('docker', ['start', container])
  const port = inside => run('docker', ['port', container, `${inside}/tcp`]).trim().split('\n')[0].split(':').pop()
  const admin = `http://localhost:${port(8080)}`
  const keycloak = `https://localhost:${port(8443)}`
  trial.keycloak = keycloak
  await until(async () => (await fetch(`${admin}/realms/master`)).ok, 'Keycloak', 1800)
  const token = await (await fetch(`${admin}/realms/master/protocol/openid-connect/token`, {method: 'POST',
    body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'deneme-yonetici', password: adminPassword})})).json()
  const api = async (path, method = 'GET', body) => {
    const response = await fetch(`${admin}/admin/realms${path}`, {method,
      headers: {authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
    if (!response.ok) throw new Error(`Keycloak ${method} ${path}: ${response.status}`)
    return response
  }
  trial.realm = `p322-${tag}`
  trial.clientId = 'p322-ts'
  trial.issuer = `${keycloak}/realms/${trial.realm}`
  await api('', 'POST', {realm: trial.realm, enabled: true, sslRequired: 'external'})

  const project = cleanProject(work, trial.issuer, trial.clientId)
  trial.project = project
  trial.versions = {idpass: project.version, keycloak: IMAGE, node: process.version, dependencies: DEPENDENCIES,
    typescript: existsSync(join(project.project, 'node_modules/.bin/tsc')) ? run(join(project.project, 'node_modules/.bin/tsc'), ['--version']).trim() : null}
  if (!project.out) return
  const server = await serve(project.out, tls)
  trial.server = server
  trial.app = `https://localhost:${server.address().port}/`
  await api(`/${trial.realm}/clients`, 'POST', {clientId: trial.clientId, protocol: 'openid-connect', publicClient: true,
    standardFlowEnabled: true, directAccessGrantsEnabled: false, implicitFlowEnabled: false,
    redirectUris: [trial.app], webOrigins: ['+'], attributes: {'pkce.code.challenge.method': 'S256'}})

  trial.people = {}
  for (const name of ['ayse', 'berk']) {
    const password = randomBytes(18).toString('base64url')
    const created = await api(`/${trial.realm}/users`, 'POST', {username: name, email: `${name}@deneme.test`, emailVerified: true,
      firstName: name, lastName: 'Deneme', enabled: true, credentials: [{type: 'password', value: password, temporary: false}]})
    trial.people[name] = {password, id: created.headers.get('location').split('/').pop()}
  }
  trial.browser = await launchChrome(work)
  trial.versions.chromium = run(chrome, ['--version']).trim()
  console.log(`ID-P322 ortam: ${JSON.stringify(trial.versions)}`)
})

test.after(async () => {
  if (!trial) return
  await trial.browser?.close().catch(() => {})
  trial.server?.close()
  spawnSync('docker', ['rm', '-f', trial.container], {stdio: 'ignore'})
  rmSync(trial.work, {recursive: true, force: true})
})

// The distributed package must carry the TypeScript sample, and the clean project must type check it.
function assertCompiled() {
  assert.ok(trial.project.files.includes(ENTRY), `Dağıtılan pakette ${ENTRY} yok`)
  assert.equal(trial.project.typecheck.status, 0, `Tip denetimi geçmedi:\n${trial.project.typecheck.output}`)
  assert.ok(trial.project.out, 'Derlenmiş istemci üretilmedi')
}

const SCREEN = `({status: document.querySelector('#kok')?.dataset.status ?? null,
  person: document.querySelector('#kisi')?.textContent ?? null, button: !!document.querySelector('#giris'),
  error: !!document.querySelector('#hata'), text: document.body.innerText, href: location.href})`

// Waits until the sample has decided what to show and returns the screen.
async function screen(tab) {
  await until(() => tab.evaluate(`!!document.querySelector('#kok') &&
    !['idle', 'loading'].includes(document.querySelector('#kok').dataset.status)`), 'örnek ekranı')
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
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.app)})`), 'uygulamaya dönüş')
}

test('id-p322.test.mjs#bir: derlenmiş TypeScript örneği gerçek Keycloak ile tarayıcıda girişi tamamlar', {skip}, async () => {
  assertCompiled()
  for (const name of ['ayse', 'berk']) {
    const tab = await trial.browser.tab()
    try {
      await tab.go(trial.app)
      const before = await screen(tab)
      assert.equal(before.status, 'guest')
      assert.equal(before.button, true)

      await typePassword(tab, name)
      const back = await screen(tab)
      assert.equal(back.status, 'authenticated', `${name}: giriş tamamlandı`)
      assert.equal(back.person, trial.people[name].id, `${name}: kendi Keycloak kimliği görünür`)
      trial.steps.push({name, before: before.status, afterSignIn: back.status, person: back.person})
    } finally {
      await tab.close()
    }
  }
  assert.notEqual(trial.people.ayse.id, trial.people.berk.id)
  console.log(`ID-P322 bir: ${JSON.stringify(trial.steps)}`)
})

test('id-p322.test.mjs#iki: bozulan kimlik yanıtı kişiyi oturum açmış göstermez', {skip}, async () => {
  assertCompiled()
  const tab = await trial.browser.tab()
  try {
    await tab.go(trial.app)
    await screen(tab)
    // The real Keycloak token answer reaches the page with one changed letter in the identity token signature.
    const token = await tab.rewrite('*/protocol/openid-connect/token*', text => {
      const answer = JSON.parse(text)
      const last = answer.id_token.at(-2) === 'A' ? 'B' : 'A'
      answer.id_token = answer.id_token.slice(0, -2) + last + answer.id_token.at(-1)
      return JSON.stringify(answer)
    })
    await typePassword(tab, 'ayse')
    const back = await screen(tab)
    assert.equal(token.changed(), 1, 'Keycloak kimlik yanıtı bir kez bozuldu')
    assert.equal(back.status, 'error')
    assert.equal(back.error, true)
    assert.equal(back.person, null)
    assert.equal(back.text.includes(trial.people.ayse.id), false, 'kişinin kimliği ekranda görünmedi')
    assert.equal(back.button, true, 'kişi yeniden giriş yapabilir')
    console.log(`ID-P322 iki: ${JSON.stringify({changed: token.changed(), status: back.status, person: back.person})}`)
  } finally {
    await tab.close()
  }
})
