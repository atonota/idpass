import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {dirname, join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {CapacitorLogin, capacitorBrowser} from '../sdk/capacitor/login.mjs'
import {startApp} from '../sdk/capacitor/example/src/app.mjs'

// IP-P15: the small Capacitor sample in sdk/capacitor/example.
// These tests stand in for the phone. They do not replace a test on a real iPhone or Android phone.

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const example = join(root, 'sdk/capacitor/example')
const issuer = 'https://giris.example.test/realms/deneme'
const clientId = 'ada-capacitor'
const redirectUri = 'https://ada.example.test/idpass/callback'

// Stand-in for @capacitor/app and @capacitor/browser. The test plays the phone.
function phone({launchUrl = null} = {}) {
  const listeners = new Map()
  const opened = []
  const listen = (name, handler) => {
    if (!listeners.has(name)) listeners.set(name, new Set())
    listeners.get(name).add(handler)
    return Promise.resolve({remove: async () => { listeners.get(name).delete(handler) }})
  }
  const emit = (name, event) => { for (const handler of [...(listeners.get(name) ?? [])]) handler(event) }
  let waiting
  let opening = new Promise(done => { waiting = done })
  const App = {addListener: listen, getLaunchUrl: async () => (launchUrl ? {url: launchUrl} : undefined)}
  const Browser = {
    addListener: listen,
    async open({url}) { opened.push(url); waiting(url); opening = new Promise(done => { waiting = done }) },
    async close() {},
  }
  return {
    plugins: {App, Browser},
    opened,
    nextOpen: () => opening,
    emit,
    // The person leaves the app for the browser. The phone moves the app to the background.
    toBackground() { emit('appStateChange', {isActive: false}); emit('pause') },
    // The app link or the person brings the app back to the front.
    toForeground() { emit('resume'); emit('appStateChange', {isActive: true}) },
  }
}

function signedToken(claims) {
  return `e30.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.sig`
}

// Stand-in for Keycloak. It gives a code once and answers the token request for it.
function keycloak({clock, lifetime = 300}) {
  const calls = []
  let nonce
  const fetch = async (url, init) => {
    calls.push(url)
    const body = new URLSearchParams(init.body)
    if (body.get('code') !== 'dogru-kod') return {ok: false, json: async () => ({})}
    const now = Math.floor(clock.now / 1000)
    return {ok: true, json: async () => ({
      token_type: 'Bearer', expires_in: lifetime, access_token: 'erisim',
      id_token: signedToken({iss: issuer, aud: clientId, sub: 'kisi-1', nonce, iat: now, exp: now + lifetime,
        preferred_username: 'deneme-kisi'}),
    })}
  }
  const verify = async token => ({payload: JSON.parse(Buffer.from(token.split('.')[1], 'base64url'))})
  return {fetch, verify, calls, remember: url => { nonce = new URL(url).searchParams.get('nonce') }}
}

function setup({launchUrl, lifetime} = {}) {
  const clock = {now: Date.UTC(2026, 11, 24, 12)}
  const device = phone({launchUrl})
  const server = keycloak({clock, lifetime})
  const login = new CapacitorLogin({issuer, clientId, redirectUri, verify: server.verify, fetch: server.fetch,
    authorize: capacitorBrowser(device.plugins), now: () => clock.now})
  const screens = []
  const show = screen => screens.push(screen)
  return {clock, device, server, login, screens, show, last: () => screens.at(-1)}
}

const own = (url, extra = {}) => {
  const link = new URL(redirectUri)
  link.search = new URLSearchParams({state: new URL(url).searchParams.get('state'), code: 'dogru-kod', ...extra}).toString()
  return link.href
}

test('id-p310-example.test.mjs#bir: örnek uygulama arka plandan dönen bağlantıyla oturum açar', async () => {
  const {clock, device, server, login, show, last, screens} = setup()
  const app = await startApp({login, App: device.plugins.App, redirectUri, show})
  assert.deepEqual(last(), {status: 'signed-out', account: null, message: null})

  const done = app.signIn()
  const url = await device.nextOpen()
  server.remember(url)
  assert.equal(last().status, 'waiting')
  assert.equal(new URL(url).origin + new URL(url).pathname, `${issuer}/protocol/openid-connect/auth`)
  assert.equal(new URL(url).searchParams.get('redirect_uri'), redirectUri)

  // The app goes to the background. A second tap does not start another sign-in.
  device.toBackground()
  await app.signIn()
  assert.equal(device.opened.length, 1)
  // The app link brings the app back from the background.
  device.emit('appUrlOpen', {url: own(url)})
  device.toForeground()
  await done
  assert.deepEqual(last(), {status: 'signed-in', account: {subject: 'kisi-1', username: 'deneme-kisi', email: null},
    message: null})
  assert.deepEqual(server.calls, [`${issuer}/protocol/openid-connect/token`])

  // A short trip to the background keeps the session.
  device.toBackground()
  device.toForeground()
  assert.equal(last().status, 'signed-in')

  // The session ends while the app is in the background. The app shows this when it comes back.
  device.toBackground()
  clock.now += 301_000
  device.toForeground()
  assert.deepEqual(last(), {status: 'signed-out', account: null, message: 'expired'})
  assert.ok(screens.every(screen => !JSON.stringify(screen).includes('erisim')))
})

test('id-p310-example.test.mjs#iki: örnek uygulama farklı uygulama bağlantısını reddeder', async t => {
  await t.test('giriş beklerken gelen yabancı bağlantılar oturum açmaz', async () => {
    const {device, server, login, show, last} = setup()
    const app = await startApp({login, App: device.plugins.App, redirectUri, show})
    const done = app.signIn()
    const url = await device.nextOpen()
    server.remember(url)
    device.toBackground()
    const state = new URL(url).searchParams.get('state')
    for (const foreign of [
      `https://bora.example.test/idpass/callback?state=${state}&code=dogru-kod`,
      `https://ada.example.test.kotu.test/idpass/callback?state=${state}&code=dogru-kod`,
      `http://ada.example.test/idpass/callback?state=${state}&code=dogru-kod`,
      `https://ada.example.test/idpass/callback/baska?state=${state}&code=dogru-kod`,
      `boraapp://idpass/callback?state=${state}&code=dogru-kod`,
    ]) device.emit('appUrlOpen', {url: foreign})
    // The person closes the browser and comes back to the app.
    device.emit('browserFinished')
    device.toForeground()
    await done
    assert.deepEqual(last(), {status: 'signed-out', account: null, message: 'cancelled'})
    assert.deepEqual(server.calls, [])
    assert.equal(login.accessToken, null)
  })

  await t.test('kendi adresine başka girişin yanıtı gelirse oturum açılmaz', async () => {
    const {device, server, login, show, last} = setup()
    const app = await startApp({login, App: device.plugins.App, redirectUri, show})
    const done = app.signIn()
    const url = await device.nextOpen()
    server.remember(url)
    device.emit('appUrlOpen', {url: `${redirectUri}?state=baska-giris&code=dogru-kod`})
    device.toForeground()
    await done
    assert.deepEqual(last(), {status: 'signed-out', account: null, message: 'failed'})
    assert.deepEqual(server.calls, [])
  })

  await t.test('uygulama yeniden başlarsa açılış bağlantısı kullanılmaz', async () => {
    // The phone ended the app in the background. The app starts again from its own app link.
    const restarted = setup({launchUrl: `${redirectUri}?state=eski&code=dogru-kod`})
    await startApp({login: restarted.login, App: restarted.device.plugins.App, redirectUri, show: restarted.show})
    assert.deepEqual(restarted.last(), {status: 'signed-out', account: null, message: 'interrupted'})
    assert.deepEqual(restarted.server.calls, [])

    // Another app's link opens the app. The app starts as usual and ignores it.
    const foreign = setup({launchUrl: 'https://bora.example.test/idpass/callback?state=eski&code=dogru-kod'})
    await startApp({login: foreign.login, App: foreign.device.plugins.App, redirectUri, show: foreign.show})
    assert.deepEqual(foreign.last(), {status: 'signed-out', account: null, message: null})
    assert.deepEqual(foreign.server.calls, [])
  })
})

test('id-p310-example.test.mjs#uc: örnek temiz projede kurulacak dosyaları taşır', () => {
  const pkg = JSON.parse(readFileSync(join(example, 'package.json'), 'utf8'))
  const repo = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
  const config = JSON.parse(readFileSync(join(example, 'capacitor.config.json'), 'utf8'))
  const main = readFileSync(join(example, 'src/main.mjs'), 'utf8')
  // The sample uses the idpass package through its public export, not a relative path.
  assert.equal(pkg.dependencies['@atonota/idpass'], 'file:../../..')
  assert.match(main, /from '@atonota\/idpass\/sdk\/capacitor\/login'/)
  assert.doesNotMatch(main, /\.\.\/login\.mjs/)
  assert.equal(repo.exports['./sdk/*'], './sdk/*.mjs')
  assert.ok(repo.files.includes('sdk/capacitor/login.mjs'))
  for (const name of ['@capacitor/app', '@capacitor/browser', '@capacitor/core', '@capacitor/android', '@capacitor/ios', 'jose']) {
    assert.match(pkg.dependencies[name] ?? '', /^\^\d+\.\d+\.\d+$/, name)
  }
  assert.match(pkg.devDependencies['@capacitor/cli'] ?? '', /^\^\d+\.\d+\.\d+$/)
  assert.equal(config.webDir, 'dist')
  // Each phone opens the sample only from a verified https app link.
  assert.match(config.appId, /^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$/)
  assert.ok(existsSync(join(example, 'index.html')))
  assert.ok(existsSync(join(example, '.env.example')))
  const env = readFileSync(join(example, '.env.example'), 'utf8')
  assert.match(env, /^VITE_IDPASS_REDIRECT_URI=https:\/\//m)
  assert.doesNotMatch(env, /secret|password|parola/i)
})

// Installs the sample in an empty folder from the npm registry and builds it.
// Set IDPASS_P310_TEMIZ=1 to run it. The test needs network access to the npm registry.
test('id-p310-example.test.mjs#dort: örnek boş klasörde kurulur ve derlenir',
  {skip: process.env.IDPASS_P310_TEMIZ === '1' ? false : 'IDPASS_P310_TEMIZ=1 verilmedi. Temiz kurulum denenmedi.'}, t => {
    const dir = mkdtempSync(join(tmpdir(), 'idpass-p310-temiz-'))
    t.after(() => rmSync(dir, {recursive: true, force: true}))
    const app = join(dir, 'app')
    cpSync(example, app, {recursive: true, filter: path => !/[/\\](node_modules|dist|android|ios)$/.test(path)})
    const pkg = JSON.parse(readFileSync(join(app, 'package.json'), 'utf8'))
    pkg.dependencies['@atonota/idpass'] = `file:${root}`
    writeFileSync(join(app, 'package.json'), JSON.stringify(pkg, null, 2))
    writeFileSync(join(app, '.env'), readFileSync(join(app, '.env.example')))
    const run = (cmd, args) => execFileSync(cmd, args, {cwd: app, stdio: 'pipe', encoding: 'utf8', timeout: 300_000})
    run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund'])
    run('npm', ['run', 'build'])
    assert.ok(existsSync(join(app, 'dist/index.html')))
    const bundle = readdirSync(join(app, 'dist/assets')).filter(name => name.endsWith('.js'))
      .map(name => readFileSync(join(app, 'dist/assets', name), 'utf8')).join('\n')
    assert.match(bundle, /protocol\/openid-connect\/auth/)
    assert.match(bundle, /code_challenge_method/)
    run('npx', ['cap', 'sync', 'web'])
  })
