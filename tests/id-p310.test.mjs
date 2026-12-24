import test from 'node:test'
import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {existsSync, mkdtempSync, readFileSync, readdirSync, rmSync} from 'node:fs'
import {request} from 'node:https'
import {homedir, tmpdir} from 'node:os'
import {join} from 'node:path'
import {CapacitorLogin, capacitorBrowser} from '../sdk/capacitor/login.mjs'

// IP-P15: the sdk/capacitor sample signs in against a real Keycloak through an external browser.
// A real Chromium plays the system browser. The app link it reaches is handed to the app,
// as the phone does when the app comes back from the background.
// Only a local trial Keycloak on a loopback https address is used. Each run makes its own realm and deletes it.
//
// IDPASS_P310_KEYCLOAK   https loopback address, for example https://localhost:18443
// IDPASS_P310_CA         PEM file of the trial server certificate
// IDPASS_P310_ADMIN_USER and IDPASS_P310_ADMIN_PASSWORD  admin of that trial server only
// IDPASS_CHROME          optional Chromium path

const live = process.env.IDPASS_P310_KEYCLOAK?.replace(/\/+$/, '')
const loopback = (() => {
  try {
    const url = new URL(live)
    return url.protocol === 'https:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)
  } catch { return false }
})()

function findChrome() {
  if (process.env.IDPASS_CHROME) return existsSync(process.env.IDPASS_CHROME) ? process.env.IDPASS_CHROME : null
  const found = []
  const cache = process.platform === 'darwin' ? join(homedir(), 'Library/Caches/ms-playwright') : join(homedir(), '.cache/ms-playwright')
  if (existsSync(cache)) {
    for (const dir of readdirSync(cache).filter(name => /^chromium-\d+$/.test(name)).sort().reverse()) {
      found.push(join(cache, dir, 'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing'),
        join(cache, dir, 'chrome-mac/Chromium.app/Contents/MacOS/Chromium'), join(cache, dir, 'chrome-linux/chrome'),
        join(cache, dir, 'chrome-linux64/chrome'))
    }
  }
  found.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium')
  return found.find(path => existsSync(path)) ?? null
}

const chrome = findChrome()
const skip = !loopback ? 'IDPASS_P310_KEYCLOAK yerel https deneme adresi verilmedi. Canlı deneme yapılmadı.'
  : !chrome ? 'Chromium bulunamadı. Gerçek tarayıcı denemesi yapılmadı.' : false

// fetch for Node that trusts only the trial server certificate.
function trustedFetch(ca) {
  return (url, init = {}) => new Promise((resolve, reject) => {
    const req = request(url, {method: init.method ?? 'GET', headers: init.headers, ca}, res => {
      const chunks = []
      res.on('data', chunk => chunks.push(chunk))
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString()
        resolve({ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode,
          headers: {get: name => res.headers[name.toLowerCase()] ?? null},
          text: async () => text, json: async () => JSON.parse(text)})
      })
    })
    req.on('error', reject)
    if (init.body) req.write(init.body)
    req.end()
  })
}

// Checks the ID token with the realm keys, as jose jwtVerify does.
function realmVerify(send, issuer) {
  return async (token, {issuer: iss, audience, algorithms, maxTokenAge}) => {
    const [head, body, signature] = token.split('.')
    const header = JSON.parse(Buffer.from(head, 'base64url'))
    if (!algorithms.includes(header.alg) || header.alg !== 'RS256') throw new Error('alg')
    const {keys} = await (await send(`${issuer}/protocol/openid-connect/certs`)).json()
    const jwk = keys.find(key => key.kid === header.kid && key.use === 'sig')
    if (!jwk) throw new Error('kid')
    const key = await crypto.subtle.importKey('jwk', {kty: jwk.kty, n: jwk.n, e: jwk.e, alg: 'RS256'},
      {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'}, false, ['verify'])
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, Buffer.from(signature, 'base64url'),
      new TextEncoder().encode(`${head}.${body}`))
    if (!ok) throw new Error('signature verification failed')
    const payload = JSON.parse(Buffer.from(body, 'base64url'))
    const now = Math.floor(Date.now() / 1000)
    if (payload.iss !== iss || ![payload.aud].flat().includes(audience)) throw new Error('claim')
    if (payload.exp <= now || now - payload.iat > maxTokenAge) throw new Error('expired')
    return {payload, protectedHeader: header}
  }
}

// A real Chromium driven over the DevTools protocol. No extra package is needed.
async function launchChrome() {
  const profile = mkdtempSync(join(tmpdir(), 'idpass-p310-'))
  // The trial server has a self-signed certificate. Only this throwaway browser profile accepts it.
  const proc = spawn(chrome, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', '--ignore-certificate-errors', 'about:blank'], {stdio: 'ignore'})
  const portFile = join(profile, 'DevToolsActivePort')
  for (let i = 0; i < 200 && !existsSync(portFile); i++) await new Promise(done => setTimeout(done, 50))
  const [port, path] = readFileSync(portFile, 'utf8').trim().split('\n')
  const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`)
  await new Promise((done, fail) => { socket.onopen = done; socket.onerror = fail })
  let next = 0
  const waiting = new Map()
  const handlers = new Set()
  socket.onmessage = ({data}) => {
    const message = JSON.parse(data)
    if (message.id) {
      const entry = waiting.get(message.id)
      waiting.delete(message.id)
      if (message.error) entry.fail(new Error(message.error.message))
      else entry.done(message.result)
    } else {
      for (const handler of handlers) handler(message)
    }
  }
  const send = (method, params = {}, sessionId) => new Promise((done, fail) => {
    const id = ++next
    waiting.set(id, {done, fail})
    socket.send(JSON.stringify({id, method, params, sessionId}))
  })
  return {
    send,
    on(handler) { handlers.add(handler); return () => handlers.delete(handler) },
    async close() {
      socket.close()
      proc.kill()
      await new Promise(done => proc.once('exit', done))
      rmSync(profile, {recursive: true, force: true})
    },
  }
}

const until = async (check, what) => {
  for (let i = 0; i < 300; i++) {
    const value = await check()
    if (value) return value
    await new Promise(done => setTimeout(done, 50))
  }
  throw new Error(`Beklenen durum gelmedi: ${what}`)
}

// Stands in for @capacitor/browser and @capacitor/app on the phone, backed by a real browser tab.
// When the tab reaches an https address under example.test, the phone stops the page and hands the
// app link to the app. route(link) chooses which links reach this app. person(tab) is what the person does.
function phone(browser, {appLinks, person, route = link => [link]}) {
  const listeners = new Map()
  const removed = []
  const seen = []
  let closed = 0
  let tab
  let context
  const listen = (name, handler) => {
    listeners.set(name, handler)
    return Promise.resolve({remove: async () => { removed.push(name); listeners.delete(name) }})
  }
  const Browser = {
    addListener: listen,
    async open({url}) {
      // Each phone has its own browser cookies. A sign-in on one phone does not carry over to another.
      context ??= (await browser.send('Target.createBrowserContext')).browserContextId
      const {targetId} = await browser.send('Target.createTarget', {url: 'about:blank', browserContextId: context})
      const {sessionId} = await browser.send('Target.attachToTarget', {targetId, flatten: true})
      const run = (method, params) => browser.send(method, params, sessionId)
      const stop = browser.on(async message => {
        if (message.sessionId !== sessionId || message.method !== 'Fetch.requestPaused') return
        const link = message.params.request.url
        seen.push(link)
        await run('Fetch.failRequest', {requestId: message.params.requestId, errorReason: 'Aborted'}).catch(() => {})
        // The app was in the background while the browser was open. The app link brings it back.
        for (const delivered of route(link)) listeners.get('appUrlOpen')?.({url: delivered})
      })
      await run('Fetch.enable', {patterns: appLinks.map(urlPattern => ({urlPattern, requestStage: 'Request'}))})
      await run('Runtime.enable')
      tab = {
        targetId,
        evaluate: async expression => (await run('Runtime.evaluate', {expression, returnByValue: true})).result.value,
        finish: () => listeners.get('browserFinished')?.(),
        // Another app link reaches this app while the browser is open.
        deliver: link => listeners.get('appUrlOpen')?.({url: link}),
        async close() {
          stop()
          await browser.send('Target.closeTarget', {targetId}).catch(() => {})
        },
      }
      await run('Page.navigate', {url})
      // Browser.open resolves once the browser shows the page. The person acts afterwards.
      person(tab).catch(error => { tab.error = error; tab.finish() })
    },
    async close() {
      closed++
      await tab?.close()
    },
  }
  return {plugins: {Browser, App: {addListener: listen}}, removed, seen, closed: () => closed, tab: () => tab}
}

// The person types the trial user name and password into the real Keycloak sign-in page.
const signsIn = (username, password) => async tab => {
  await until(() => tab.evaluate(`document.readyState === 'complete' && !!document.querySelector('#username')`), 'giriş formu')
  await tab.evaluate(`(() => {
    document.querySelector('#username').value = ${JSON.stringify(username)}
    document.querySelector('#password').value = ${JSON.stringify(password)}
    document.querySelector('#kc-form-login').requestSubmit()
  })()`)
}

// The person reads the Keycloak page and closes the browser without signing in.
const readsAndCloses = notes => async tab => {
  notes.text = await until(() => tab.evaluate(`document.readyState === 'complete' && location.protocol === 'https:' &&
    document.body?.innerText`), 'Keycloak sayfası')
  notes.form = await tab.evaluate(`!!document.querySelector('#username')`)
  tab.finish()
}

async function trial(t) {
  const ca = readFileSync(process.env.IDPASS_P310_CA)
  const send = trustedFetch(ca)
  const form = values => new URLSearchParams(values).toString()
  const ok = async response => { if (!response.ok) throw new Error(`Keycloak ${response.status}`); return response }
  const {access_token: admin} = await (await ok(await send(`${live}/realms/master/protocol/openid-connect/token`, {method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: form({grant_type: 'password', client_id: 'admin-cli', username: process.env.IDPASS_P310_ADMIN_USER,
      password: process.env.IDPASS_P310_ADMIN_PASSWORD})}))).json()
  const api = (path, method = 'GET', body) => send(`${live}/admin/realms${path}`, {method,
    headers: {authorization: `Bearer ${admin}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
  const realm = `p310-${randomBytes(4).toString('hex')}`
  await ok(await api('', 'POST', {realm, enabled: true}))
  t.after(() => api(`/${realm}`, 'DELETE'))
  const apps = {
    ada: {clientId: 'ada-capacitor', redirectUri: 'https://ada.example.test/idpass/callback'},
    bora: {clientId: 'bora-capacitor', redirectUri: 'https://bora.example.test/idpass/callback'},
  }
  for (const app of Object.values(apps)) {
    await ok(await api(`/${realm}/clients`, 'POST', {clientId: app.clientId, protocol: 'openid-connect', publicClient: true,
      standardFlowEnabled: true, directAccessGrantsEnabled: false, redirectUris: [app.redirectUri],
      attributes: {'pkce.code.challenge.method': 'S256'}}))
  }
  const password = randomBytes(18).toString('base64url')
  const created = await ok(await api(`/${realm}/users`, 'POST', {username: 'deneme-kisi', email: 'deneme-kisi@deneme.test',
    emailVerified: true, firstName: 'Deneme', lastName: 'Kisi', enabled: true,
    credentials: [{type: 'password', value: password, temporary: false}]}))
  const userId = created.headers.get('location').split('/').pop()
  const issuer = `${live}/realms/${realm}`
  const calls = []
  const counted = (url, init) => { calls.push(url); return send(url, init) }
  const browser = await launchChrome()
  t.after(() => browser.close())
  const appLinks = ['https://*.example.test/*']
  const login = (app, device, extra = {}) => new CapacitorLogin({issuer, clientId: app.clientId, redirectUri: app.redirectUri,
    verify: realmVerify(send, issuer), fetch: counted, authorize: capacitorBrowser(device.plugins), ...extra})
  return {apps, userId, password, issuer, calls, browser, appLinks, login}
}

test('id-p310.test.mjs#bir: Capacitor örneği gerçek Keycloak ve harici tarayıcıyla girişten döner', {skip}, async t => {
  const {apps, userId, password, issuer, calls, browser, appLinks, login} = await trial(t)
  const device = phone(browser, {appLinks, person: signsIn('deneme-kisi', password)})
  const ada = login(apps.ada, device)
  const account = await ada.signIn()
  assert.equal(device.tab().error, undefined)
  assert.deepEqual(account, {subject: userId, username: 'deneme-kisi', email: 'deneme-kisi@deneme.test'})
  assert.deepEqual(ada.account, account)
  assert.ok(ada.accessToken)
  const access = JSON.parse(Buffer.from(ada.accessToken.split('.')[1], 'base64url'))
  assert.equal(access.iss, issuer)
  assert.equal(access.azp, apps.ada.clientId)
  assert.equal(access.sub, userId)
  // The browser ended on the registered app link, and the app exchanged the code once.
  assert.equal(device.seen.length, 1)
  assert.equal(device.seen[0].split('?')[0], apps.ada.redirectUri)
  assert.equal(calls.filter(url => url.endsWith('/protocol/openid-connect/token')).length, 1)
  assert.deepEqual(device.removed.sort(), ['appUrlOpen', 'browserFinished'])
  assert.equal(device.closed(), 1)
})

test('id-p310.test.mjs#iki: farklı uygulama bağlantısı reddedilir ve oturum açılmaz', {skip}, async t => {
  const {apps, password, calls, browser, appLinks, login} = await trial(t)
  const tokenCalls = () => calls.filter(url => url.endsWith('/protocol/openid-connect/token')).length

  // Bora's real sign-in gives an unused code on Bora's app link. Bora does not exchange it.
  let boraLink
  const boraDevice = phone(browser, {appLinks, person: signsIn('deneme-kisi', password)})
  const capture = capacitorBrowser(boraDevice.plugins)
  const boraLogin = login(apps.bora, boraDevice, {authorize: async options => { boraLink = await capture(options); return null }})
  assert.equal(await boraLogin.signIn(), null)
  assert.equal(new URL(boraLink).origin + new URL(boraLink).pathname, apps.bora.redirectUri)
  assert.ok(new URL(boraLink).searchParams.get('code'))
  assert.equal(tokenCalls(), 0)

  // 1. Bora's app link reaches Ada while Ada waits. Ada ignores it. The person then closes the browser.
  const notes = {}
  const first = phone(browser, {appLinks, person: async tab => {
    await readsAndCloses(notes)({...tab, finish: () => {}})
    tab.deliver(boraLink)
    tab.finish()
  }})
  const ada = login(apps.ada, first)
  assert.equal(await ada.signIn(), null)
  assert.equal(notes.form, true)
  assert.equal(ada.account, null)
  assert.equal(ada.accessToken, null)
  assert.equal(tokenCalls(), 0)

  // 2. Bora's code arrives on Ada's own link with Ada's state. Keycloak refuses the code for Ada.
  const forged = login(apps.ada, first, {authorize: async ({url}) => {
    const state = new URL(url).searchParams.get('state')
    const link = new URL(apps.ada.redirectUri)
    link.search = new URLSearchParams({state, code: new URL(boraLink).searchParams.get('code')}).toString()
    return link.href
  }})
  await assert.rejects(forged.signIn(), /Kimlik sağlayıcı girişi onaylamadı/)
  assert.equal(forged.account, null)
  assert.equal(forged.accessToken, null)
  assert.equal(tokenCalls(), 1)

  // 3. Ada asks Keycloak to return to Bora's link. Keycloak refuses the address and shows no sign-in form.
  const refused = {}
  const third = phone(browser, {appLinks, person: readsAndCloses(refused)})
  const misdirected = login({clientId: apps.ada.clientId, redirectUri: apps.bora.redirectUri}, third)
  assert.equal(await misdirected.signIn(), null)
  assert.equal(refused.form, false)
  assert.match(refused.text, /redirect_uri/i)
  assert.equal(third.seen.length, 0)
  assert.equal(misdirected.account, null)
  assert.equal(tokenCalls(), 1)
})
