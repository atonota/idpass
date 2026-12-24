import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {randomBytes, randomUUID} from 'node:crypto'
import {cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync} from 'node:fs'
import {request} from 'node:https'
import {homedir, tmpdir} from 'node:os'
import {dirname, join} from 'node:path'
import {fileURLToPath, pathToFileURL} from 'node:url'
import {ReactNativeLogin, reactNativeLinking} from '../sdk/reactnative/login.mjs'

// IP-P16: the sdk/reactnative sample opens a closed app with a sign-in.
// The person starts the sign-in, the phone closes the app, and the browser opens the app again
// with the return address. The new app process reads the saved sign-in and finishes it.
// A return that comes back after the saved sign-in expired opens no session.

const encode = text => new TextEncoder().encode(text)
const b64 = value => Buffer.from(value).toString('base64url')
const RS256 = {name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'}

// Stands in for AsyncStorage or a secure store. The values outlive the app process.
function deviceStore() {
  const values = new Map()
  return {
    values,
    async getItem(key) { return values.has(key) ? values.get(key) : null },
    async setItem(key, value) { values.set(key, String(value)) },
    async removeItem(key) { values.delete(key) },
  }
}

// The app process stops while the browser is open. Nothing after openURL runs in that process.
function closingPhone(onOpen) {
  return {
    addEventListener: () => ({remove() {}}),
    openURL: url => { onOpen(url); return new Promise(() => {}) },
  }
}

// Stands in for Keycloak for the runs without a live server.
async function fakeKeycloak(issuer, clientId, redirectUri) {
  const keys = await crypto.subtle.generateKey(RS256, false, ['sign', 'verify'])
  const pending = new Map()
  const calls = {token: 0}
  const sign = async payload => {
    const head = b64(JSON.stringify({alg: 'RS256', typ: 'JWT', kid: 'demo'}))
    const body = b64(JSON.stringify(payload))
    return `${head}.${body}.${b64(await crypto.subtle.sign(RS256, keys.privateKey, encode(`${head}.${body}`)))}`
  }
  const approve = url => {
    const query = new URL(url).searchParams
    const code = `code-${randomUUID()}`
    pending.set(code, {challenge: query.get('code_challenge'), nonce: query.get('nonce')})
    const back = new URL(query.get('redirect_uri'))
    back.search = new URLSearchParams({state: query.get('state'), iss: issuer, code}).toString()
    return back.href
  }
  const fetch = async (url, init) => {
    calls.token++
    const form = new URLSearchParams(init.body)
    const entry = pending.get(form.get('code'))
    pending.delete(form.get('code'))
    const proof = b64(await crypto.subtle.digest('SHA-256', encode(form.get('code_verifier') ?? '')))
    if (!entry || proof !== entry.challenge || form.get('client_id') !== clientId || form.get('redirect_uri') !== redirectUri) {
      return {ok: false, status: 400, json: async () => ({error: 'invalid_grant'})}
    }
    const now = Math.floor(Date.now() / 1000)
    const idToken = await sign({iss: issuer, aud: clientId, azp: clientId, sub: 'demo-user', preferred_username: 'demo',
      email: 'demo@example.test', nonce: entry.nonce, iat: now, exp: now + 300})
    return {ok: true, status: 200,
      json: async () => ({token_type: 'Bearer', access_token: `access-${randomUUID()}`, expires_in: 300, id_token: idToken})}
  }
  const verify = async token => {
    const [head, body, signature] = token.split('.')
    if (!await crypto.subtle.verify(RS256, keys.publicKey, Buffer.from(signature, 'base64url'), encode(`${head}.${body}`))) {
      throw new Error('signature')
    }
    return {payload: JSON.parse(Buffer.from(body, 'base64url'))}
  }
  return {approve, fetch, verify, calls}
}

const offline = {issuer: 'https://id.example.test/realms/demo', clientId: 'idpass-reactnative', redirectUri: 'com.example.demo:/callback'}

// Starts a sign-in in one app process. The phone closes that process once the browser opens.
async function startThenClose(provider, store, now) {
  let opened
  const first = new ReactNativeLogin({...offline, verify: provider.verify, fetch: provider.fetch, store, now,
    authorize: reactNativeLinking({Linking: closingPhone(url => { opened = url }), timeoutMs: 20})})
  first.signIn()
  for (let i = 0; i < 100 && !opened; i++) await new Promise(done => setTimeout(done, 5))
  assert.ok(opened, 'Tarayıcı açılmadı')
  return opened
}

test('ID-P311-A: kapalı uygulama dönüş adresiyle açılınca giriş tamamlanır', async () => {
  const provider = await fakeKeycloak(offline.issuer, offline.clientId, offline.redirectUri)
  const store = deviceStore()
  const opened = await startThenClose(provider, store)
  assert.equal(store.values.size, 1)
  const link = provider.approve(opened)
  // A new app process starts with the return address, as Linking.getInitialURL gives it.
  const app = new ReactNativeLogin({...offline, verify: provider.verify, fetch: provider.fetch, store})
  const account = await app.resume(link)
  assert.deepEqual(account, {subject: 'demo-user', username: 'demo', email: 'demo@example.test'})
  assert.deepEqual(app.account, account)
  assert.match(app.accessToken, /^access-/)
  assert.equal(provider.calls.token, 1)
  // The saved sign-in is used once. The same link does not sign in again.
  assert.equal(store.values.size, 0)
  const again = new ReactNativeLogin({...offline, verify: provider.verify, fetch: provider.fetch, store})
  assert.equal(await again.resume(link), null)
  assert.equal(again.account, null)
  assert.equal(provider.calls.token, 1)
})

test('ID-P311-B: süresi geçmiş dönüş oturum açmaz', async () => {
  const provider = await fakeKeycloak(offline.issuer, offline.clientId, offline.redirectUri)
  const store = deviceStore()
  const start = Date.now()
  const link = provider.approve(await startThenClose(provider, store, () => start))
  // The app opens 10 minutes and 1 second after the sign-in started.
  const late = new ReactNativeLogin({...offline, verify: provider.verify, fetch: provider.fetch, store,
    now: () => start + 601_000})
  await assert.rejects(late.resume(link), /Giriş isteğinin süresi doldu/)
  assert.equal(late.account, null)
  assert.equal(late.accessToken, null)
  assert.equal(provider.calls.token, 0)
  assert.equal(store.values.size, 0)
  // The expired sign-in is gone. Opening the app again with the same link does not sign in.
  const again = new ReactNativeLogin({...offline, verify: provider.verify, fetch: provider.fetch, store})
  assert.equal(await again.resume(link), null)
  assert.equal(provider.calls.token, 0)
})

test('ID-P311: başka bağlantı veya kayıtsız giriş bekleyen girişi bozmaz', async () => {
  const provider = await fakeKeycloak(offline.issuer, offline.clientId, offline.redirectUri)
  const store = deviceStore()
  const link = provider.approve(await startThenClose(provider, store))
  const app = new ReactNativeLogin({...offline, verify: provider.verify, fetch: provider.fetch, store})
  // The app opens from the home screen, or from another deep link. The saved sign-in stays.
  assert.equal(await app.resume(null), null)
  assert.equal(await app.resume('com.example.demo:/other?code=x&state=y'), null)
  assert.equal(store.values.size, 1)
  // A forged state on the right address is refused and uses up the saved sign-in.
  const forged = new URL(link)
  forged.searchParams.set('state', 'baska-state')
  await assert.rejects(app.resume(forged.href), /Bu giriş yanıtı bu girişe ait değil/)
  assert.equal(app.account, null)
  assert.equal(provider.calls.token, 0)
  assert.equal(store.values.size, 0)
  // Without a store the app cannot resume a closed sign-in.
  const bare = new ReactNativeLogin({...offline, verify: provider.verify, fetch: provider.fetch})
  await assert.rejects(bare.resume(link), TypeError)
  assert.throws(() => new ReactNativeLogin({...offline, verify: provider.verify, fetch: provider.fetch, store: {}}), TypeError)
})

test('ID-P311: uygulama açık kalınca kayıtlı giriş temizlenir', async () => {
  const provider = await fakeKeycloak(offline.issuer, offline.clientId, offline.redirectUri)
  const store = deviceStore()
  const login = new ReactNativeLogin({...offline, verify: provider.verify, fetch: provider.fetch, store,
    authorize: async ({url}) => { assert.equal(store.values.size, 1); return provider.approve(url) }})
  assert.ok(await login.signIn())
  assert.equal(store.values.size, 0)
})

// The sdk/reactnative/example app runs in a clean project with the packed package, as an app installs it.
// The package comes from npm pack. Nothing is loaded from the repository source.
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
async function exampleApp(t) {
  const dir = mkdtempSync(join(tmpdir(), 'idpass-p311-app-'))
  t.after(() => rmSync(dir, {recursive: true, force: true}))
  const [{filename}] = JSON.parse(execFileSync('npm', ['pack', '--json', '--pack-destination', dir], {cwd: root, encoding: 'utf8'}))
  const target = join(dir, 'node_modules/@atonota/idpass')
  mkdirSync(target, {recursive: true})
  execFileSync('tar', ['-xzf', join(dir, filename), '-C', target, '--strip-components=1'])
  for (const name of ['package.json', 'idpass.mjs']) cpSync(join(root, 'sdk/reactnative/example', name), join(dir, name))
  return import(pathToFileURL(join(dir, 'idpass.mjs')).href)
}

// The app process starts again from the return address, as Linking.getInitialURL gives it.
const reopened = url => ({getInitialURL: async () => url})

test('ID-P311-C: örnek uygulama temiz projede kapalıyken girişle açılır', async t => {
  const {createLogin, openApp, startSignIn} = await exampleApp(t)
  const provider = await fakeKeycloak(offline.issuer, offline.clientId, offline.redirectUri)
  const store = deviceStore()
  const setup = {config: offline, verify: provider.verify, fetch: provider.fetch, store}
  // Opened from the home screen, the app shows the sign-in button.
  assert.deepEqual(await openApp({login: createLogin(setup), Linking: reopened(null)}), {status: 'signed-out'})
  let opened
  const first = createLogin({...setup, timeoutMs: 20, Linking: closingPhone(url => { opened = url })})
  startSignIn(first)
  await until(() => opened, 'sistem tarayıcısı')
  assert.equal(store.values.size, 1)
  const link = provider.approve(opened)
  const app = createLogin(setup)
  assert.deepEqual(await openApp({login: app, Linking: reopened(link)}),
    {status: 'signed-in', account: {subject: 'demo-user', username: 'demo', email: 'demo@example.test'}})
  assert.match(app.accessToken, /^access-/)
  assert.equal(provider.calls.token, 1)
  assert.equal(store.values.size, 0)
})

test('ID-P311-D: örnek uygulama temiz projede süresi geçmiş dönüşle oturum açmaz', async t => {
  const {createLogin, openApp, startSignIn} = await exampleApp(t)
  const provider = await fakeKeycloak(offline.issuer, offline.clientId, offline.redirectUri)
  const store = deviceStore()
  const start = Date.now()
  const setup = {config: offline, verify: provider.verify, fetch: provider.fetch, store}
  let opened
  startSignIn(createLogin({...setup, now: () => start, timeoutMs: 20, Linking: closingPhone(url => { opened = url })}))
  await until(() => opened, 'sistem tarayıcısı')
  const link = provider.approve(opened)
  // The app opens 10 minutes and 1 second after the sign-in started.
  const late = createLogin({...setup, now: () => start + 601_000})
  assert.deepEqual(await openApp({login: late, Linking: reopened(link)}),
    {status: 'error', message: 'Giriş isteğinin süresi doldu'})
  assert.equal(late.account, null)
  assert.equal(late.accessToken, null)
  assert.equal(provider.calls.token, 0)
  assert.equal(store.values.size, 0)
  // The same link opens the app again without a session.
  assert.deepEqual(await openApp({login: createLogin(setup), Linking: reopened(link)}), {status: 'signed-out'})
  assert.equal(provider.calls.token, 0)
})

// Live run against a real Keycloak and a real Chromium.
// Only a local trial Keycloak on a loopback https address is used. Each run makes its own realm and deletes it.
//
// IDPASS_P311_KEYCLOAK   https loopback address, for example https://localhost:18311
// IDPASS_P311_CA         PEM file of the trial server certificate
// IDPASS_P311_ADMIN_USER and IDPASS_P311_ADMIN_PASSWORD  admin of that trial server only
// IDPASS_CHROME          optional Chromium path

const live = process.env.IDPASS_P311_KEYCLOAK?.replace(/\/+$/, '')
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

const chrome = loopback ? findChrome() : null
const skip = !loopback ? 'IDPASS_P311_KEYCLOAK yerel https deneme adresi verilmedi. Canlı deneme yapılmadı.'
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
    if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, Buffer.from(signature, 'base64url'), encode(`${head}.${body}`))) {
      throw new Error('signature verification failed')
    }
    const payload = JSON.parse(Buffer.from(body, 'base64url'))
    const now = Math.floor(Date.now() / 1000)
    if (payload.iss !== iss || ![payload.aud].flat().includes(audience)) throw new Error('claim')
    if (payload.exp <= now || now - payload.iat > maxTokenAge) throw new Error('expired')
    return {payload, protectedHeader: header}
  }
}

// A real Chromium driven over the DevTools protocol. No extra package is needed.
async function launchChrome() {
  const profile = mkdtempSync(join(tmpdir(), 'idpass-p311-'))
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

// The system browser on the phone, backed by a real Chromium tab.
// Keycloak answers the sign-in with a redirect to the app address. The phone takes that address
// and opens the closed app with it. The tab shows nothing more.
async function systemBrowser(browser, {issuer, redirectUri}, url) {
  const {browserContextId} = await browser.send('Target.createBrowserContext')
  const {targetId} = await browser.send('Target.createTarget', {url: 'about:blank', browserContextId})
  const {sessionId} = await browser.send('Target.attachToTarget', {targetId, flatten: true})
  const run = (method, params) => browser.send(method, params, sessionId)
  let link
  const stop = browser.on(async message => {
    if (message.sessionId !== sessionId || message.method !== 'Fetch.requestPaused') return
    const {requestId, responseStatusCode, responseHeaders = []} = message.params
    const location = responseHeaders.find(header => header.name.toLowerCase() === 'location')?.value
    if ([302, 303].includes(responseStatusCode) && location?.split(/[?#]/)[0] === redirectUri) {
      link = location
      await run('Fetch.fulfillRequest', {requestId, responseCode: 200, body: b64('uygulama açıldı')}).catch(() => {})
    } else {
      await run('Fetch.continueRequest', {requestId}).catch(() => {})
    }
  })
  await run('Fetch.enable', {patterns: [{urlPattern: `${issuer}/*`, requestStage: 'Response'}]})
  await run('Runtime.enable')
  await run('Page.navigate', {url})
  const evaluate = async expression => (await run('Runtime.evaluate', {expression, returnByValue: true})).result.value
  return {
    evaluate,
    link: () => link,
    async close() {
      stop()
      await browser.send('Target.closeTarget', {targetId}).catch(() => {})
      await browser.send('Target.disposeBrowserContext', {browserContextId}).catch(() => {})
    },
  }
}

// The person types the trial user name and password into the real Keycloak sign-in page.
async function signsIn(tab, username, password) {
  await until(() => tab.evaluate(`document.readyState === 'complete' && !!document.querySelector('#username')`), 'giriş formu')
  await tab.evaluate(`(() => {
    document.querySelector('#username').value = ${JSON.stringify(username)}
    document.querySelector('#password').value = ${JSON.stringify(password)}
    document.querySelector('#kc-form-login').requestSubmit()
  })()`)
  return until(() => tab.link(), 'uygulama dönüş adresi')
}

// make builds the app login. The default uses the package directly. The example app passes its own createLogin.
const direct = ({Linking, timeoutMs, ...options}) =>
  new ReactNativeLogin({...options, ...(Linking && {authorize: reactNativeLinking({Linking, timeoutMs})})})

async function trial(t, make = direct) {
  const ca = readFileSync(process.env.IDPASS_P311_CA)
  const send = trustedFetch(ca)
  const form = values => new URLSearchParams(values).toString()
  const ok = async response => { if (!response.ok) throw new Error(`Keycloak ${response.status}`); return response }
  const {access_token: admin} = await (await ok(await send(`${live}/realms/master/protocol/openid-connect/token`, {method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: form({grant_type: 'password', client_id: 'admin-cli', username: process.env.IDPASS_P311_ADMIN_USER,
      password: process.env.IDPASS_P311_ADMIN_PASSWORD})}))).json()
  const api = (path, method = 'GET', body) => send(`${live}/admin/realms${path}`, {method,
    headers: {authorization: `Bearer ${admin}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
  const realm = `p311-${randomBytes(4).toString('hex')}`
  await ok(await api('', 'POST', {realm, enabled: true}))
  t.after(() => api(`/${realm}`, 'DELETE'))
  const app = {clientId: 'ada-reactnative', redirectUri: 'com.example.ada:/idpass/callback'}
  await ok(await api(`/${realm}/clients`, 'POST', {clientId: app.clientId, protocol: 'openid-connect', publicClient: true,
    standardFlowEnabled: true, directAccessGrantsEnabled: false, redirectUris: [app.redirectUri],
    attributes: {'pkce.code.challenge.method': 'S256'}}))
  const password = randomBytes(18).toString('base64url')
  const created = await ok(await api(`/${realm}/users`, 'POST', {username: 'deneme-kisi', email: 'deneme-kisi@deneme.test',
    emailVerified: true, firstName: 'Deneme', lastName: 'Kisi', enabled: true,
    credentials: [{type: 'password', value: password, temporary: false}]}))
  const userId = created.headers.get('location').split('/').pop()
  const issuer = `${live}/realms/${realm}`
  const calls = []
  const counted = (url, init) => { calls.push(url); return send(url, init) }
  const tokenCalls = () => calls.filter(url => url.endsWith('/protocol/openid-connect/token')).length
  const browser = await launchChrome()
  t.after(() => browser.close())
  const store = deviceStore()
  const login = (extra = {}) => make({issuer, clientId: app.clientId, redirectUri: app.redirectUri,
    verify: realmVerify(send, issuer), fetch: counted, store, ...extra})

  // The person starts the sign-in. The browser opens and the phone closes the app.
  async function closedApp(now) {
    let tab
    let opening
    const first = login({now, timeoutMs: 20, Linking: closingPhone(url => {
      opening = systemBrowser(browser, {issuer, redirectUri: app.redirectUri}, url)
    })})
    first.signIn()
    await until(() => opening, 'sistem tarayıcısı')
    tab = await opening
    try {
      return await signsIn(tab, 'deneme-kisi', password)
    } finally {
      await tab.close()
    }
  }
  return {app, userId, issuer, store, login, tokenCalls, closedApp}
}

test('id-p311.test.mjs#bir: kapalı React Native uygulaması gerçek Keycloak girişiyle açılır', {skip}, async t => {
  const {app, userId, issuer, store, login, tokenCalls, closedApp} = await trial(t)
  const link = await closedApp()
  assert.equal(link.split('?')[0], app.redirectUri)
  assert.ok(new URL(link).searchParams.get('code'))
  assert.equal(tokenCalls(), 0)
  assert.equal(store.values.size, 1)
  // The app starts again with the return address.
  const started = login()
  const account = await started.resume(link)
  assert.deepEqual(account, {subject: userId, username: 'deneme-kisi', email: 'deneme-kisi@deneme.test'})
  assert.deepEqual(started.account, account)
  const access = JSON.parse(Buffer.from(started.accessToken.split('.')[1], 'base64url'))
  assert.equal(access.iss, issuer)
  assert.equal(access.azp, app.clientId)
  assert.equal(access.sub, userId)
  assert.equal(tokenCalls(), 1)
  assert.equal(store.values.size, 0)
})

test('id-p311.test.mjs#iki: süresi geçmiş dönüş gerçek Keycloak ile de oturum açmaz', {skip}, async t => {
  const {store, login, tokenCalls, closedApp} = await trial(t)
  const start = Date.now()
  const link = await closedApp(() => start)
  assert.ok(new URL(link).searchParams.get('code'))
  // The app opens 10 minutes and 1 second after the sign-in started.
  const late = login({now: () => start + 601_000})
  await assert.rejects(late.resume(link), /Giriş isteğinin süresi doldu/)
  assert.equal(late.account, null)
  assert.equal(late.accessToken, null)
  assert.equal(tokenCalls(), 0)
  assert.equal(store.values.size, 0)
  // Opening the app again on time with the same link does not sign in either.
  const again = login()
  assert.equal(await again.resume(link), null)
  assert.equal(again.account, null)
  assert.equal(tokenCalls(), 0)
})

// The example app from a clean project, with the packed package, against the same real Keycloak.
async function exampleTrial(t) {
  const example = await exampleApp(t)
  const make = ({issuer, clientId, redirectUri, ...options}) =>
    example.createLogin({config: {issuer, clientId, redirectUri}, ...options})
  return {example, ...await trial(t, make)}
}

test('id-p311.test.mjs#uc: örnek uygulama temiz projede gerçek Keycloak girişiyle kapalıyken açılır', {skip}, async t => {
  const {example, userId, store, login, tokenCalls, closedApp} = await exampleTrial(t)
  const link = await closedApp()
  assert.equal(tokenCalls(), 0)
  assert.equal(store.values.size, 1)
  const started = login()
  assert.deepEqual(await example.openApp({login: started, Linking: reopened(link)}),
    {status: 'signed-in', account: {subject: userId, username: 'deneme-kisi', email: 'deneme-kisi@deneme.test'}})
  assert.equal(JSON.parse(Buffer.from(started.accessToken.split('.')[1], 'base64url')).sub, userId)
  assert.equal(tokenCalls(), 1)
  assert.equal(store.values.size, 0)
})

test('id-p311.test.mjs#dort: örnek uygulama temiz projede süresi geçmiş gerçek dönüşle oturum açmaz', {skip}, async t => {
  const {example, store, login, tokenCalls, closedApp} = await exampleTrial(t)
  const start = Date.now()
  const link = await closedApp(() => start)
  assert.ok(new URL(link).searchParams.get('code'))
  const late = login({now: () => start + 601_000})
  assert.deepEqual(await example.openApp({login: late, Linking: reopened(link)}),
    {status: 'error', message: 'Giriş isteğinin süresi doldu'})
  assert.equal(late.accessToken, null)
  assert.equal(tokenCalls(), 0)
  assert.equal(store.values.size, 0)
  assert.deepEqual(await example.openApp({login: login(), Linking: reopened(link)}), {status: 'signed-out'})
  assert.equal(tokenCalls(), 0)
})
