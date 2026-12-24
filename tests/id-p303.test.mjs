import test from 'node:test'
import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import {createHash, generateKeyPairSync, randomUUID} from 'node:crypto'
import {cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:http'
import {homedir, tmpdir} from 'node:os'
import {dirname, join} from 'node:path'
import {fileURLToPath} from 'node:url'

// ID-P303: a real Chromium loads two keyed (signed-identity) trial extensions.
// Extension A starts sign-in through chrome.identity.launchWebAuthFlow, the browser's own
// auth window. A local OpenID Connect stand-in plays Keycloak's authorization and token
// endpoints with PKCE (S256), so no real account or production service is touched.
// Extension B is a different app. Its return and its requests must never complete A's request.

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const REALM = 'id-p303'

function findChrome() {
  const candidates = [process.env.IDPASS_CHROME]
  const cache = process.platform === 'darwin'
    ? join(homedir(), 'Library/Caches/ms-playwright')
    : join(homedir(), '.cache/ms-playwright')
  if (existsSync(cache)) {
    for (const dir of readdirSync(cache).filter(name => /^chromium-\d+$/.test(name)).sort().reverse()) {
      candidates.push(
        join(cache, dir, 'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing'),
        join(cache, dir, 'chrome-mac/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing'),
        join(cache, dir, 'chrome-linux64/chrome'),
        join(cache, dir, 'chrome-linux/chrome'))
    }
  }
  candidates.push('/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
  return candidates.find(path => path && existsSync(path))
}

// The manifest "key" fixes the extension ID the same way a signed package does.
function keyedExtension() {
  const {publicKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const der = publicKey.export({type: 'spki', format: 'der'})
  const id = [...createHash('sha256').update(der).digest('hex').slice(0, 32)]
    .map(c => String.fromCharCode('a'.charCodeAt(0) + parseInt(c, 16))).join('')
  return {id, key: der.toString('base64')}
}

const b64url = value => Buffer.from(JSON.stringify(value)).toString('base64url')

// Plays Keycloak's authorization and token endpoints. Only registered redirect URIs are accepted.
function startProvider(clients) {
  const codes = new Map()
  const log = []
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    const base = `/realms/${REALM}/protocol/openid-connect`
    res.setHeader('cache-control', 'no-store')
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type'}).end()
      return
    }
    if (url.pathname === `${base}/auth`) {
      const p = url.searchParams
      const client = clients[p.get('client_id')]
      log.push({kind: 'auth', client: p.get('client_id'), redirectUri: p.get('redirect_uri')})
      if (!client || client.redirectUri !== p.get('redirect_uri') || p.get('response_type') !== 'code' ||
          p.get('code_challenge_method') !== 'S256' || !p.get('code_challenge') || !p.get('state')) {
        res.writeHead(400, {'content-type': 'text/plain'}).end('Invalid parameter: redirect_uri')
        return
      }
      const code = randomUUID()
      codes.set(code, {client: p.get('client_id'), redirectUri: p.get('redirect_uri'), challenge: p.get('code_challenge')})
      res.writeHead(302, {location: `${p.get('redirect_uri')}#state=${encodeURIComponent(p.get('state'))}&code=${code}`}).end()
      return
    }
    if (url.pathname === `${base}/token` && req.method === 'POST') {
      let body = ''
      for await (const chunk of req) body += chunk
      const p = new URLSearchParams(body)
      const entry = codes.get(p.get('code'))
      codes.delete(p.get('code'))
      const verifier = p.get('code_verifier') ?? ''
      const ok = entry && entry.client === p.get('client_id') && entry.redirectUri === p.get('redirect_uri') &&
        createHash('sha256').update(verifier).digest('base64url') === entry.challenge
      log.push({kind: 'token', client: p.get('client_id'), ok: Boolean(ok)})
      const headers = {'content-type': 'application/json', 'access-control-allow-origin': '*'}
      if (!ok) {
        res.writeHead(400, headers).end(JSON.stringify({error: 'invalid_grant'}))
        return
      }
      const issuer = `http://127.0.0.1:${server.address().port}/realms/${REALM}`
      const exp = Math.floor(Date.now() / 1000) + 300
      const subject = clients[entry.client].subject
      const access = {iss: issuer, sub: subject, azp: entry.client, exp, email_verified: true}
      const id = {iss: issuer, sub: subject, aud: entry.client, exp}
      res.writeHead(200, headers).end(JSON.stringify({
        access_token: `x.${b64url(access)}.x`, id_token: `x.${b64url(id)}.x`, refresh_token: 'trial-refresh',
      }))
      return
    }
    res.writeHead(404).end()
  })
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({server, log, port: server.address().port})))
}

// Same shape as keycloak-js: builds the login URL with PKCE and exchanges the code on return.
const ADAPTER = String.raw`
export function createAdapter({authServerUrl, realm, clientId}) {
  const issuer = authServerUrl + '/realms/' + realm
  let pending = null
  const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  const parse = token => JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))
  const adapter = {
    authServerUrl, realm, clientId, authenticated: false,
    async init() { return false },
    async login() { throw new Error('page redirect is not used in an extension') },
    async createLoginUrl(options) {
      const verifier = b64(crypto.getRandomValues(new Uint8Array(32)))
      const state = crypto.randomUUID()
      const challenge = b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))
      pending = {verifier, state, redirectUri: options.redirectUri}
      const params = new URLSearchParams({client_id: clientId, redirect_uri: options.redirectUri, state,
        response_mode: 'fragment', response_type: 'code', scope: 'openid',
        code_challenge: challenge, code_challenge_method: 'S256'})
      return issuer + '/protocol/openid-connect/auth?' + params
    },
    async acceptCallback(callbackUrl) {
      const params = new URLSearchParams(new URL(callbackUrl).hash.slice(1))
      if (!pending || params.get('state') !== pending.state) throw new Error('state mismatch')
      const {verifier, redirectUri} = pending
      pending = null
      const response = await fetch(issuer + '/protocol/openid-connect/token', {method: 'POST',
        headers: {'content-type': 'application/x-www-form-urlencoded'},
        body: new URLSearchParams({grant_type: 'authorization_code', code: params.get('code'),
          code_verifier: verifier, redirect_uri: redirectUri, client_id: clientId})})
      if (!response.ok) throw new Error('code exchange refused')
      const tokens = await response.json()
      Object.assign(adapter, {authenticated: true, token: tokens.access_token, idToken: tokens.id_token,
        refreshToken: tokens.refresh_token, tokenParsed: parse(tokens.access_token), idTokenParsed: parse(tokens.id_token)})
    },
    async updateToken() { return adapter.authenticated },
    async logout() { adapter.clearToken() },
    clearToken() {
      Object.assign(adapter, {authenticated: false, token: undefined, idToken: undefined, refreshToken: undefined,
        tokenParsed: undefined, idTokenParsed: undefined})
    },
  }
  return adapter
}
`

// Service worker of an extension. It wires the product's BrowserExtension to chrome.identity.
const worker = ({authServerUrl, clientId, registered}) => `
import {Idpass, BrowserExtension} from './idpass/headless.mjs'
import {createAdapter} from './adapter.mjs'

let extension
let setupError = null
try {
  const adapter = createAdapter({authServerUrl: ${JSON.stringify(authServerUrl)}, realm: ${JSON.stringify(REALM)}, clientId: ${JSON.stringify(clientId)}})
  extension = new BrowserExtension({
    id: chrome.runtime.id,
    redirects: ${JSON.stringify(registered)},
    launchWebAuthFlow: url => chrome.identity.launchWebAuthFlow({url, interactive: true}),
    resume: callbackUrl => adapter.acceptCallback(callbackUrl),
  })
  new Idpass(adapter, {extension})
} catch (error) {
  setupError = error.message
}

const answer = (message, sender, sendResponse) => {
  if (message?.type === 'setup') { sendResponse({ok: true, value: {setupError, returnTo: extension?.returnTo ?? null}}); return }
  if (!extension) { sendResponse({ok: false, error: setupError}); return }
  extension.handleMessage(message, sender).then(
    value => sendResponse({ok: true, value}),
    error => sendResponse({ok: false, error: error.message}))
  return true
}
chrome.runtime.onMessage.addListener(answer)
chrome.runtime.onMessageExternal.addListener(answer)
`

function writeExtension(dir, {name, key, worker: source}) {
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify({
    manifest_version: 3, name, version: '0.0.1', key,
    permissions: ['identity'], host_permissions: ['http://127.0.0.1/*'],
    background: {service_worker: 'worker.mjs', type: 'module'},
  }))
  writeFileSync(join(dir, 'worker.mjs'), source)
  writeFileSync(join(dir, 'adapter.mjs'), ADAPTER)
  writeFileSync(join(dir, 'page.html'), '<!doctype html><meta charset="utf-8"><title>ID-P303</title>')
  cpSync(ROOT, join(dir, 'idpass'), {recursive: true, filter: src =>
    src === ROOT || (dirname(src) === ROOT && src.endsWith('.mjs'))})
}

// Talks to Chromium over the DevTools pipe. No extra package is needed.
class Browser {
  #proc
  #next = 0
  #waiting = new Map()
  #buffer = ''
  #timer
  #failure
  #closed

  static launch(binary, profile) {
    return new Browser(spawn(binary, [
      '--headless=new', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging',
      `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', '--disable-gpu',
      ...(process.platform === 'linux' ? ['--no-sandbox'] : []), 'about:blank',
    ], {stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe']}))
  }

  constructor(proc, timeoutMs = 45_000) {
    this.#proc = proc
    this.#closed = new Promise(resolve => proc.once('close', resolve))
    // Bound the entire browser session, including a stalled extension login.
    this.#timer = setTimeout(() => this.close(new Error('Tarayıcı yanıt vermedi, süre doldu.')), timeoutMs)
    proc.once('exit', () => this.close(new Error('Tarayıcı beklenmedik şekilde kapandı.')))
    for (const source of [proc, proc.stdio[3], proc.stdio[4]]) {
      source.on('error', error => this.close(error))
    }
    this.#proc.stderr.resume()
    this.#proc.stdio[4].on('data', chunk => {
      this.#buffer += chunk
      let end
      while ((end = this.#buffer.indexOf('\0')) >= 0) {
        const message = JSON.parse(this.#buffer.slice(0, end))
        this.#buffer = this.#buffer.slice(end + 1)
        const waiter = this.#waiting.get(message.id)
        if (!waiter) continue
        this.#waiting.delete(message.id)
        message.error ? waiter.reject(new Error(message.error.message)) : waiter.resolve(message.result)
      }
    })
  }

  send(method, params = {}, sessionId) {
    if (this.#failure) return Promise.reject(this.#failure)
    const id = ++this.#next
    return new Promise((resolve, reject) => {
      this.#waiting.set(id, {resolve, reject})
      this.#proc.stdio[3].write(JSON.stringify({id, method, params, sessionId}) + '\0')
    })
  }

  // Opens one extension page (one real document) and returns a function that runs code inside it.
  async page(url) {
    const {targetId} = await this.send('Target.createTarget', {url})
    const {sessionId} = await this.send('Target.attachToTarget', {targetId, flatten: true})
    await this.send('Runtime.runIfWaitingForDebugger', {}, sessionId)
    for (let i = 0; i < 100; i++) {
      const {result} = await this.send('Runtime.evaluate', {expression: 'document.readyState + typeof chrome?.runtime?.sendMessage', returnByValue: true}, sessionId)
      if (result.value === 'completefunction') break
      await new Promise(resolve => setTimeout(resolve, 50))
    }
    return async expression => {
      const {result, exceptionDetails} = await this.send('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true}, sessionId)
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text)
      return result.value
    }
  }

  close(error = new Error('Tarayıcı kapandı.')) {
    if (this.#failure) return this.#closed
    this.#failure = error
    clearTimeout(this.#timer)
    for (const waiter of this.#waiting.values()) waiter.reject(error)
    this.#waiting.clear()
    if (this.#proc.pid && this.#proc.exitCode === null && this.#proc.signalCode === null) {
      this.#proc.kill('SIGKILL')
    }
    return this.#closed
  }
}

test('ID-P303 yanıt vermeyen tarayıcıyı kapatır ve bekleyen istekleri reddeder', {timeout: 5000}, async t => {
  const proc = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'],
    {stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe']})
  t.after(() => { if (proc.exitCode === null && proc.signalCode === null) proc.kill('SIGKILL') })
  const browser = new Browser(proc, 100)
  await Promise.all(['Target.createTarget', 'Runtime.evaluate'].map(method =>
    assert.rejects(browser.send(method), /süre doldu/)))
  await browser.close()
  assert.equal(proc.signalCode, 'SIGKILL')
})

async function setupSpace(t) {
  const binary = findChrome()
  if (!binary) {
    t.skip('Chromium bulunamadı. Gerçek tarayıcı denemesi yapılmadı. IDPASS_CHROME ile yol verin.')
    return null
  }
  const work = mkdtempSync(join(tmpdir(), 'idpass-p303-'))
  const a = keyedExtension(), b = keyedExtension()
  const returnA = `https://${a.id}.chromiumapp.org/auth/callback`
  const returnB = `https://${b.id}.chromiumapp.org/auth/callback`
  // Keycloak stand-in: each client has exactly one registered redirect URI.
  const provider = await startProvider({
    'idpass-ext-a': {redirectUri: returnA, subject: 'user-p303-a'},
    'idpass-ext-b': {redirectUri: 'https://not-registered.example.test/callback', subject: 'user-p303-b'},
  })
  const authServerUrl = `http://127.0.0.1:${provider.port}`
  for (const [ext, name, clientId] of [[a, 'a', 'idpass-ext-a'], [b, 'b', 'idpass-ext-b']]) {
    ext.dir = join(work, name)
    mkdirSync(ext.dir)
    // Only extension A is in the redirect registry. B uses the same registry and must be refused.
    writeExtension(ext.dir, {name: `ID-P303 ${name}`, key: ext.key,
      worker: worker({authServerUrl, clientId, registered: {[a.id]: returnA}})})
  }
  const browser = Browser.launch(binary, join(work, 'profile'))
  t.after(async () => {
    await browser.close()
    provider.server.close()
    provider.server.closeAllConnections()
    rmSync(work, {recursive: true, force: true})
  })
  for (const ext of [a, b]) {
    const {id} = await browser.send('Extensions.loadUnpacked', {path: ext.dir})
    assert.equal(id, ext.id, 'manifest anahtarı eklenti kimliğini belirlemeli')
  }
  const call = (page, target, message) => page(
    `chrome.runtime.sendMessage(${target ? JSON.stringify(target) + ', ' : ''}${JSON.stringify(message)})`)
  return {browser, provider, a, b, returnA, returnB, authServerUrl, call}
}

test('ID-P303-A kayıtlı imzalı eklenti sistem tarayıcısıyla kendi isteğini tamamlar', async t => {
  const space = await setupSpace(t)
  if (!space) return
  const {browser, provider, a, returnA, authServerUrl, call} = space
  const pageA = await browser.page(`chrome-extension://${a.id}/page.html`)
  assert.deepEqual(await call(pageA, null, {type: 'setup'}), {ok: true, value: {setupError: null, returnTo: returnA}})

  const begun = await call(pageA, null, {type: 'beginLogin'})
  assert.equal(begun.ok, true, begun.error)
  const result = await call(pageA, null, {type: 'takeResult', requestId: begun.value.requestId})
  assert.deepEqual(result, {ok: true, value: {
    extensionId: a.id, redirectUri: returnA, status: 'authenticated', authenticated: true,
    identity: {issuer: `${authServerUrl}/realms/${REALM}`, subject: 'user-p303-a'},
  }})
  // The real browser returned to A's own chromiumapp.org address and the PKCE exchange succeeded once.
  assert.deepEqual(provider.log, [
    {kind: 'auth', client: 'idpass-ext-a', redirectUri: returnA},
    {kind: 'token', client: 'idpass-ext-a', ok: true},
  ])
  // Tokens and the code never reach the extension page.
  assert.doesNotMatch(JSON.stringify(result), /trial-refresh|access_token|code=/)
  // The result is single-use.
  assert.deepEqual(await call(pageA, null, {type: 'takeResult', requestId: begun.value.requestId}),
    {ok: false, error: 'Sonuç yalnız isteği başlatana verilir'})
})

test('ID-P303-B başka uygulamanın dönüşü ve isteği kabul edilmez', async t => {
  const space = await setupSpace(t)
  if (!space) return
  const {browser, provider, a, b, returnA, returnB, call} = space

  // B is not in the redirect registry, so the product refuses to build a client for it.
  const pageB = await browser.page(`chrome-extension://${b.id}/page.html`)
  assert.deepEqual(await call(pageB, null, {type: 'setup'}),
    {ok: true, value: {setupError: 'İzinsiz eklenti kimliği', returnTo: null}})

  // A starts its own request. A second page of A (another document) cannot take the result.
  const pageA = await browser.page(`chrome-extension://${a.id}/page.html`)
  const otherPageA = await browser.page(`chrome-extension://${a.id}/page.html`)
  const begun = await call(pageA, null, {type: 'beginLogin'})
  assert.equal(begun.ok, true, begun.error)
  const requestId = begun.value.requestId

  // Messages from extension B, with B's real sender, are refused before any session data is read.
  for (const message of [
    {type: 'takeResult', requestId},
    {type: 'session'},
    {type: 'callback', url: `${returnB}#state=x&code=stolen`},
    {type: 'callback', url: `${returnA}#state=x&code=stolen`},
    {type: 'beginLogin'},
    {type: 'logout'},
  ]) {
    assert.deepEqual(await call(pageB, a.id, message), {ok: false, error: 'İzinsiz eklenti kimliği'}, message.type)
  }
  assert.deepEqual(await call(otherPageA, null, {type: 'takeResult', requestId}),
    {ok: false, error: 'Sonuç yalnız isteği başlatana verilir'})

  // B's own browser return cannot be used: the provider refuses B's unregistered address,
  // so chrome.identity never hands a code to B.
  const own = await pageB(`chrome.identity.launchWebAuthFlow({url: ${JSON.stringify(
    `http://127.0.0.1:${provider.port}/realms/${REALM}/protocol/openid-connect/auth?` + new URLSearchParams({
      client_id: 'idpass-ext-b', redirect_uri: returnB, response_type: 'code', state: 's',
      code_challenge: 'c', code_challenge_method: 'S256'}))}, interactive: false}).then(url => ({url}), error => ({error: error.message}))`)
  assert.equal(own.url, undefined)
  assert.ok(own.error)

  // The original initiator still gets its own result, and only one code exchange happened.
  const result = await call(pageA, null, {type: 'takeResult', requestId})
  assert.equal(result.ok, true, result.error)
  assert.equal(result.value.extensionId, a.id)
  assert.equal(result.value.identity.subject, 'user-p303-a')
  assert.deepEqual(provider.log.filter(entry => entry.kind === 'token'), [{kind: 'token', client: 'idpass-ext-a', ok: true}])
})
