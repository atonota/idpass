import test from 'node:test'
import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import {existsSync, mkdtempSync, readdirSync, readFileSync, rmSync} from 'node:fs'
import {homedir, tmpdir} from 'node:os'
import {join} from 'node:path'
import {createTrial, REALM} from '../examples/extension/trial.mjs'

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
  let browser, server
  t.after(async () => {
    await browser?.close()
    server?.close()
    server?.closeAllConnections()
    rmSync(work, {recursive: true, force: true})
  })
  const {a, b, returnA, returnB, provider, authServerUrl} = await createTrial(work, binary)
  server = provider.server
  const crx = readFileSync(a.dir + '.crx')
  assert.equal(crx.toString('ascii', 0, 4), 'Cr24')
  assert.equal(crx.readUInt32LE(4), 3)
  assert.ok(crx.subarray(12, 12 + crx.readUInt32LE(8)).includes(Buffer.from(a.key, 'base64')))
  // Chromium's debugging API loads the source directory, not the signed CRX.
  browser = Browser.launch(binary, join(work, 'profile'))
  for (const ext of [a, b]) {
    const {id} = await browser.send('Extensions.loadUnpacked', {path: ext.dir})
    assert.equal(id, ext.id, 'manifest anahtarı eklenti kimliğini belirlemeli')
  }
  const call = (page, target, message) => page(
    `chrome.runtime.sendMessage(${target ? JSON.stringify(target) + ', ' : ''}${JSON.stringify(message)})`)
  return {browser, provider, a, b, returnA, returnB, authServerUrl, call}
}

test('ID-P303-A kayıtlı eklenti sistem tarayıcısıyla kendi isteğini tamamlar', async t => {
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
