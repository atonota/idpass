// ID-P294 (IP-U14): examples/branding in a real Chromium, on the packed package in a clean project.
// The page checks each signed plan answer with PlanVerifier and mounts mountBrandedLogin.
// Two trial apps open one after the other in the same tab. Only local trial data is used.
// IDPASS_CHROME  optional Chromium path. Without a Chromium the browser tests are skipped, not passed.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync} from 'node:fs'
import {homedir, tmpdir} from 'node:os'
import {join} from 'node:path'
import {after, before, test} from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))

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
  found.push('/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
  return found.find(path => existsSync(path)) ?? null
}

const chrome = findChrome()
const skip = chrome ? false : 'Chromium bulunamadı. Gerçek tarayıcı denemesi yapılmadı. IDPASS_CHROME ile yol verin.'

const work = mkdtempSync(join(tmpdir(), 'id-p294-branding-'))
const app = join(work, 'app')
let server, origin, browser, page
const held = new Map()
const served = []

// The trial server. "sahte" is a free app whose answer is wrongly signed for "vitrin".
async function startServer() {
  const npm = (cwd, ...args) => execFileSync('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'],
    {cwd, encoding: 'utf8'})
  const [pack] = JSON.parse(npm(root, 'pack', '--pack-destination', work, '--json'))
  cpSync(join(root, 'examples/branding'), app, {recursive: true, filter: path => !path.includes('node_modules')})
  // keycloak-js loads only after a sign-in press. These tests do not press it, so it is not downloaded.
  npm(app, 'install', '--legacy-peer-deps', join(work, pack.filename))
  const {createBrandingServer, TRIAL_APPS} = await import(pathToFileURL(join(app, 'server.mjs')))
  const apps = {...TRIAL_APPS, sahte: {name: 'Sahte (ücretsiz deneme)', tenant: 'vitrin', plan: 'pro', features: ['remove-branding']}}
  server = createBrandingServer({
    apps,
    beforePlan: async name => {
      await held.get(name)?.promise
      served.push(name)
    },
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  origin = 'http://127.0.0.1:' + server.address().port
}

// Chromium creates the file first and writes its two lines later. A busy machine can need more than ten seconds.
async function connect(portFile) {
  for (let i = 0; i < 600; i++) {
    const [port, path] = existsSync(portFile) ? readFileSync(portFile, 'utf8').trim().split('\n') : []
    if (path) {
      const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`)
      await new Promise((done, fail) => { socket.onopen = done; socket.onerror = () => fail(new Error('Chromium bağlantısı açılmadı.')) })
      return socket
    }
    await new Promise(done => setTimeout(done, 50))
  }
  throw new Error('Chromium 30 saniyede açılmadı.')
}

// A real Chromium driven over the DevTools protocol. No extra package is needed.
async function launchChrome() {
  const profile = mkdtempSync(join(tmpdir(), 'id-p294-chrome-'))
  const proc = spawn(chrome, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', 'about:blank'], {stdio: 'ignore'})
  const gone = new Promise(done => { proc.once('exit', done); proc.once('error', done) })
  const stop = async () => {
    proc.kill('SIGKILL')
    await gone
    rmSync(profile, {recursive: true, force: true, maxRetries: 5})
  }
  let socket
  try {
    socket = await connect(join(profile, 'DevToolsActivePort'))
  } catch (error) {
    // A Chromium that stays open keeps this process alive, and the run ends only at the job's time limit.
    await stop()
    throw error
  }
  let next = 0
  const waiting = new Map()
  socket.onmessage = ({data}) => {
    const message = JSON.parse(data)
    const entry = message.id && waiting.get(message.id)
    if (!entry) return
    waiting.delete(message.id)
    if (message.error) entry.fail(new Error(message.error.message))
    else entry.done(message.result)
  }
  const send = (method, params = {}, sessionId) => new Promise((done, fail) => {
    const id = ++next
    const timer = setTimeout(() => { waiting.delete(id); fail(new Error(`Chromium yanıt vermedi: ${method}`)) }, 30_000)
    waiting.set(id, {done: value => { clearTimeout(timer); done(value) }, fail: error => { clearTimeout(timer); fail(error) }})
    socket.send(JSON.stringify({id, method, params, sessionId}))
  })
  return {
    async open(url) {
      const {targetId} = await send('Target.createTarget', {url})
      const {sessionId} = await send('Target.attachToTarget', {targetId, flatten: true})
      return async expression => {
        const {result, exceptionDetails} = await send('Runtime.evaluate',
          {expression, awaitPromise: true, returnByValue: true}, sessionId)
        if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text)
        return result.value
      }
    },
    async close() {
      socket.close()
      await stop()
    },
  }
}

const VIEW = `(() => {
  const place = document.getElementById('login')
  const block = place.querySelector('[data-idpass-tenant]')
  return {
    blocks: place.children.length,
    tenant: block?.getAttribute('data-idpass-tenant') ?? null,
    badge: place.querySelector('[data-idpass-brand]')?.textContent ?? null,
    logos: place.querySelectorAll('img, [data-idpass-logo]').length,
    signIn: place.querySelectorAll('button').length,
    pressed: [...document.querySelectorAll('#apps button[aria-pressed="true"]')].map(button => button.value),
    status: document.getElementById('status').textContent,
  }
})()`

async function until(check, what) {
  for (let i = 0; i < 200; i++) {
    const value = await check()
    if (value) return value
    await new Promise(done => setTimeout(done, 25))
  }
  throw new Error('Beklenen durum gelmedi: ' + what)
}

const choose = name => page(`document.querySelector('#apps button[value="${name}"]').click()`)
const shown = name => until(async () => {
  const view = await page(VIEW)
  return view.tenant === name && view.status === '' ? view : null
}, name + ' giriş bloğu')

before(async () => {
  if (skip) return
  await startServer()
  browser = await launchChrome()
  page = await browser.open(origin + '/')
  await until(() => page(`location.origin !== 'null' && document.readyState === 'complete'`), 'sayfa')
  await until(() => page(`document.querySelectorAll('#apps button').length === 3`), 'uygulama düğmeleri')
})

after(async () => {
  for (const gate of held.values()) gate.release()
  await browser?.close()
  await new Promise(done => server ? server.close(done) : done())
  rmSync(work, {recursive: true, force: true})
})

function hold(name) {
  let release
  const promise = new Promise(done => { release = done })
  held.set(name, {promise, release: () => { held.delete(name); release() }})
  return held.get(name)
}

test('ID-P294-C aynı sekmede ücretli ve ücretsiz uygulama kendi markasını gösterir', {skip}, async () => {
  await choose('vitrin')
  const paid = await shown('vitrin')
  assert.deepEqual(paid, {blocks: 1, tenant: 'vitrin', badge: null, logos: 0, signIn: 1, pressed: ['vitrin'], status: ''})

  await choose('gunluk')
  const free = await shown('gunluk')
  assert.deepEqual(free, {blocks: 1, tenant: 'gunluk', badge: 'Secured by idpass', logos: 0, signIn: 1, pressed: ['gunluk'], status: ''})

  await choose('vitrin')
  assert.equal((await shown('vitrin')).badge, null)
})

test('ID-P294-D geç dönen ücretli yanıt ve başka uygulamanın planı ücretsiz uygulamaya marka vermez', {skip}, async () => {
  await choose('gunluk')
  await shown('gunluk')

  // The paid answer is held back. The person switches to the free app before it arrives.
  const gate = hold('vitrin')
  const before = served.length
  await choose('vitrin')
  const waiting = await page(VIEW)
  assert.equal(waiting.blocks, 0, 'eski giriş bloğu yeni plan gelmeden kalkmalı')
  await choose('gunluk')
  await shown('gunluk')

  gate.release()
  await until(() => served.slice(before).includes('vitrin'), 'geç ücretli yanıt')
  // The browser gets the late answer and checks its signature. Give it time to act on it.
  await page('new Promise(done => setTimeout(done, 500))')
  assert.deepEqual(await page(VIEW),
    {blocks: 1, tenant: 'gunluk', badge: 'Secured by idpass', logos: 0, signIn: 1, pressed: ['gunluk'], status: ''})

  // A free app given a paid answer signed for another app keeps the badge.
  await choose('sahte')
  const forged = await shown('sahte')
  assert.equal(forged.badge, 'Secured by idpass')
  assert.equal(forged.logos, 0)
  assert.equal(forged.blocks, 1)
})
