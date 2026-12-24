import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {request} from 'node:https'
import {createServer} from 'node:net'
import {homedir, tmpdir} from 'node:os'
import {join} from 'node:path'
import {createInterface} from 'node:readline'
import {fileURLToPath} from 'node:url'

// IP-P14: the sdk/tauri sample is installed into a clean desktop project and signs in
// against a real Keycloak through the system browser.
// Rust and Keycloak run in throwaway Colima or Docker containers. Keycloak listens on 127.0.0.1 only.
// A real Chromium plays the system browser. Each run makes its own realm and trial people.
// The containers, the realm and the browser profile are deleted at the end.
//
// IDPASS_P309_RUST      optional Rust image, default rust:1-slim-bookworm
// IDPASS_P309_KEYCLOAK  optional Keycloak image, default quay.io/keycloak/keycloak:26.8.2
// IDPASS_CHROME         optional Chromium path
//
// The images must already be on this machine. The test does not download them.
// When something is missing, the tests are skipped. A skipped test is not a pass.

const RUST = process.env.IDPASS_P309_RUST ?? 'rust:1-slim-bookworm'
const KEYCLOAK = process.env.IDPASS_P309_KEYCLOAK ?? 'quay.io/keycloak/keycloak:26.8.2'
const CALLBACK = 'dev.idpass.demo://auth/callback'
const CLIENT = 'tauri-p309'
const sdk = fileURLToPath(new URL('../sdk/tauri/', import.meta.url))

const docker = (...args) => execFileSync('docker', args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']}).trim()
const hasImage = image => { try { docker('image', 'inspect', image); return true } catch { return false } }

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
const skip = (() => {
  try { docker('version', '--format', '{{.Server.Version}}') } catch { return 'Kap çalıştırıcısı yok. Canlı deneme yapılmadı.' }
  if (!hasImage(RUST)) return `${RUST} görüntüsü yok. Canlı deneme yapılmadı.`
  if (!hasImage(KEYCLOAK)) return `${KEYCLOAK} görüntüsü yok. Canlı deneme yapılmadı.`
  if (!chrome) return 'Chromium bulunamadı. Gerçek tarayıcı denemesi yapılmadı.'
  return false
})()

const freePort = () => new Promise((done, fail) => {
  const server = createServer().once('error', fail).listen(0, '127.0.0.1', () => {
    const {port} = server.address()
    server.close(() => done(port))
  })
})

// A trial CA and a localhost certificate signed by it. The key never leaves the run's temp folder.
function certificates(dir) {
  const ssl = (...args) => execFileSync('openssl', args, {cwd: dir, stdio: 'ignore'})
  ssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=idpass p309 trial CA',
    '-keyout', 'ca.key', '-out', 'ca.pem')
  ssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost', '-keyout', 'server.key', '-out', 'server.csr')
  writeFileSync(join(dir, 'server.ext'), 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n' +
    'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n')
  ssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '1',
    '-extfile', 'server.ext', '-out', 'server.pem')
}

// Reads one DER element. Returns where its content starts and ends.
function element(der, at) {
  let length = der[at + 1]
  let start = at + 2
  if (length & 0x80) {
    const bytes = length & 0x7f
    length = 0
    for (let i = 0; i < bytes; i++) length = length * 256 + der[start + i]
    start += bytes
  }
  return {tag: der[at], start, end: start + length}
}

// The SDK trusts the Mozilla roots of the webpki-roots crate. The clean project replaces that
// crate with one that trusts only the trial CA, as an operator adds a CA to a trust store.
// The product code is not changed.
function trialRoots(caPem) {
  const der = Buffer.from(caPem.replace(/-----[^-]+-----|\s/g, ''), 'base64')
  const tbs = element(der, element(der, 0).start)
  const fields = []
  for (let at = tbs.start; at < tbs.end;) { const item = element(der, at); fields.push(item); at = item.end }
  const [, , , , , subject, spki] = fields[0].tag === 0xa0 ? fields : [null, ...fields]
  const bytes = item => `&[${[...der.subarray(item.start, item.end)].join(',')}]`
  return `#![no_std]
use rustls_pki_types::{Der, TrustAnchor};
pub const TLS_SERVER_ROOTS: &[TrustAnchor<'static>] = &[TrustAnchor {
    subject: Der::from_slice(${bytes(subject)}),
    subject_public_key_info: Der::from_slice(${bytes(spki)}),
    name_constraints: None,
}];
`
}

// The clean desktop project. It keeps the transaction the way the README asks a Tauri backend to:
// managed state holds one Option<PendingLogin>, and the deep link is handled on a worker thread.
const DESKTOP = `use idpass_tauri_login::PendingLogin;
use std::io::BufRead;
use std::sync::Mutex;

fn main() {
    let issuer = std::env::var("IDPASS_ISSUER").unwrap();
    let client = std::env::var("IDPASS_CLIENT").unwrap();
    let state: Mutex<Option<PendingLogin>> = Mutex::new(None);
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (command, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        match command {
            "login" => match PendingLogin::login(&issuer, &client, "${CALLBACK}") {
                Ok(pending) => {
                    *state.lock().unwrap() = Some(pending);
                    println!("opened");
                }
                Err(error) => println!("error {error:?}"),
            },
            "cancel" => {
                state.lock().unwrap().take();
                println!("cancelled");
            }
            "link" => {
                let pending = state.lock().unwrap().take();
                match pending {
                    None => println!("ignored"),
                    Some(pending) => {
                        let link = rest.to_owned();
                        match std::thread::spawn(move || pending.callback(&link)).join().unwrap() {
                            Ok(identity) => println!("identity {} {}", identity.issuer, identity.subject),
                            Err(error) => println!("error {error:?}"),
                        }
                    }
                }
            }
            _ => println!("unknown"),
        }
    }
}
`

function project(dir, caPem) {
  const app = join(dir, 'app')
  // The distributed SDK files, as they are in this checkout.
  mkdirSync(join(app, 'idpass-tauri-login'), {recursive: true})
  for (const file of ['Cargo.toml', 'Cargo.lock', 'login.rs', 'tests.rs', 'README.md']) {
    cpSync(join(sdk, file), join(app, 'idpass-tauri-login', file))
  }
  mkdirSync(join(app, 'trial-roots/src'), {recursive: true})
  writeFileSync(join(app, 'trial-roots/Cargo.toml'),
    '[package]\nname = "webpki-roots"\nversion = "1.0.12"\nedition = "2021"\npublish = false\n\n' +
    '[dependencies]\nrustls-pki-types = { version = "1", default-features = false }\n')
  writeFileSync(join(app, 'trial-roots/src/lib.rs'), trialRoots(caPem))
  mkdirSync(join(app, 'desktop/src'), {recursive: true})
  writeFileSync(join(app, 'desktop/Cargo.toml'),
    '[package]\nname = "desktop"\nversion = "0.1.0"\nedition = "2024"\npublish = false\n\n' +
    '[dependencies]\nidpass-tauri-login = { path = "../idpass-tauri-login" }\n\n' +
    '[patch.crates-io]\nwebpki-roots = { path = "../trial-roots" }\n')
  cpSync(join(sdk, 'Cargo.lock'), join(app, 'desktop/Cargo.lock'))
  writeFileSync(join(app, 'desktop/src/main.rs'), DESKTOP)
  // The system browser hook. On Linux the webbrowser crate starts the program named in BROWSER.
  writeFileSync(join(app, 'open-browser'), '#!/bin/sh\nprintf \'%s\\n\' "$1" >> /app/opened\n', {mode: 0o755})
  return app
}

function trustedFetch(ca) {
  return (url, init = {}) => new Promise((resolve, reject) => {
    const req = request(url, {method: init.method ?? 'GET', headers: init.headers, ca}, res => {
      const chunks = []
      res.on('data', chunk => chunks.push(chunk))
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString()
        resolve({ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode,
          headers: {get: name => res.headers[name.toLowerCase()] ?? null}, json: async () => JSON.parse(text)})
      })
    })
    req.on('error', reject)
    if (init.body) req.write(init.body)
    req.end()
  })
}

const until = async (check, what, tries = 600) => {
  for (let i = 0; i < tries; i++) {
    const value = await check().catch(() => null)
    if (value) return value
    await new Promise(done => setTimeout(done, 100))
  }
  throw new Error(`Beklenen durum gelmedi: ${what}`)
}

// A real Chromium driven over the DevTools protocol. No extra package is needed.
async function launchChrome() {
  const profile = mkdtempSync(join(tmpdir(), 'idpass-p309-chrome-'))
  // The trial server certificate is not in the browser's store. Only this throwaway profile accepts it.
  const proc = spawn(chrome, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', '--ignore-certificate-errors', 'about:blank'], {stdio: 'ignore'})
  const portFile = join(profile, 'DevToolsActivePort')
  await until(async () => existsSync(portFile) && readFileSync(portFile, 'utf8').includes('\n'), 'Chromium')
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

// Opens a URL in a fresh browser window with its own cookies. When Keycloak redirects to the
// registered app address, the operating system would hand it to the app. Here the redirect is
// stopped and the link is kept, so the test can hand it to the app at the chosen time.
async function browse(browser, origin, url) {
  const {browserContextId} = await browser.send('Target.createBrowserContext')
  const {targetId} = await browser.send('Target.createTarget', {url: 'about:blank', browserContextId})
  const {sessionId} = await browser.send('Target.attachToTarget', {targetId, flatten: true})
  const run = (method, params) => browser.send(method, params, sessionId)
  const links = []
  browser.on(async message => {
    if (message.sessionId !== sessionId || message.method !== 'Fetch.requestPaused') return
    const {requestId, responseStatusCode, responseHeaders = []} = message.params
    const location = responseHeaders.find(header => header.name.toLowerCase() === 'location')?.value
    if (responseStatusCode >= 300 && responseStatusCode < 400 && location?.startsWith(`${CALLBACK}?`)) {
      links.push(location)
      await run('Fetch.failRequest', {requestId, errorReason: 'Aborted'}).catch(() => {})
    } else {
      await run('Fetch.continueResponse', {requestId}).catch(() => run('Fetch.continueRequest', {requestId}).catch(() => {}))
    }
  })
  await run('Fetch.enable', {patterns: [{urlPattern: `${origin}/*`, requestStage: 'Response'}]})
  await run('Runtime.enable')
  await run('Page.navigate', {url})
  const evaluate = async expression => (await run('Runtime.evaluate', {expression, returnByValue: true})).result.value
  return {
    links,
    async signIn(username, password) {
      await until(() => evaluate(`document.readyState === 'complete' && !!document.querySelector('#username')`), 'giriş formu')
      await evaluate(`(() => {
        document.querySelector('#username').value = ${JSON.stringify(username)}
        document.querySelector('#password').value = ${JSON.stringify(password)}
        document.querySelector('#kc-form-login').requestSubmit()
      })()`)
      return until(async () => links[0], 'uygulama bağlantısı')
    },
    async close() {
      await browser.send('Target.closeTarget', {targetId}).catch(() => {})
      await browser.send('Target.disposeBrowserContext', {browserContextId}).catch(() => {})
    },
  }
}

let shared
const cleanup = []
test.after(async () => { for (const step of cleanup.reverse()) await step() })
// One Keycloak, one built desktop project and one browser serve both tests.
function trial() {
  shared ??= (async () => {
    const id = randomBytes(4).toString('hex')
    const dir = mkdtempSync(join(tmpdir(), 'idpass-p309-'))
    const names = {keycloak: `idpass-p309-kc-${id}`, rust: `idpass-p309-app-${id}`}
    cleanup.push(() => rmSync(dir, {recursive: true, force: true}))
    certificates(dir)
    const ca = readFileSync(join(dir, 'ca.pem'), 'utf8')
    const send = trustedFetch(ca)
    const port = await freePort()
    const origin = `https://localhost:${port}`
    const adminPassword = randomBytes(18).toString('base64url')

    docker('create', '--name', names.keycloak, '-p', `127.0.0.1:${port}:${port}`,
      '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', `KC_BOOTSTRAP_ADMIN_PASSWORD=${adminPassword}`,
      KEYCLOAK, 'start-dev', '--http-enabled=false', `--https-port=${port}`, `--hostname=${origin}`,
      '--https-certificate-file=/opt/keycloak/conf/trial.pem', '--https-certificate-key-file=/opt/keycloak/conf/trial.key')
    cleanup.push(() => { try { docker('rm', '-f', names.keycloak) } catch {} })
    // docker cp keeps the file mode, and Keycloak runs as another user. Both files are trial only.
    execFileSync('chmod', ['0644', join(dir, 'server.pem'), join(dir, 'server.key')])
    docker('cp', join(dir, 'server.pem'), `${names.keycloak}:/opt/keycloak/conf/trial.pem`)
    docker('cp', join(dir, 'server.key'), `${names.keycloak}:/opt/keycloak/conf/trial.key`)
    docker('start', names.keycloak)

    // The app shares Keycloak's network, so localhost:port is the same server for the app and the browser.
    const app = project(dir, ca)
    docker('run', '-d', '--name', names.rust, `--network=container:${names.keycloak}`, RUST, 'sleep', 'infinity')
    cleanup.push(() => { try { docker('rm', '-f', names.rust) } catch {} })
    docker('cp', app, `${names.rust}:/app`)
    const built = new Promise((done, fail) => {
      const build = spawn('docker', ['exec', '-w', '/app/desktop', names.rust, 'cargo', 'build', '--quiet'], {stdio: ['ignore', 'ignore', 'pipe']})
      let errors = ''
      build.stderr.on('data', chunk => { errors += chunk })
      build.on('exit', code => code === 0 ? done() : fail(new Error(`cargo build: ${errors.slice(-2000)}`)))
    })

    await until(async () => (await send(`${origin}/realms/master`)).ok, 'Keycloak', 1800)
    const form = values => new URLSearchParams(values).toString()
    const ok = async response => { if (!response.ok) throw new Error(`Keycloak ${response.status}`); return response }
    const {access_token: admin} = await (await ok(await send(`${origin}/realms/master/protocol/openid-connect/token`, {method: 'POST',
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: form({grant_type: 'password', client_id: 'admin-cli', username: 'trial-admin', password: adminPassword})}))).json()
    const api = (path, method = 'GET', body) => send(`${origin}/admin/realms${path}`, {method,
      headers: {authorization: `Bearer ${admin}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
    const realm = `p309-${id}`
    await ok(await api('', 'POST', {realm, enabled: true, eventsEnabled: true,
      enabledEventTypes: ['LOGIN', 'CODE_TO_TOKEN', 'CODE_TO_TOKEN_ERROR']}))
    await ok(await api(`/${realm}/clients`, 'POST', {clientId: CLIENT, protocol: 'openid-connect', publicClient: true,
      standardFlowEnabled: true, directAccessGrantsEnabled: false, redirectUris: [CALLBACK],
      attributes: {'pkce.code.challenge.method': 'S256'}}))
    const person = async username => {
      const password = randomBytes(18).toString('base64url')
      const created = await ok(await api(`/${realm}/users`, 'POST', {username, email: `${username}@deneme.test`,
        emailVerified: true, firstName: 'Deneme', lastName: 'Kisi', enabled: true,
        credentials: [{type: 'password', value: password, temporary: false}]}))
      return {username, password, id: created.headers.get('location').split('/').pop()}
    }
    const events = async (type, user) =>
      (await (await ok(await api(`/${realm}/events?type=${type}&user=${user}&client=${CLIENT}`))).json()).length

    const issuer = `${origin}/realms/${realm}`
    const browser = await launchChrome()
    cleanup.push(() => browser.close())
    await built

    // Starts the desktop app. Each command gets one answer line.
    const desktop = () => {
      const proc = spawn('docker', ['exec', '-i', '-e', `IDPASS_ISSUER=${issuer}`, '-e', `IDPASS_CLIENT=${CLIENT}`,
        '-e', 'BROWSER=/app/open-browser', names.rust, '/app/desktop/target/debug/desktop'], {stdio: ['pipe', 'pipe', 'inherit']})
      const lines = createInterface({input: proc.stdout})[Symbol.asyncIterator]()
      cleanup.push(() => proc.kill())
      return {
        async ask(command) {
          proc.stdin.write(`${command}\n`)
          const {value} = await lines.next()
          return value
        },
        // The browser windows the app asked the system to open, oldest first.
        opened() {
          try { return docker('exec', names.rust, 'cat', '/app/opened').split('\n').filter(Boolean) } catch { return [] }
        },
        stop: () => { proc.stdin.end(); docker('exec', names.rust, 'rm', '-f', '/app/opened') },
      }
    }
    return {origin, issuer, browser, person, events, desktop}
  })()
  return shared
}

const authorizeUrl = (issuer, url) => {
  const parsed = new URL(url)
  assert.equal(parsed.origin + parsed.pathname, `${issuer}/protocol/openid-connect/auth`)
  assert.equal(parsed.searchParams.get('client_id'), CLIENT)
  assert.equal(parsed.searchParams.get('redirect_uri'), CALLBACK)
  assert.equal(parsed.searchParams.get('code_challenge_method'), 'S256')
  return parsed
}

test('id-p309.test.mjs#bir: temiz Tauri projesi sistem tarayıcısından kayıtlı dönüşü alır', {skip, timeout: 600_000}, async t => {
  const {origin, issuer, browser, person, events, desktop} = await trial()
  const ada = await person('ada-deneme')
  const app = desktop()
  t.after(() => app.stop())

  // 1. The app asks the system browser to open the Keycloak sign-in page.
  assert.equal(await app.ask('login'), 'opened')
  const opened = app.opened()
  assert.equal(opened.length, 1)
  authorizeUrl(issuer, opened[0])

  // 2. The person signs in on the real Keycloak page. Keycloak returns to the registered app address.
  const window = await browse(browser, origin, opened[0])
  t.after(() => window.close())
  const link = await window.signIn(ada.username, ada.password)
  assert.equal(link.split('?')[0], CALLBACK)
  assert.equal(window.links.length, 1)

  // 3. The app gets the deep link and signs the person in with the Keycloak identity.
  assert.equal(await app.ask(`link ${link}`), `identity ${issuer} ${ada.id}`)
  assert.equal(await events('CODE_TO_TOKEN', ada.id), 1)
  assert.equal(await events('CODE_TO_TOKEN_ERROR', ada.id), 0)

  // The same link cannot open a second session.
  assert.equal(await app.ask(`link ${link}`), 'ignored')
  assert.equal(await events('CODE_TO_TOKEN', ada.id), 1)
})

test('id-p309.test.mjs#iki: iptal edilen isteğin geç dönüşü oturum açmaz', {skip, timeout: 600_000}, async t => {
  const {origin, issuer, browser, person, events, desktop} = await trial()
  const bora = await person('bora-deneme')
  const app = desktop()
  t.after(() => app.stop())

  // 1. The app opens the sign-in page. The person cancels in the app, but finishes in the browser.
  assert.equal(await app.ask('login'), 'opened')
  const first = authorizeUrl(issuer, app.opened()[0])
  assert.equal(await app.ask('cancel'), 'cancelled')
  const window = await browse(browser, origin, first.href)
  t.after(() => window.close())
  const late = await window.signIn(bora.username, bora.password)
  assert.equal(late.split('?')[0], CALLBACK)
  assert.equal(new URL(late).searchParams.get('state'), first.searchParams.get('state'))
  assert.ok(new URL(late).searchParams.get('code'))
  assert.equal(await events('LOGIN', bora.id), 1)

  // 2. The late return reaches the app while nothing waits. No session opens.
  assert.equal(await app.ask(`link ${late}`), 'ignored')

  // 3. The person starts a new sign-in. The old late return comes again before the new one.
  assert.equal(await app.ask('login'), 'opened')
  const second = authorizeUrl(issuer, app.opened()[1])
  assert.notEqual(second.searchParams.get('state'), first.searchParams.get('state'))
  assert.equal(await app.ask(`link ${late}`), 'error Callback')

  // Keycloak never received the cancelled request's code, so no tokens were issued.
  assert.equal(await events('CODE_TO_TOKEN', bora.id), 0)
  assert.equal(await events('CODE_TO_TOKEN_ERROR', bora.id), 0)
  assert.equal(await app.ask(`link ${late}`), 'ignored')
})
