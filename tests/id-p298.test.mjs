// ID-P298 (IP-P03): Passkey renewal — register a new device passkey, sign in with the new passkey,
// then remove the old passkey through Idpass so the removed passkey can no longer sign in.
//
// Offline tests run in every CI run with isolated WebAuthn P-256 keys and a Keycloak 26 stand-in.
// Live tests (IDPASS_P298_CANLI=1) run the packed @atonota/idpass package with real keycloak-js 26
// inside a real Chromium browser against a real throwaway local Keycloak 26.8.2 container.
// Neither a Node virtual authenticator nor Chromium CDP WebAuthn counts as physical phone verification:
// real iOS/Android phone acceptance (node sdk/mobile/trial.mjs IP-P03 <ios|android> --guide) remains separate.
import assert from 'node:assert/strict'
import {execFileSync, spawn, spawnSync} from 'node:child_process'
import {createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, verify} from 'node:crypto'
import {existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:http'
import {homedir, tmpdir} from 'node:os'
import {join, normalize, sep} from 'node:path'
import test from 'node:test'
import {fileURLToPath} from 'node:url'
import {Idpass} from '@atonota/idpass'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const shippedRealm = JSON.parse(readFileSync(join(ROOT, 'keycloak.json'), 'utf8'))
const shippedClient = shippedRealm.clients[0]
const defaultReturnTo = shippedClient.redirectUris[0]
const rpId = shippedRealm.webAuthnPolicyPasswordlessRpId || new URL(defaultReturnTo).hostname
const messages = Object.fromEntries(
  readFileSync(join(ROOT, 'theme/login/messages/messages_tr.properties'), 'utf8')
    .split('\n')
    .filter(line => line.includes('=') && !line.startsWith('#'))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
)

// Isolated WebAuthn device bound to one test device. Private keys never leave this object.
class DeviceAuthenticator {
  #keys = new Map()
  label

  constructor(label) {
    this.label = label
  }

  create({challenge, rp, user, userVerification, residentKey}) {
    assert.equal(rp.id, rpId)
    assert.equal(userVerification, 'required')
    assert.equal(residentKey, 'required')
    const {privateKey, publicKey} = generateKeyPairSync('ec', {namedCurve: 'P-256'})
    const webauthnId = randomBytes(16).toString('base64url')
    this.#keys.set(webauthnId, {privateKey, rpId: rp.id, userHandle: user.id})
    return {
      webauthnId,
      label: this.label,
      publicKey: publicKey.export({type: 'spki', format: 'pem'}),
      signature: sign('sha256', Buffer.from(challenge), privateKey),
    }
  }

  get({challenge, rpId: requestedRp, userVerification}) {
    assert.equal(userVerification, 'required')
    const entry = [...this.#keys].find(([, key]) => key.rpId === requestedRp)
    if (!entry) throw new DOMException('No credential', 'NotAllowedError')
    const [webauthnId, key] = entry
    return {
      webauthnId,
      userHandle: key.userHandle,
      uv: true,
      signature: sign('sha256', Buffer.from(requestedRp + ':' + challenge), key.privateKey),
    }
  }
}

// Isolated Keycloak 26.8 stand-in implementing WebAuthn passwordless sign-in, passkey AIA registration,
// delete_credential:<id> AIA confirmation, and the Account REST credentials endpoint.
class RenewalKeycloak {
  origin = 'http://localhost:8080'
  realm = shippedRealm.realm
  issuer = `${this.origin}/realms/${this.realm}`
  users = new Map()
  credentials = []
  sessions = new Map()
  #tokens = new Map()
  #clock = Math.floor(Date.now() / 1000) - 60
  #seq = 0

  createUser(email) {
    const user = {subject: `user-p298-${++this.#seq}`, email}
    this.users.set(user.subject, user)
    return user
  }

  advanceSeconds(seconds = 2) {
    this.#clock += seconds
  }

  registerPasskey(subject, device) {
    const user = this.users.get(subject)
    assert.ok(user)
    const challenge = randomBytes(32).toString('base64url')
    const created = device.create({
      challenge,
      rp: {id: rpId, name: shippedRealm.webAuthnPolicyPasswordlessRpEntityName},
      user: {id: subject, name: user.email},
      userVerification: shippedRealm.webAuthnPolicyPasswordlessUserVerificationRequirement,
      residentKey: shippedRealm.webAuthnPolicyPasswordlessResidentKey,
    })
    assert.ok(verify('sha256', Buffer.from(challenge), createPublicKey(created.publicKey), created.signature))
    const record = {
      id: randomUUID(),
      webauthnId: created.webauthnId,
      subject,
      type: 'webauthn-passwordless',
      userLabel: created.label,
      createdDate: this.#clock * 1000 + (++this.#seq),
      publicKey: created.publicKey,
    }
    this.credentials.push(record)
    return record.id
  }

  #issueSession(subject, authTime) {
    const sid = `sid-p298-${++this.#seq}`
    const token = `tok-p298-${randomBytes(12).toString('hex')}`
    this.sessions.set(sid, {subject, authTime})
    this.#tokens.set(token, {sid, subject, authTime})
    return {sid, token, authTime}
  }

  authenticateWithPasskey(device, {freshLogin = false} = {}) {
    const challenge = randomBytes(32).toString('base64url')
    const assertion = device.get({
      challenge,
      rpId,
      userVerification: shippedRealm.webAuthnPolicyPasswordlessUserVerificationRequirement,
    })
    const stored = this.credentials.find(
      c => c.type === 'webauthn-passwordless' && c.webauthnId === assertion.webauthnId,
    )
    if (!stored) {
      return {ok: false, error: messages['webauthn-error-user-not-found']}
    }
    assert.equal(assertion.userHandle, stored.subject)
    assert.equal(assertion.uv, true)
    assert.ok(verify('sha256', Buffer.from(rpId + ':' + challenge), createPublicKey(stored.publicKey), assertion.signature))
    this.#clock = freshLogin ? Math.floor(Date.now() / 1000) : this.#clock + 1
    return {ok: true, ...this.#issueSession(stored.subject, this.#clock)}
  }

  fetch = async (url, init = {}) => {
    const parsed = new URL(url)
    const expectedPath = `/realms/${this.realm}/account/credentials`
    if (parsed.origin !== this.origin || parsed.pathname !== expectedPath) {
      return new Response('', {status: 404})
    }
    if (init.method && init.method !== 'GET') {
      // Keycloak 26.8.2 rejects direct DELETE on /account/credentials with 405; deletion goes via delete_credential AIA.
      return new Response('', {status: 405})
    }
    const bearer = (init.headers?.Authorization ?? init.headers?.authorization ?? '').replace(/^Bearer /, '')
    const session = this.#tokens.get(bearer)
    if (!session || !this.sessions.has(session.sid)) {
      return new Response('', {status: 401})
    }
    const requestedType = parsed.searchParams.get('type')
    const mine = this.credentials.filter(
      c => c.subject === session.subject && (!requestedType || c.type === requestedType),
    )
    const body = [{
      type: 'webauthn-passwordless',
      category: 'passwordless',
      removeable: true,
      userCredentialMetadatas: mine.map(c => ({
        credential: {
          id: c.id,
          type: c.type,
          userLabel: c.userLabel,
          createdDate: c.createdDate,
          credentialData: JSON.stringify({credentialPublicKey: c.publicKey, credentialId: c.webauthnId}),
        },
      })),
    }]
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: {'content-type': 'application/json'},
    })
  }

  // Browser context with its own sessionStorage, device authenticator, and page reload model.
  browserContext(device, {confirmProviderDelete = true} = {}) {
    const kc = this
    const memory = new Map()
    const storage = {
      getItem: key => memory.get(key) ?? null,
      setItem: (key, value) => memory.set(key, String(value)),
      removeItem: key => memory.delete(key),
    }
    const state = {
      device,
      confirmProviderDelete,
      session: null,
      pendingAction: null,
      lastLoginError: null,
      logins: [],
    }

    const openPage = () => {
      const adapter = {
        authServerUrl: kc.origin,
        realm: kc.realm,
        clientId: shippedClient.clientId,
        authenticated: false,
        token: undefined,
        tokenParsed: undefined,
        async init(config) {
          assert.equal(config.pkceMethod, 'S256')
          if (state.session && kc.sessions.has(state.session.sid)) {
            adapter.authenticated = true
            adapter.token = state.session.token
            adapter.tokenParsed = {
              iss: kc.issuer,
              sub: state.session.subject,
              azp: shippedClient.clientId,
              sid: state.session.sid,
              auth_time: state.session.authTime,
              exp: Math.floor(Date.now() / 1000) + 300,
              email_verified: true,
            }
          }
          if (state.pendingAction) {
            const {status, action} = state.pendingAction
            state.pendingAction = null
            adapter.onActionUpdate?.(status, action)
          }
          return adapter.authenticated
        },
        async updateToken() {
          if (!state.session || !kc.sessions.has(state.session.sid)) throw new Error('session closed')
          const refreshed = kc.#issueSession(state.session.subject, state.session.authTime)
          kc.sessions.delete(state.session.sid)
          state.session = {sid: refreshed.sid, token: refreshed.token, subject: state.session.subject, authTime: refreshed.authTime}
          adapter.token = refreshed.token
          adapter.tokenParsed = {...adapter.tokenParsed, sid: refreshed.sid, auth_time: refreshed.authTime}
          return true
        },
        async login(options = {}) {
          state.logins.push(options)
          assert.equal(options.redirectUri, defaultReturnTo)
          if (options.action === 'webauthn-register-passwordless') {
            assert.ok(state.session && kc.sessions.has(state.session.sid), 'passkey registration requires active session')
            kc.registerPasskey(state.session.subject, state.device)
            adapter.onActionUpdate?.('success', options.action)
            return
          }
          if (typeof options.action === 'string' && options.action.startsWith('delete_credential:')) {
            assert.ok(state.session && kc.sessions.has(state.session.sid), 'credential deletion requires active session')
            const targetId = options.action.slice('delete_credential:'.length)
            if (state.confirmProviderDelete) {
              const index = kc.credentials.findIndex(
                c => c.id === targetId && c.subject === state.session.subject,
              )
              if (index !== -1) kc.credentials.splice(index, 1)
              state.pendingAction = {status: 'success', action: 'delete_credential'}
            } else {
              state.pendingAction = {status: 'cancelled', action: 'delete_credential'}
            }
            return
          }
          const outcome = kc.authenticateWithPasskey(state.device, {
            freshLogin: options.prompt === 'login' && options.maxAge === 0,
          })
          if (!outcome.ok) {
            state.lastLoginError = outcome.error
            return
          }
          state.lastLoginError = null
          if (state.session) kc.sessions.delete(state.session.sid)
          state.session = {sid: outcome.sid, token: outcome.token, subject: kc.sessions.get(outcome.sid).subject, authTime: outcome.authTime}
          adapter.authenticated = true
          adapter.token = outcome.token
          adapter.tokenParsed = {
            iss: kc.issuer,
            sub: state.session.subject,
            azp: shippedClient.clientId,
            sid: outcome.sid,
            auth_time: outcome.authTime,
            exp: Math.floor(Date.now() / 1000) + 300,
            email_verified: true,
          }
        },
        async logout() {
          if (state.session) kc.sessions.delete(state.session.sid)
          state.session = null
          adapter.authenticated = false
          adapter.token = undefined
          adapter.tokenParsed = undefined
        },
        clearToken() {
          adapter.authenticated = false
          adapter.token = undefined
          adapter.tokenParsed = undefined
        },
      }
      return new Idpass(adapter, {returnTo: defaultReturnTo, fetch: kc.fetch, storage})
    }

    return {state, memory, storage, openPage}
  }
}

test('ID-P298-A yeni cihazın geçiş anahtarı kaydedilir, yeni anahtarla girişten sonra eski anahtar Idpass üzerinden kaldırılır', async () => {
  const kc = new RenewalKeycloak()
  const owner = kc.createUser('ayse.deneme@example.test')
  const oldPhone = new DeviceAuthenticator('Eski telefon')
  const newPhone = new DeviceAuthenticator('Yeni telefon')

  // Hesapta başlangıçta eski telefonun geçiş anahtarı kayıtlıdır.
  kc.registerPasskey(owner.subject, oldPhone)

  // Kullanıcı mevcut anahtarıyla giriş yapar ve yeni cihazın geçiş anahtarını kaydeder.
  const firstBrowser = kc.browserContext(oldPhone)
  const firstApp = firstBrowser.openPage()
  await firstApp.start()
  await firstApp.login()
  assert.equal(firstApp.state.authenticated, true)

  firstBrowser.state.device = newPhone
  const registered = await firstApp.registerPasskey()
  assert.deepEqual(registered, {status: 'registered', label: 'Yeni telefon'})
  await firstApp.logout()
  firstApp.close()

  // Temiz bir tarayıcıda yalnız yeni telefonun geçiş anahtarıyla giriş yapılır.
  const cleanNewBrowser = kc.browserContext(newPhone)
  const app = cleanNewBrowser.openPage()
  await app.start()
  await app.login()
  assert.equal(app.state.authenticated, true)
  assert.deepEqual(app.identity, {issuer: kc.issuer, subject: owner.subject})

  // Uygulama geçiş anahtarlarını yalnız Idpass.listPasskeys() ile okur; özel/açık anahtar malzemesi sızmaz.
  const listed = await app.listPasskeys()
  assert.equal(listed.length, 2)
  assert.deepEqual(listed.map(item => item.label), ['Eski telefon', 'Yeni telefon'])
  for (const item of listed) {
    assert.equal(typeof item.id, 'string')
    assert.match(item.id, /^[A-Za-z0-9_-]{1,64}$/)
    assert.deepEqual(Object.keys(item).sort(), ['created', 'id', 'label'])
    assert.doesNotMatch(JSON.stringify(item), /PUBLIC KEY|PRIVATE KEY|credentialData/)
  }

  const oldEntry = listed.find(item => item.label === 'Eski telefon')
  const newEntry = listed.find(item => item.label === 'Yeni telefon')
  assert.notEqual(oldEntry.id, newEntry.id)

  // Yeni anahtarla girişten sonra eski geçiş anahtarı kaldırılır (yeniden doğrulama + Keycloak silme onayı).
  await app.removePasskey(oldEntry.id)
  assert.deepEqual(cleanNewBrowser.state.logins.at(-1), {redirectUri: defaultReturnTo, prompt: 'login', maxAge: 0})
  app.close()

  const afterReauth = cleanNewBrowser.openPage()
  assert.equal(
    await afterReauth.completePasskeyRemoval({confirm: async ({subject, credentialId}) => subject === owner.subject && credentialId === oldEntry.id}),
    'pending',
  )
  assert.deepEqual(cleanNewBrowser.state.logins.at(-1), {
    redirectUri: defaultReturnTo,
    action: `delete_credential:${oldEntry.id}`,
  })
  afterReauth.close()

  const afterProviderConfirm = cleanNewBrowser.openPage()
  assert.equal(await afterProviderConfirm.completePasskeyRemoval(), 'removed')
  const remaining = await afterProviderConfirm.listPasskeys()
  assert.deepEqual(remaining.map(item => ({id: item.id, label: item.label})), [{id: newEntry.id, label: 'Yeni telefon'}])
  await afterProviderConfirm.logout()
  afterProviderConfirm.close()

  // Yeni geçiş anahtarı başka temiz tarayıcıda da tek başına giriş açmaya devam eder.
  const verifyNewBrowser = kc.browserContext(newPhone)
  const verifyApp = verifyNewBrowser.openPage()
  await verifyApp.start()
  await verifyApp.login()
  assert.equal(verifyApp.state.authenticated, true)
  assert.deepEqual(verifyApp.identity, {issuer: kc.issuer, subject: owner.subject})
  verifyApp.close()
})

test('ID-P298-B kaldırılan eski geçiş anahtarıyla giriş yapılamaz ve kalan tek geçiş anahtarı silinemez', async () => {
  const kc = new RenewalKeycloak()
  const owner = kc.createUser('mehmet.deneme@example.test')
  const oldPhone = new DeviceAuthenticator('Eski telefon')
  const newPhone = new DeviceAuthenticator('Yeni telefon')

  kc.registerPasskey(owner.subject, oldPhone)
  kc.registerPasskey(owner.subject, newPhone)

  // Yeni anahtarla giriş yapılır ve eski anahtar kaldırılır.
  const newBrowser = kc.browserContext(newPhone)
  const app = newBrowser.openPage()
  await app.start()
  await app.login()
  const [oldEntry, newEntry] = await app.listPasskeys()
  assert.equal(oldEntry?.label, 'Eski telefon')
  assert.equal(newEntry?.label, 'Yeni telefon')

  await app.removePasskey(oldEntry.id)
  app.close()
  const step1 = newBrowser.openPage()
  assert.equal(await step1.completePasskeyRemoval({confirm: async () => true}), 'pending')
  step1.close()
  const step2 = newBrowser.openPage()
  assert.equal(await step2.completePasskeyRemoval(), 'removed')

  // Kalan tek geçiş anahtarı silinmek istenirse istemci erişimsiz kalmayı engeller.
  await assert.rejects(step2.removePasskey(newEntry.id), {message: 'Son giriş yolu silinemez'})
  await step2.logout()
  step2.close()
  assert.equal(kc.sessions.size, 0)

  // Sınır ve hata denemesi: kaldırılan eski telefonun geçiş anahtarıyla temiz tarayıcıda giriş reddedilir.
  const oldBrowser = kc.browserContext(oldPhone)
  const oldApp = oldBrowser.openPage()
  await oldApp.start()
  await oldApp.login()
  assert.equal(oldApp.state.authenticated, false)
  assert.equal(oldApp.state.status, 'guest')
  assert.equal(oldApp.identity, null)
  assert.equal(oldBrowser.state.lastLoginError, messages['webauthn-error-user-not-found'])
  assert.equal(kc.sessions.size, 0)
  oldApp.close()
})

// --- Live local Keycloak 26.8.2 + real Chromium browser trial (IDPASS_P298_CANLI=1) ---

function findChrome() {
  if (process.env.IDPASS_CHROME) return existsSync(process.env.IDPASS_CHROME) ? process.env.IDPASS_CHROME : null
  const found = []
  const cache = process.platform === 'darwin'
    ? join(homedir(), 'Library/Caches/ms-playwright')
    : join(homedir(), '.cache/ms-playwright')
  if (existsSync(cache)) {
    for (const dir of readdirSync(cache).filter(name => /^chromium-\d+$/.test(name)).sort().reverse()) {
      found.push(
        join(cache, dir, 'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing'),
        join(cache, dir, 'chrome-mac/Chromium.app/Contents/MacOS/Chromium'),
        join(cache, dir, 'chrome-linux64/chrome'),
        join(cache, dir, 'chrome-linux/chrome'),
      )
    }
  }
  found.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium')
  return found.find(path => existsSync(path)) ?? null
}

const liveRequested = process.env.IDPASS_P298_CANLI === '1'
const chromeBinary = liveRequested ? findChrome() : null
const dockerReady = liveRequested && spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0
const liveSkip = !liveRequested
  ? 'IDPASS_P298_CANLI=1 verilmedi. Gerçek Keycloak ve Chromium denemesi atlandı.'
  : !dockerReady
    ? 'Docker çalışmıyor. Gerçek Keycloak denemesi yapılmadı.'
    : !chromeBinary
      ? 'Chromium bulunamadı. Gerçek tarayıcı denemesi yapılmadı.'
      : false

const runCmd = (cmd, args, opts = {}) =>
  execFileSync(cmd, args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opts})
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

async function waitFor(fn, label, tries = 300) {
  let lastError
  for (let i = 0; i < tries; i++) {
    try {
      const value = await fn()
      if (value) return value
    } catch (error) {
      lastError = error
    }
    await sleep(100)
  }
  throw new Error(`Zaman aşımı (${label}): ${lastError?.message ?? ''}`)
}

let live = null

test.before(async () => {
  if (liveSkip) return
  const work = mkdtempSync(join(tmpdir(), 'idpass-p298-'))
  const tag = randomBytes(4).toString('hex')
  const container = `idpass-p298-kc-${tag}`
  const hasTrialImage = !process.env.IDPASS_KEYCLOAK_IMAGE &&
    spawnSync('docker', ['image', 'inspect', 'idpass-keycloak:trial'], {stdio: 'ignore'}).status === 0
  const image = process.env.IDPASS_KEYCLOAK_IMAGE || (hasTrialImage ? 'idpass-keycloak:trial' : KEYCLOAK_IMAGE)
  const useIdentityTheme = image === 'idpass-keycloak:trial'
  live = {work, container}

  // 1. Pack @atonota/idpass and install into a clean app directory with real keycloak-js 26.
  const appDir = join(work, 'app')
  mkdirSync(appDir)
  writeFileSync(join(appDir, 'package.json'), JSON.stringify({name: 'id-p298-trial', private: true, type: 'module'}))
  const [pack] = JSON.parse(runCmd('npm', ['pack', '--pack-destination', work, '--json', '--ignore-scripts'], {cwd: ROOT}))
  runCmd('npm', [
    'install', '--prefer-offline', '--ignore-scripts', '--no-audit', '--no-fund', '--legacy-peer-deps',
    join(work, pack.filename), 'keycloak-js@26.2.5',
  ], {cwd: appDir, timeout: 180000})

  const realmName = `idpass-p298-${tag}`
  const clientId = 'idpass-local'
  let kcUrl = ''

  const server = createServer((req, res) => {
    const pathname = new URL(req.url, 'http://localhost').pathname
    if (pathname === '/') {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
      })
      res.end(`<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>ID-P298</title>
<script type="importmap">{"imports":{"@atonota/idpass":"/node_modules/@atonota/idpass/headless.mjs","keycloak-js":"/node_modules/keycloak-js/lib/keycloak.js"}}</script>
<script type="module">
import Keycloak from 'keycloak-js'
import {Idpass} from '@atonota/idpass'
const keycloak = new Keycloak({url: ${JSON.stringify(kcUrl)}, realm: ${JSON.stringify(realmName)}, clientId: ${JSON.stringify(clientId)}})
const auth = new Idpass(keycloak, {
  returnTo: window.location.origin + '/',
  fetch: window.fetch.bind(window),
  storage: window.sessionStorage,
  location: window.location,
  history: window.history,
})
window.trial = {auth, state: () => auth.state, authTime: () => keycloak.tokenParsed?.auth_time ?? 0}
window.trialReady = auth.start()
</script></head><body><h1>ID-P298</h1></body></html>`)
      return
    }
    const rel = normalize(decodeURIComponent(pathname).slice(1)).split(sep).join('/')
    if ((rel.startsWith('node_modules/@atonota/idpass/') || rel.startsWith('node_modules/keycloak-js/')) && /\.(m?js)$/.test(rel)) {
      res.writeHead(200, {'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store'})
      res.end(readFileSync(join(appDir, rel)))
      return
    }
    res.writeHead(404)
    res.end('Bulunamadı')
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  live.server = server
  live.returnTo = `http://localhost:${server.address().port}/`
  const appOrigin = `http://localhost:${server.address().port}`

  // 2. Start isolated local Keycloak 26.8.2 container with trial realm & shipped passkey policy.
  const adminPassword = randomBytes(18).toString('base64url')
  runCmd('docker', [
    'run', '-d', '--name', container, '-p', '127.0.0.1::8080',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=deneme-yonetici',
    '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
    image, 'start-dev', '--features=update-email,recovery-codes',
  ], {env: {...process.env, KC_BOOTSTRAP_ADMIN_PASSWORD: adminPassword}})
  const kcPort = runCmd('docker', ['port', container, '8080/tcp']).trim().split('\n')[0].split(':').pop()
  kcUrl = `http://localhost:${kcPort}`
  live.kcUrl = kcUrl
  live.realmName = realmName
  await waitFor(async () => (await fetch(`${kcUrl}/realms/master`)).ok, 'Keycloak master', 900)

  const tokenRes = await (await fetch(`${kcUrl}/realms/master/protocol/openid-connect/token`, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'password',
      client_id: 'admin-cli',
      username: 'deneme-yonetici',
      password: adminPassword,
    }),
  })).json()
  const adminApi = async (path, method = 'GET', body) => {
    const response = await fetch(`${kcUrl}/admin/realms${path}`, {
      method,
      headers: {authorization: `Bearer ${tokenRes.access_token}`, 'content-type': 'application/json'},
      body: body && JSON.stringify(body),
    })
    if (!response.ok) throw new Error(`Keycloak ${method} ${path}: ${response.status}`)
    return response
  }

  const trialPassword = randomBytes(18).toString('base64url')
  live.user = {email: 'deneme.p298@example.test', password: trialPassword}
  await adminApi('', 'POST', {
    realm: realmName,
    enabled: true,
    sslRequired: 'none',
    loginTheme: useIdentityTheme ? 'identity' : 'keycloak.v2',
    defaultLocale: 'tr',
    internationalizationEnabled: true,
    supportedLocales: ['tr', 'en'],
    loginWithEmailAllowed: true,
    registrationEmailAsUsername: true,
    duplicateEmailsAllowed: false,
    webAuthnPolicyPasswordlessRpEntityName: shippedRealm.webAuthnPolicyPasswordlessRpEntityName,
    webAuthnPolicyPasswordlessUserVerificationRequirement: shippedRealm.webAuthnPolicyPasswordlessUserVerificationRequirement,
    webAuthnPolicyPasswordlessResidentKey: shippedRealm.webAuthnPolicyPasswordlessResidentKey,
    webAuthnPolicyPasswordlessPasskeysEnabled: shippedRealm.webAuthnPolicyPasswordlessPasskeysEnabled,
    requiredActions: shippedRealm.requiredActions,
    clients: [{
      ...shippedClient,
      redirectUris: [live.returnTo],
      webOrigins: [appOrigin],
      attributes: {...shippedClient.attributes, 'post.logout.redirect.uris': live.returnTo},
    }],
    users: [{
      username: live.user.email,
      email: live.user.email,
      emailVerified: true,
      enabled: true,
      firstName: 'Deneme',
      lastName: 'Kisi',
      realmRoles: [`default-roles-${realmName}`],
      clientRoles: {account: ['manage-account', 'view-profile']},
      credentials: [{type: 'password', value: trialPassword, temporary: false}],
    }],
  })

  // 3. Start real Chromium via CDP.
  const profile = join(work, 'chrome')
  mkdirSync(profile)
  const proc = spawn(chromeBinary, [
    '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', 'about:blank',
  ], {stdio: 'ignore'})
  live.chromeProc = proc
  const portFile = join(profile, 'DevToolsActivePort')
  await waitFor(() => existsSync(portFile), 'Chromium DevToolsActivePort')
  const [cPort, cPath] = readFileSync(portFile, 'utf8').trim().split('\n')
  const socket = new WebSocket(`ws://127.0.0.1:${cPort}${cPath}`)
  await new Promise((done, fail) => { socket.onopen = done; socket.onerror = fail })
  live.socket = socket

  let seq = 0
  const pending = new Map()
  const listeners = new Set()
  socket.onmessage = ({data}) => {
    const msg = JSON.parse(data)
    if (!msg.id) {
      for (const fn of listeners) fn(msg)
      return
    }
    const entry = pending.get(msg.id)
    pending.delete(msg.id)
    if (msg.error) entry.fail(new Error(msg.error.message))
    else entry.done(msg.result)
  }
  const cdp = (method, params = {}, sessionId) => new Promise((done, fail) => {
    const id = ++seq
    pending.set(id, {done, fail})
    socket.send(JSON.stringify({id, method, params, sessionId}))
  })

  live.openDeviceContext = async promptLabel => {
    const {browserContextId} = await cdp('Target.createBrowserContext')
    const {targetId} = await cdp('Target.createTarget', {url: 'about:blank', browserContextId})
    const {sessionId} = await cdp('Target.attachToTarget', {targetId, flatten: true})
    const call = (method, params = {}) => cdp(method, params, sessionId)
    await call('Page.enable')
    await call('Runtime.enable')
    await call('WebAuthn.enable', {enableUI: false})
    const {authenticatorId} = await call('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    })
    const onDialog = msg => {
      if (msg.sessionId === sessionId && msg.method === 'Page.javascriptDialogOpening') {
        call('Page.handleJavaScriptDialog', {accept: true, promptText: promptLabel}).catch(() => {})
      }
    }
    listeners.add(onDialog)
    const evalJs = async expression => {
      const {result, exceptionDetails} = await call('Runtime.evaluate', {
        expression,
        awaitPromise: true,
        returnByValue: true,
      })
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text)
      return result.value
    }
    return {
      authenticatorId,
      call,
      evalJs,
      url: () => evalJs('location.href'),
      close: async () => {
        listeners.delete(onDialog)
        await cdp('Target.disposeBrowserContext', {browserContextId}).catch(() => {})
      },
    }
  }

  const keycloakJsVersion = JSON.parse(readFileSync(join(appDir, 'node_modules/keycloak-js/package.json'), 'utf8')).version
  console.log('ID-P298 canlı deneme ortamı:', JSON.stringify({
    idpass: JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version,
    keycloakImage: image,
    keycloakJs: keycloakJsVersion,
    chromium: runCmd(chromeBinary, ['--version']).trim(),
    node: process.version,
    physicalPhone: 'not_run (bağlı fiziksel telefon yok; sanal WebAuthn doğrulayıcı fiziksel cihaz kabulü sayılmaz)',
  }))
}, {timeout: 240000})

test.after(async () => {
  if (!live) return
  try { live.socket?.close() } catch {}
  try { live.chromeProc?.kill() } catch {}
  try { live.server?.close() } catch {}
  spawnSync('docker', ['rm', '-f', live.container], {stdio: 'ignore'})
  rmSync(live.work, {recursive: true, force: true})
})

async function waitAppReady(ctx) {
  await waitFor(
    async () => (await ctx.url()).startsWith(live.returnTo) &&
      await ctx.evalJs('(async () => Boolean(window.trialReady && await window.trialReady))()'),
    'uygulama hazır',
  )
}

async function signInWithPasswordAndRegisterPasskey(label) {
  const ctx = await live.openDeviceContext(label)
  try {
    await ctx.call('Page.navigate', {url: live.returnTo})
    await waitAppReady(ctx)
    ctx.evalJs('window.trial.auth.login()').catch(() => {})
    await waitFor(
      async () => (await ctx.url()).includes('/realms/') &&
        await ctx.evalJs('Boolean(document.querySelector("input[name=username]"))'),
      'Keycloak giriş formu',
    )
    await ctx.evalJs(`(() => {
      document.querySelector('input[name=username]').value = ${JSON.stringify(live.user.email)};
      const pw = document.querySelector('input[name=password]');
      if (pw) pw.value = ${JSON.stringify(live.user.password)};
      document.querySelector('form input[type=submit], form button[type=submit]').click();
    })()`)
    await waitAppReady(ctx)
    assert.equal(await ctx.evalJs('window.trial.auth.state.authenticated'), true)

    ctx.evalJs('window.trial.auth.registerPasskey()').catch(() => {})
    await waitFor(
      async () => (await ctx.url()).includes('/realms/') &&
        await ctx.evalJs('Boolean(document.getElementById("registerWebAuthn"))'),
      'webauthn-register sayfası',
    )
    await ctx.evalJs('document.getElementById("registerWebAuthn").click()')
    await waitAppReady(ctx)
    assert.deepEqual(await ctx.evalJs('window.trial.auth.passkey'), {status: 'registered', label})
    const {credentials} = await ctx.call('WebAuthn.getCredentials', {authenticatorId: ctx.authenticatorId})
    assert.equal(credentials.length, 1)
    assert.equal(credentials[0].isResidentCredential, true)
    return credentials[0]
  } finally {
    await ctx.close()
  }
}

test('ID-P298-CANLI-A gerçek Keycloak 26.8.2 ve gerçek Chromium: yeni geçiş anahtarıyla giriş yapılır ve eski anahtar kaldırılır', {skip: liveSkip, timeout: 120000}, async () => {
  live.oldCredential = await signInWithPasswordAndRegisterPasskey('Eski Telefon')
  live.newCredential = await signInWithPasswordAndRegisterPasskey('Yeni Telefon')

  // Temiz bir Chromium oturumunda yalnız yeni geçiş anahtarıyla (kullanıcı adı ve parola yazmadan) giriş yapılır.
  const newCtx = await live.openDeviceContext('Yeni Telefon')
  try {
    await newCtx.call('WebAuthn.addCredential', {authenticatorId: newCtx.authenticatorId, credential: live.newCredential})
    await newCtx.call('Page.navigate', {url: live.returnTo})
    await waitAppReady(newCtx)
    newCtx.evalJs('window.trial.auth.login()').catch(() => {})
    await waitFor(async () => {
      const current = await newCtx.url()
      if (current.startsWith(live.returnTo)) {
        return await newCtx.evalJs('(async () => Boolean(window.trialReady && (await window.trialReady)?.authenticated))()')
      }
      if (current.includes('/realms/') && await newCtx.evalJs('Boolean(document.getElementById("authenticateWebAuthnButton"))')) {
        await newCtx.evalJs('document.getElementById("authenticateWebAuthnButton").click()').catch(() => {})
      }
      return false
    }, 'yeni geçiş anahtarıyla giriş')

    const priorAuthTime = await newCtx.evalJs('window.trial.authTime()')
    const listed = await newCtx.evalJs('window.trial.auth.listPasskeys()')
    assert.equal(listed.length, 2)
    assert.deepEqual(listed.map(item => item.label), ['Eski Telefon', 'Yeni Telefon'])
    const oldEntry = listed.find(item => item.label === 'Eski Telefon')
    const newEntry = listed.find(item => item.label === 'Yeni Telefon')
    assert.match(oldEntry.id, /^[A-Za-z0-9_-]{1,64}$/)
    assert.match(newEntry.id, /^[A-Za-z0-9_-]{1,64}$/)

    // OIDC auth_time saniye çözünürlüğündedir; yeniden doğrulamanın daha yeni saniyede kaydedilmesini bekle.
    while (Math.floor(Date.now() / 1000) <= priorAuthTime) await sleep(50)

    newCtx.evalJs(`window.trial.auth.removePasskey(${JSON.stringify(oldEntry.id)})`).catch(() => {})
    await waitFor(async () => {
      const current = await newCtx.url()
      if (current.startsWith(live.returnTo)) {
        const currentAuthTime = await newCtx.evalJs('(async () => { await window.trialReady; return window.trial.authTime() })()')
        return currentAuthTime > priorAuthTime
      }
      if (current.includes('/realms/') && await newCtx.evalJs('Boolean(document.getElementById("authenticateWebAuthnButton"))')) {
        await newCtx.evalJs('document.getElementById("authenticateWebAuthnButton").click()').catch(() => {})
      }
      return false
    }, 'yeniden doğrulama dönüşü')

    // Uygulama onayı -> Keycloak delete_credential onay ekranı -> dönüşte doğrulama.
    newCtx.evalJs(`window.trial.auth.completePasskeyRemoval({confirm: async ({credentialId}) => credentialId === ${JSON.stringify(oldEntry.id)}})`).catch(() => {})
    await waitFor(
      async () => (await newCtx.url()).includes('/login-actions/required-action') &&
        await newCtx.evalJs('Boolean(document.querySelector("#kc-accept, form button[type=submit], form input[type=submit]"))'),
      'Keycloak geçiş anahtarı silme onayı',
    )
    await newCtx.evalJs('document.querySelector("#kc-accept, form button[type=submit], form input[type=submit]").click()')
    await waitAppReady(newCtx)

    assert.equal(await newCtx.evalJs('window.trial.auth.completePasskeyRemoval()'), 'removed')
    const afterList = await newCtx.evalJs('window.trial.auth.listPasskeys()')
    assert.deepEqual(afterList.map(item => ({id: item.id, label: item.label})), [{id: newEntry.id, label: 'Yeni Telefon'}])
  } finally {
    await newCtx.close()
  }

  // Başka temiz bir tarayıcı bağlamında yeni geçiş anahtarı tekrar sorunsuz çalışır.
  const verifyCtx = await live.openDeviceContext('Yeni Telefon')
  try {
    await verifyCtx.call('WebAuthn.addCredential', {authenticatorId: verifyCtx.authenticatorId, credential: live.newCredential})
    await verifyCtx.call('Page.navigate', {url: live.returnTo})
    await waitAppReady(verifyCtx)
    verifyCtx.evalJs('window.trial.auth.login()').catch(() => {})
    await waitFor(async () => {
      const current = await verifyCtx.url()
      if (current.startsWith(live.returnTo)) {
        return await verifyCtx.evalJs('(async () => Boolean(window.trialReady && (await window.trialReady)?.authenticated))()')
      }
      if (current.includes('/realms/') && await verifyCtx.evalJs('Boolean(document.getElementById("authenticateWebAuthnButton"))')) {
        await verifyCtx.evalJs('document.getElementById("authenticateWebAuthnButton").click()').catch(() => {})
      }
      return false
    }, 'yeni geçiş anahtarıyla ikinci temiz giriş')
    assert.equal(await verifyCtx.evalJs('window.trial.auth.state.authenticated'), true)
  } finally {
    await verifyCtx.close()
  }
})

test('ID-P298-CANLI-B gerçek Keycloak 26.8.2 ve gerçek Chromium: kaldırılan eski geçiş anahtarıyla giriş yapılamaz', {skip: liveSkip, timeout: 60000}, async () => {
  assert.ok(live.oldCredential, 'önceki adımdan kaldırılan geçiş anahtarı bulunmalı')
  const oldCtx = await live.openDeviceContext('Eski Telefon')
  try {
    await oldCtx.call('WebAuthn.addCredential', {authenticatorId: oldCtx.authenticatorId, credential: live.oldCredential})
    await oldCtx.call('Page.navigate', {url: live.returnTo})
    await waitAppReady(oldCtx)
    oldCtx.evalJs('window.trial.auth.login()').catch(() => {})

    // Keycloak silinen anahtarı reddeder, yetki kodu vermez ve giriş sayfasında hata mesajı gösterir.
    await waitFor(async () => {
      const current = await oldCtx.url()
      if (!current.includes('/realms/')) return false
      const rejected = await oldCtx.evalJs(`(() => {
        const text = document.body?.innerText ?? '';
        if (/bağlı hesap bulamadık|bilinmeyen|unknown|not found|geçersiz/i.test(text)) return true;
        return location.pathname.includes('/login-actions/authenticate') &&
          Boolean(document.querySelector('#input-error, .pf-v5-c-alert, .kc-feedback-text, .at-m-error'));
      })()`)
      if (rejected) return true
      if (await oldCtx.evalJs('Boolean(document.getElementById("authenticateWebAuthnButton"))')) {
        await oldCtx.evalJs('document.getElementById("authenticateWebAuthnButton").click()').catch(() => {})
      }
      return false
    }, 'kaldırılan geçiş anahtarının reddedilmesi')

    assert.ok(!(await oldCtx.url()).includes('code='))
    await oldCtx.call('Page.navigate', {url: live.returnTo})
    await waitAppReady(oldCtx)
    assert.equal(await oldCtx.evalJs('window.trial.auth.state.authenticated'), false)
    assert.equal(await oldCtx.evalJs('window.trial.auth.identity'), null)
  } finally {
    await oldCtx.close()
  }
})
