// ID-P232 (IP-B20): examples/app-logout runs two apps on the packed package.
// Only app A signs out. App B stays open. A asks for the password again and its old token is refused.
// Keycloak is a local stand-in with real RS256 keys. No request leaves this process.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {cpSync, existsSync, lstatSync, mkdtempSync, readFileSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {after, test} from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const work = mkdtempSync(join(tmpdir(), 'id-p232-app-logout-'))
after(() => rmSync(work, {recursive: true, force: true}))
function npm(cwd, ...args) {
  return execFileSync('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'],
    {cwd, encoding: 'utf8'})
}
const [pack] = JSON.parse(npm(root, 'pack', '--pack-destination', work, '--json'))
const example = join(work, 'app')
cpSync(join(root, 'examples/app-logout'), example, {recursive: true, filter: path => !path.includes('node_modules')})
// keycloak-js is replaced by the trial provider below, so it is not downloaded here.
npm(example, 'install', '--legacy-peer-deps', join(work, pack.filename))
const {mountApp, APPS, KEYCLOAK_URL, REALM} = await import(pathToFileURL(join(example, 'app.mjs')))

const A = 'http://localhost:5173'
const B = 'http://localhost:5174'
const issuer = `${KEYCLOAK_URL}/realms/${REALM}`
const RS256 = {name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'}
const b64 = value => Buffer.from(value).toString('base64url')

// One trial browser with one Keycloak sign-in cookie.
async function trialKeycloak() {
  const keys = await crypto.subtle.generateKey(RS256, false, ['sign', 'verify'])
  let sso = null
  let serial = 0
  const logins = []
  const providerLogouts = []
  const pending = new Set()
  let passwordPrompts = 0

  async function sign(claims) {
    const head = b64(JSON.stringify({alg: 'RS256', typ: 'JWT', kid: 'p232'})) + '.' + b64(JSON.stringify(claims))
    const signature = await crypto.subtle.sign(RS256, keys.privateKey, new TextEncoder().encode(head))
    return head + '.' + b64(new Uint8Array(signature))
  }

  async function issue(adapter) {
    const now = Math.floor(Date.now() / 1000)
    const base = {iss: issuer, sub: sso.subject, sid: sso.id, azp: adapter.clientId, iat: now, exp: now + 300}
    const access = {...base, aud: 'account', typ: 'Bearer', jti: `p232-${++serial}`, email_verified: true}
    const id = {...base, aud: adapter.clientId, typ: 'ID'}
    Object.assign(adapter, {
      authenticated: true, sessionId: sso.id, token: await sign(access), idToken: await sign(id),
      refreshToken: `refresh-${serial}`, tokenParsed: access, idTokenParsed: id,
      refreshTokenParsed: {iss: issuer, sub: sso.subject, sid: sso.id, exp: base.exp},
    })
  }

  // Behaves like keycloak-js 26 for one page. login() leaves the page; the return opens a new page.
  function Keycloak(window) {
    return class TrialKeycloak {
      constructor({url, realm, clientId}) {
        Object.assign(this, {authServerUrl: url, realm, clientId, authenticated: false})
      }
      async init(options = {}) {
        assert.equal(options.redirectUri, window.location.origin + '/')
        const params = new URLSearchParams(window.location.url.hash.slice(1))
        if (params.get('code') && pending.delete(this.clientId)) await issue(this)
        else if (options.onLoad === 'check-sso' && sso) await issue(this)
        return this.authenticated
      }
      async login(options = {}) {
        logins.push({clientId: this.clientId, prompt: options.prompt})
        if (!sso || options.prompt === 'login') {
          passwordPrompts++
          sso = sso ?? {id: 'sso-deneme', subject: 'deneme-uye-232'}
        }
        pending.add(this.clientId)
        // keycloak-js 26 leaves the page here, so the promise never settles.
        return new Promise(() => {})
      }
      async updateToken() {
        if (!this.authenticated || !sso || this.sessionId !== sso.id) throw new Error('invalid_grant')
        await issue(this)
        return true
      }
      async logout(options) {
        providerLogouts.push(options)
        sso = null
      }
      clearToken() {
        for (const field of ['token', 'idToken', 'refreshToken', 'tokenParsed', 'idTokenParsed', 'refreshTokenParsed', 'sessionId']) {
          this[field] = undefined
        }
        this.authenticated = false
      }
    }
  }

  // Keycloak userinfo: the signature must match and the sign-in cookie must still be live.
  async function fetch(url, {headers} = {}) {
    assert.equal(url, issuer + '/protocol/openid-connect/userinfo')
    const token = /^Bearer (.+)$/.exec(headers?.authorization ?? '')?.[1]
    const parts = token?.split('.') ?? []
    const valid = parts.length === 3 && await crypto.subtle.verify(RS256, keys.publicKey,
      Buffer.from(parts[2], 'base64url'), new TextEncoder().encode(parts[0] + '.' + parts[1]))
    const claims = valid ? JSON.parse(Buffer.from(parts[1], 'base64url')) : null
    if (!claims || !sso || claims.sid !== sso.id) return new Response('{}', {status: 401})
    return Response.json({sub: claims.sub})
  }

  return {
    Keycloak, fetch, logins, providerLogouts,
    get passwordPrompts() { return passwordPrompts },
    get ssoActive() { return sso !== null },
  }
}

function element() {
  return Object.assign(new EventTarget(), {hidden: false, textContent: ''})
}

function store() {
  const items = new Map()
  return {
    items,
    getItem: key => items.get(key) ?? null,
    setItem: (key, value) => items.set(key, String(value)),
    removeItem: key => items.delete(key),
  }
}

// One page load of one app. Storage is the tab's sessionStorage and survives the Keycloak round trip.
const opened = []
after(() => { for (const page of opened) page.app.close() })
async function openTab(kc, href, storage) {
  const ids = {status: element(), profile: element(), 'sign-in': element(), 'sign-out': element(), title: element()}
  const location = {
    url: new URL(href),
    get href() { return this.url.href }, get pathname() { return this.url.pathname },
    get origin() { return this.url.origin },
  }
  const window = {
    location,
    history: {state: null, replaceState(state, title, url) { location.url = new URL(url, location.url) }},
    document: {getElementById: id => ids[id]},
  }
  const app = mountApp(kc.Keycloak(window), {window, storage, fetch: kc.fetch, tabs: false})
  opened.push({app})
  await app.ready
  return {...ids, location, app}
}

async function click(button, app) {
  button.dispatchEvent(new Event('click'))
  await app.busy
}

// The sign-in button sends the page to Keycloak. Wait until the trial provider sees it.
async function startLogin(button, kc) {
  const count = kc.logins.length
  button.dispatchEvent(new Event('click'))
  for (let i = 0; i < 200 && kc.logins.length === count; i++) await new Promise(resolve => setImmediate(resolve))
  assert.equal(kc.logins.length, count + 1)
}

// Sign in on a fresh page, then come back from Keycloak with a code.
async function signIn(kc, origin, storage) {
  const first = await openTab(kc, origin + '/', storage)
  if (first.profile.hidden === false) return first
  await startLogin(first['sign-in'], kc)
  return openTab(kc, origin + '/#state=deneme&code=deneme', storage)
}

test('ID-P232 örnek kurulumu gerçek dağıtım paketini kullanır', () => {
  const installed = join(example, 'node_modules/@atonota/idpass')
  assert.equal(lstatSync(installed).isSymbolicLink(), false)
  assert.equal(JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')).version, pack.version)
  const html = readFileSync(join(example, 'index.html'), 'utf8')
  const map = JSON.parse(/<script type="importmap">([\s\S]*?)<\/script>/.exec(html)[1])
  for (const [name, target] of Object.entries(map.imports)) {
    if (name === 'keycloak-js') continue
    assert.ok(existsSync(join(example, target)), name + ' paketten çözülmeli')
  }
  const realm = JSON.parse(readFileSync(join(root, 'keycloak.json'), 'utf8'))
  assert.equal(realm.realm, REALM)
  for (const [origin, {clientId}] of Object.entries(APPS)) {
    const client = realm.clients.find(entry => entry.clientId === clientId)
    assert.deepEqual(client.redirectUris, [origin + '/'], clientId)
  }
})

test('ID-P232-A örnekte yalnız A çıkınca B çalışır ve A yeniden giriş ister', async () => {
  const kc = await trialKeycloak()
  const storageA = store(), storageB = store()

  const a = await signIn(kc, A, storageA)
  assert.equal(a.profile.hidden, false)
  assert.match(a.profile.textContent, /A uygulamasının korunan verisi/)
  assert.equal(a['sign-in'].hidden, true)
  assert.equal(a['sign-out'].hidden, false)
  assert.equal(kc.passwordPrompts, 1)

  // B opens on the shared Keycloak sign-in without a second password.
  const b = await openTab(kc, B + '/', storageB)
  assert.equal(b.profile.hidden, false)
  assert.match(b.profile.textContent, /B uygulamasının korunan verisi/)
  assert.equal(kc.passwordPrompts, 1)

  // Only A signs out.
  await click(a['sign-out'], a.app)
  assert.equal(a.profile.hidden, true)
  assert.equal(a.profile.textContent, '')
  assert.equal(a['sign-in'].hidden, false)
  assert.equal(a['sign-out'].hidden, true)
  assert.match(a.status.textContent, /Bu uygulamadan çıktınız/)
  assert.equal(a.app.adapter.token, undefined)
  assert.deepEqual(kc.providerLogouts, [])
  assert.equal(kc.ssoActive, true)
  assert.equal(JSON.stringify([...storageA.items]).includes('deneme-uye-232'), false)

  // B keeps working and still renews its token at Keycloak.
  const before = b.app.adapter.token
  await b.app.auth.authorize()
  assert.notEqual(b.app.adapter.token, before)
  assert.match(await b.app.readProtected(b.app.adapter.token), /B uygulamasının korunan verisi/)
  assert.equal(b.profile.hidden, false)

  // A reloads while the Keycloak cookie is live. It must not open silently.
  const reloaded = await openTab(kc, A + '/', storageA)
  assert.equal(reloaded.profile.hidden, true)
  assert.equal(reloaded['sign-in'].hidden, false)
  await startLogin(reloaded['sign-in'], kc)
  assert.deepEqual(kc.logins.at(-1), {clientId: 'idpass-local', prompt: 'login'})
  assert.equal(kc.passwordPrompts, 2)
  const back = await openTab(kc, A + '/#state=deneme&code=deneme', storageA)
  assert.equal(back.profile.hidden, false)
  assert.match(back.profile.textContent, /A uygulamasının korunan verisi/)
})

test('ID-P232-B örnekte A eski oturumla veya B belirteciyle korunan veriyi alamaz', async () => {
  const kc = await trialKeycloak()
  const storageA = store(), storageB = store()
  const a = await signIn(kc, A, storageA)
  const b = await openTab(kc, B + '/', storageB)
  const oldA = a.app.adapter.token
  assert.match(await a.app.readProtected(oldA), /A uygulamasının korunan verisi/)

  await click(a['sign-out'], a.app)

  // Keycloak alone still accepts the old token because the shared sign-in is live.
  const userinfo = await kc.fetch(issuer + '/protocol/openid-connect/userinfo', {headers: {authorization: 'Bearer ' + oldA}})
  assert.equal(userinfo.status, 200)
  // The example refuses it, and B's token is not valid for A.
  await assert.rejects(a.app.readProtected(oldA), /Oturum kapatıldı/)
  await assert.rejects(a.app.readProtected(b.app.adapter.token), /Geçersiz erişim belirteci/)
  await assert.rejects(a.app.readProtected(undefined), /Oturum kapatıldı/)
  await assert.rejects(a.app.auth.authorize())

  // A reloaded page before the new sign-in also refuses the old token.
  const reloaded = await openTab(kc, A + '/', storageA)
  await assert.rejects(reloaded.app.readProtected(oldA), /Oturum kapatıldı/)
  // A forged return address does not reopen A without the new password.
  const forged = await openTab(kc, A + '/#state=sahte&code=sahte', storageA)
  assert.equal(forged.profile.hidden, true)
  assert.equal(kc.passwordPrompts, 1)

  // B's own data stays readable.
  assert.match(await b.app.readProtected(b.app.adapter.token), /B uygulamasının korunan verisi/)
})

test('ID-P232 örnek sunucu A ve B sayfalarını verir, dışarıdaki dosyayı vermez', async t => {
  const server = spawn(process.execPath, ['server.mjs'], {cwd: example, env: {...process.env, PORT_A: '0', PORT_B: '0'}})
  t.after(() => server.kill())
  const bases = await new Promise((resolve, reject) => {
    let out = ''
    server.once('error', reject)
    server.stdout.on('data', chunk => {
      out += chunk
      const found = out.match(/http:\/\/\S+/g)
      if (found?.length === 2) resolve(found.map(url => new URL(url).origin))
    })
  })
  assert.equal(new Set(bases).size, 2)
  for (const base of bases) {
    const malformed = await fetch(base + '//[')
    assert.equal(malformed.status, 404)
    await malformed.body?.cancel()
    const page = await fetch(base + '/')
    assert.equal(page.status, 200)
    assert.match(await page.text(), /type="importmap"/)
    const logout = await fetch(base + '/node_modules/@atonota/idpass/logout.mjs')
    assert.equal(logout.status, 200)
    assert.match(logout.headers.get('content-type'), /^text\/javascript/)
    assert.match(await logout.text(), /class SingleAppLogout/)
    for (const path of ['/app.mjs', '/main.mjs']) {
      const response = await fetch(base + path)
      assert.equal(response.status, 200, path)
      await response.body?.cancel()
    }
    for (const path of ['/server.mjs', '/package.json', '/node_modules/%2e%2e/package.json', '/node_modules/other/x.js']) {
      const response = await fetch(base + path)
      assert.equal(response.status, 404, path)
      await response.body?.cancel()
    }
  }
})
