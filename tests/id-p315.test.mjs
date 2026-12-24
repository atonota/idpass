import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawn, spawnSync} from 'node:child_process'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:http'
import {homedir, tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath, pathToFileURL} from 'node:url'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'

// ID-P315 (IP-P20): the packed @atonota/idpass is installed into a clean copy of sdk/react/example.
// Offline tests run sdk/react/example against the packed @atonota/idpass tarball in every CI run.
// Live tests bundle sdk/react/example and open it in a real Chromium against a real local Keycloak.
// Every realm, person and password is made for this single run. No production service or real customer data is used.
//
// IDPASS_P315_CANLI=1     runs the live Keycloak + Chromium trial. Without it the two live tests are skipped, never passed.
// IDPASS_KEYCLOAK_IMAGE   optional Keycloak image, for example the one built from this repository
// IDPASS_CHROME           optional Chromium path

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const EXAMPLE_DIR = join(ROOT, 'sdk/react/example')
const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const SHORT_TOKEN_SECONDS = 15

const run = (command, args, options = {}) =>
  execFileSync(command, args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options})
const wait = ms => new Promise(done => setTimeout(done, ms))

// Minimal React reconciler for component tests of sdk/react/example/src/app.mjs without DOM dependencies.
function createTestReact() {
  const instance = {
    states: [],
    effects: [],
    cleanups: new Map(),
    prevDeps: new Map(),
    hookIndex: 0,
    root: null,
    tree: null,
    render() {
      this.hookIndex = 0
      const activeHooks = new Set()
      this.tree = renderNode(this.root, activeHooks)
      // Run effects after render; clean up hooks that unmounted when switching screens.
      for (const [key, cleanup] of [...this.cleanups.entries()]) {
        if (!activeHooks.has(key)) {
          this.cleanups.delete(key)
          this.prevDeps.delete(key)
          cleanup?.()
        }
      }
      const pending = this.effects.splice(0)
      for (const {key, effect, deps} of pending) {
        const prev = this.prevDeps.get(key)
        const changed = !prev || !deps || deps.length !== prev.length || deps.some((d, i) => !Object.is(d, prev[i]))
        if (changed) {
          this.cleanups.get(key)?.()
          this.prevDeps.set(key, deps)
          const cleanup = effect()
          if (typeof cleanup === 'function') this.cleanups.set(key, cleanup)
          else this.cleanups.delete(key)
        }
      }
      return this.tree
    },
    unmount() {
      for (const cleanup of this.cleanups.values()) cleanup?.()
      this.cleanups.clear()
      this.prevDeps.clear()
      this.tree = null
    },
  }

  let currentPath = 'root'

  function renderNode(node, activeHooks, path = '0') {
    if (node == null || typeof node === 'boolean') return null
    if (typeof node === 'string' || typeof node === 'number') return String(node)
    if (Array.isArray(node)) return node.map((child, idx) => renderNode(child, activeHooks, `${path}.${idx}`)).filter(Boolean)
    if (typeof node.type === 'function') {
      const prevPath = currentPath
      currentPath = `${path}:${node.type.name || 'fn'}`
      const localStart = instance.hookIndex
      const rendered = node.type(node.props)
      const localEnd = instance.hookIndex
      for (let i = localStart; i < localEnd; i++) activeHooks.add(`${currentPath}#${i - localStart}`)
      currentPath = prevPath
      return renderNode(rendered, activeHooks, `${path}>`)
    }
    const children = node.children.flatMap((child, idx) => {
      const r = renderNode(child, activeHooks, `${path}.${idx}`)
      return Array.isArray(r) ? r : r != null ? [r] : []
    })
    return {type: node.type, props: node.props, children}
  }

  const slotMap = new Map()
  let localCounter = 0
  let activeComponentPath = ''

  const React = {
    createElement(type, props, ...children) {
      return {type, props: {...(props || {}), children: children.length <= 1 ? children[0] : children}, children}
    },
    useState(initial) {
      const key = `${currentPath}#state#${localCounter++}`
      if (!slotMap.has(key)) slotMap.set(key, typeof initial === 'function' ? initial() : initial)
      const set = next => {
        const prev = slotMap.get(key)
        const value = typeof next === 'function' ? next(prev) : next
        slotMap.set(key, value)
        if (!Object.is(prev, value)) fullRender()
      }
      return [slotMap.get(key), set]
    },
    useEffect(effect, deps) {
      const key = `${currentPath}#effect#${localCounter++}`
      instance.effects.push({key, effect, deps})
    },
  }

  function walk(node, activeComponents, path = '0') {
    if (node == null || typeof node === 'boolean') return null
    if (typeof node === 'string' || typeof node === 'number') return String(node)
    if (Array.isArray(node)) return node.flatMap((c, i) => { const r = walk(c, activeComponents, `${path}.${i}`); return r == null ? [] : [r] })
    if (typeof node.type === 'function') {
      const compPath = `${path}:${node.type.name || 'fn'}`
      activeComponents.add(compPath)
      const prevComp = activeComponentPath
      const prevCounter = localCounter
      const prevPath = currentPath
      activeComponentPath = compPath
      currentPath = compPath
      localCounter = 0
      const out = node.type(node.props)
      currentPath = prevPath
      localCounter = prevCounter
      activeComponentPath = prevComp
      return walk(out, activeComponents, `${compPath}>`)
    }
    const children = node.children.flatMap((c, i) => {
      const r = walk(c, activeComponents, `${path}.${i}`)
      return Array.isArray(r) ? r : r == null ? [] : [r]
    })
    return {type: node.type, props: node.props, children}
  }

  function fullRender() {
    const activeComponents = new Set()
    instance.effects.length = 0
    instance.tree = walk(instance.root, activeComponents)
    for (const key of [...slotMap.keys()]) {
      const comp = key.split('#')[0]
      if (!activeComponents.has(comp)) slotMap.delete(key)
    }
    for (const [key, cleanup] of [...instance.cleanups.entries()]) {
      const comp = key.split('#')[0]
      if (!activeComponents.has(comp)) {
        instance.cleanups.delete(key)
        instance.prevDeps.delete(key)
        cleanup?.()
      }
    }
    for (const [key] of [...instance.prevDeps.entries()]) {
      const comp = key.split('#')[0]
      if (!activeComponents.has(comp)) instance.prevDeps.delete(key)
    }
    const pending = instance.effects.splice(0)
    for (const {key, effect, deps} of pending) {
      const prev = instance.prevDeps.get(key)
      const changed = !prev || !deps || deps.length !== prev.length || deps.some((d, i) => !Object.is(d, prev[i]))
      if (changed) {
        instance.cleanups.get(key)?.()
        instance.prevDeps.set(key, deps)
        const cleanup = effect()
        if (typeof cleanup === 'function') instance.cleanups.set(key, cleanup)
        else instance.cleanups.delete(key)
      }
    }
    return instance.tree
  }

  return {
    React,
    mount(element) {
      instance.root = element
      fullRender()
      return {
        get tree() { return instance.tree },
        findById: id => findElement(instance.tree, el => el.props?.id === id),
        textOf: id => textContent(findElement(instance.tree, el => el.props?.id === id)),
        click(id) {
          const target = findElement(instance.tree, el => el.props?.id === id)
          assert.ok(target, `#${id} bulunamadı`)
          return target.props.onClick()
        },
        unmount() {
          for (const cleanup of instance.cleanups.values()) cleanup?.()
          instance.cleanups.clear()
          instance.prevDeps.clear()
          slotMap.clear()
          instance.tree = null
        },
      }
    },
  }
}

function findElement(node, match) {
  if (!node || typeof node !== 'object') return null
  if (Array.isArray(node)) {
    for (const item of node) {
      const found = findElement(item, match)
      if (found) return found
    }
    return null
  }
  if (match(node)) return node
  return findElement(node.children, match)
}

function textContent(node) {
  if (node == null) return null
  if (typeof node === 'string') return node
  if (Array.isArray(node)) return node.map(textContent).join('')
  return textContent(node.children)
}

// Offline WebCrypto JOSE + PKCE stand-ins used only for the offline example package tests.
const b64 = bytes => Buffer.from(bytes).toString('base64url')
const jsonB64 = value => b64(new TextEncoder().encode(JSON.stringify(value)))
const RS256 = {name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'}

const offlineJose = {
  createLocalJWKSet(jwks) {
    return async header => {
      const found = jwks.keys.filter(key => key.kid === header.kid)
      if (found.length !== 1) throw Object.assign(new Error('no key'), {code: 'ERR_JWKS_NO_MATCHING_KEY'})
      return crypto.subtle.importKey('jwk', {kty: 'RSA', n: found[0].n, e: found[0].e}, RS256, false, ['verify'])
    }
  },
  async jwtVerify(token, getKey, {issuer: iss, audience, algorithms}) {
    const [h, p, s] = token.split('.')
    const header = JSON.parse(Buffer.from(h, 'base64url'))
    if (!algorithms.includes(header.alg)) throw new Error('alg')
    const key = await getKey(header, {payload: p, signature: s})
    const ok = await crypto.subtle.verify(RS256, key, Buffer.from(s, 'base64url'), new TextEncoder().encode(`${h}.${p}`))
    if (!ok) throw new Error('signature')
    const payload = JSON.parse(Buffer.from(p, 'base64url'))
    if (payload.iss !== iss || ![payload.aud].flat().includes(audience)) throw new Error('claims')
    return {payload, protectedHeader: header}
  },
}

class MemoryStorage {
  #items = new Map()
  getItem(key) { return this.#items.has(key) ? this.#items.get(key) : null }
  setItem(key, value) { this.#items.set(key, String(value)) }
  removeItem(key) { this.#items.delete(key) }
}

async function createOfflineProvider(issuer, clientId, now) {
  const pair = await crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
  const {n, e} = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const jwk = {kid: 'p315-k1', kty: 'RSA', alg: 'RS256', use: 'sig', n, e}
  return {
    fetch: async url => {
      assert.equal(url, `${issuer}/protocol/openid-connect/certs`)
      return {ok: true, json: async () => ({keys: [jwk]})}
    },
    async sign(claims, ttlSeconds = 300) {
      const issued = Math.floor(now() / 1000)
      const head = jsonB64({alg: 'RS256', typ: 'JWT', kid: 'p315-k1'})
      const body = jsonB64({typ: 'ID', iss: issuer, aud: clientId, azp: clientId, iat: issued, exp: issued + ttlSeconds, ...claims})
      const sig = await crypto.subtle.sign(RS256, pair.privateKey, new TextEncoder().encode(`${head}.${body}`))
      return `${head}.${body}.${b64(new Uint8Array(sig))}`
    },
  }
}

function createOfflineKeycloak(tab, provider, issuer, clientId, subject, ttlSeconds, now, accessTtlSeconds = ttlSeconds) {
  return class OfflineKeycloak {
    static instances = []
    authenticated = false
    cleared = 0

    constructor(config) {
      this.config = config
      OfflineKeycloak.instances.push(this)
    }

    async init(options) {
      this.initOptions = options
      const url = new URL(tab.location.href)
      const params = new URLSearchParams(url.hash.slice(1))
      const state = params.get('state')
      const saved = state && tab.local.getItem('kc-callback-' + state)
      if (!saved || !params.get('code')) return false
      tab.local.removeItem('kc-callback-' + state)
      const callback = JSON.parse(saved)
      const exp = Math.floor(now() / 1000) + accessTtlSeconds
      this.idToken = await provider.sign({sub: subject, nonce: callback.nonce}, ttlSeconds)
      this.token = 'trial-access'
      this.tokenParsed = {iss: issuer, sub: subject, azp: clientId, exp}
      this.authenticated = true
      tab.history.replaceState(null, '', url.origin + url.pathname)
      return true
    }

    async createLoginUrl({redirectUri}) {
      const state = randomUUID()
      const nonce = randomUUID()
      const verifier = b64(crypto.getRandomValues(new Uint8Array(32)))
      tab.local.setItem('kc-callback-' + state, JSON.stringify({state, nonce, verifier, redirectUri}))
      const url = new URL(`${this.config.url}/realms/${this.config.realm}/protocol/openid-connect/auth`)
      for (const [k, v] of Object.entries({
        client_id: this.config.clientId, redirect_uri: redirectUri, state, response_mode: this.initOptions.responseMode,
        response_type: 'code', scope: 'openid', nonce,
        code_challenge: b64(createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256',
      })) url.searchParams.set(k, v)
      return url.href
    }

    clearToken() {
      this.cleared++
      this.authenticated = false
      this.idToken = this.token = this.tokenParsed = undefined
    }
  }
}

// Installs the packed @atonota/idpass tarball into an isolated copy of sdk/react/example without network access.
function installExampleOffline() {
  assert.ok(existsSync(join(EXAMPLE_DIR, 'package.json')), 'sdk/react/example/package.json eksik')
  assert.ok(existsSync(join(EXAMPLE_DIR, 'build.mjs')), 'sdk/react/example/build.mjs eksik')
  assert.ok(existsSync(join(EXAMPLE_DIR, 'index.html')), 'sdk/react/example/index.html eksik')
  assert.ok(existsSync(join(EXAMPLE_DIR, 'src/app.mjs')), 'sdk/react/example/src/app.mjs eksik')
  assert.ok(existsSync(join(EXAMPLE_DIR, 'src/main.mjs')), 'sdk/react/example/src/main.mjs eksik')

  const work = mkdtempSync(join(tmpdir(), 'idpass-p315-offline-'))
  const npmOffline = (cwd, ...args) =>
    run('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'], {cwd})

  const [pack] = JSON.parse(npmOffline(ROOT, 'pack', '--pack-destination', work, '--json'))
  assert.ok(pack.files.some(f => f.path === 'sdk/react/login.mjs'), 'Dağıtılan pakette sdk/react/login.mjs yok')
  assert.equal(pack.files.some(f => f.path.startsWith('sdk/react/example/')), false, 'Örnek dosyaları ana pakete sızmamalı')

  const peerDir = join(work, 'peer')
  mkdirSync(peerDir)
  writeFileSync(join(peerDir, 'package.json'), JSON.stringify({name: 'keycloak-js', version: '26.2.5'}))
  const [peerPack] = JSON.parse(npmOffline(peerDir, 'pack', '--pack-destination', work, '--json'))

  const project = join(work, 'example')
  cpSync(EXAMPLE_DIR, project, {
    recursive: true,
    filter: src => !src.endsWith('node_modules') && !src.endsWith('dist'),
  })
  const examplePkg = JSON.parse(readFileSync(join(project, 'package.json'), 'utf8'))
  assert.equal(examplePkg.dependencies?.['@atonota/idpass'], '0.1.0', 'Örnek proje @atonota/idpass paketini istemeli')
  assert.ok(examplePkg.dependencies?.react, 'Örnek proje react bağımlılığını tanımlamalı')
  assert.ok(examplePkg.dependencies?.['react-dom'], 'Örnek proje react-dom bağımlılığını tanımlamalı')
  assert.ok(examplePkg.dependencies?.['keycloak-js'], 'Örnek proje keycloak-js bağımlılığını tanımlamalı')
  assert.ok(examplePkg.dependencies?.jose, 'Örnek proje jose bağımlılığını tanımlamalı')

  writeFileSync(join(project, 'package.json'), JSON.stringify({
    name: examplePkg.name,
    private: true,
    type: 'module',
    dependencies: {
      '@atonota/idpass': `file:../${pack.filename}`,
      'keycloak-js': `file:../${peerPack.filename}`,
    },
  }))
  npmOffline(project, 'install', '--strict-peer-deps')
  return {work, project}
}

let offlineEnv = null
test.after(() => {
  if (offlineEnv) rmSync(offlineEnv.work, {recursive: true, force: true})
})

async function loadInstalledExample() {
  offlineEnv ??= installExampleOffline()
  return import(pathToFileURL(join(offlineEnv.project, 'src/app.mjs')).href)
}

test('ID-P315-A: temiz projeye kurulan sdk/react/example ekrandan ayrılıp dönünce doğru profili gösterir', async () => {
  const {ExampleApp, createExampleLogin} = await loadInstalledExample()
  const appConfig = {
    url: 'http://localhost:8080',
    realm: 'p315-deneme',
    clientId: 'p315-react-ornek',
    redirectUri: 'http://localhost:4173/',
  }
  const issuer = `${appConfig.url}/realms/${appConfig.realm}`
  let clock = 1_700_000_000_000
  const now = () => clock
  const provider = await createOfflineProvider(issuer, appConfig.clientId, now)

  const subjects = {ayse: `ayse-${randomUUID()}`, berk: `berk-${randomUUID()}`}
  for (const [name, subject] of Object.entries(subjects)) {
    const tab = {
      session: new MemoryStorage(),
      local: new MemoryStorage(),
      location: {href: appConfig.redirectUri, assigned: null, assign(url) { this.assigned = url }},
      history: {state: null, replaceState(_s, _t, url) { tab.location.href = new URL(url, tab.location.href).href }},
    }
    const Keycloak = createOfflineKeycloak(tab, provider, issuer, appConfig.clientId, subject, 300, now)

    // 1. Guest opens the profile screen and initiates sign-in.
    const firstLogin = createExampleLogin({
      app: appConfig, Keycloak, jose: offlineJose,
      storage: tab.session, location: tab.location, history: tab.history, now, fetch: provider.fetch,
    })
    const firstRenderer = createTestReact()
    const firstApp = firstRenderer.mount(firstRenderer.React.createElement(ExampleApp, {React: firstRenderer.React, login: firstLogin}))
    await firstLogin.start()
    assert.equal(firstApp.findById('profil').props['data-status'], 'guest')
    assert.ok(firstApp.findById('giris'))
    await firstApp.click('giris')
    firstApp.unmount()
    const authUrl = new URL(tab.location.assigned)
    assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256')

    // 2. Browser returns from Keycloak with authorization code.
    tab.location.href = `${appConfig.redirectUri}#state=${authUrl.searchParams.get('state')}&session_state=s1&code=c1`
    let mounts = 0
    const login = createExampleLogin({
      app: appConfig, Keycloak, jose: offlineJose,
      storage: tab.session, location: tab.location, history: tab.history, now, fetch: provider.fetch,
    })
    const renderer = createTestReact()
    const view = renderer.mount(renderer.React.createElement(ExampleApp, {
      React: renderer.React, login, onProfileMount: () => { mounts++ },
    }))
    await login.start()

    assert.equal(view.findById('profil').props['data-status'], 'authenticated', `${name}: giriş tamamlanmalı`)
    assert.equal(view.textOf('kisi'), subject, `${name}: kendi profil kimliği görünmeli`)
    assert.equal(tab.location.href, appConfig.redirectUri)
    assert.equal(mounts, 1)
    assert.equal(login.listenerCount, 1)

    // 3. Person leaves the profile screen for Settings, then returns to Profile.
    view.click('ekran-ayarlar')
    assert.equal(view.findById('profil'), null, 'profil ekranı kapanmalı')
    assert.ok(view.findById('ayarlar'), 'ayarlar ekranı açılmalı')
    assert.equal(login.listenerCount, 0, 'kapanan profil bileşeninin dinleyicisi kalkmalı')

    view.click('ekran-profil')
    assert.equal(mounts, 2, 'profil ekranı yeniden açılmalı')
    assert.equal(login.listenerCount, 1)
    assert.equal(view.findById('profil').props['data-status'], 'authenticated')
    assert.equal(view.textOf('kisi'), subject, `${name}: ekrana dönünce yine kendi profili görünmeli`)
    view.unmount()
  }
})

test('ID-P315-B: sdk/react/example süresi geçen oturumu ekrana dönünce ve yenilemede tekrar göstermez', async t => {
  t.mock.timers.enable({apis: ['setTimeout']})
  const {ExampleApp, createExampleLogin} = await loadInstalledExample()
  const appConfig = {
    url: 'http://localhost:8080',
    realm: 'p315-deneme',
    clientId: 'p315-react-ornek',
    redirectUri: 'http://localhost:4173/',
  }
  const issuer = `${appConfig.url}/realms/${appConfig.realm}`

  // Both expiry paths while away on Settings: (1) clock passes token exp before timer fires, (2) onTokenExpired callback fires.
  for (const mode of ['clock', 'callback', 'active']) {
    let clock = 1_700_000_000_000
    const now = () => clock
    const provider = await createOfflineProvider(issuer, appConfig.clientId, now)
    const subject = `ayse-${mode}-${randomUUID()}`
    const tab = {
      session: new MemoryStorage(),
      local: new MemoryStorage(),
      location: {href: appConfig.redirectUri, assigned: null, assign(url) { this.assigned = url }},
      history: {state: null, replaceState(_s, _t, url) { tab.location.href = new URL(url, tab.location.href).href }},
    }
    const Keycloak = createOfflineKeycloak(tab, provider, issuer, appConfig.clientId, subject, SHORT_TOKEN_SECONDS, now,
      mode === 'active' ? 300 : SHORT_TOKEN_SECONDS)

    const initialLogin = createExampleLogin({
      app: appConfig, Keycloak, jose: offlineJose,
      storage: tab.session, location: tab.location, history: tab.history, now, fetch: provider.fetch,
    })
    await initialLogin.signIn()
    const authUrl = new URL(tab.location.assigned)

    tab.location.href = `${appConfig.redirectUri}#state=${authUrl.searchParams.get('state')}&code=c1`
    const login = createExampleLogin({
      app: appConfig, Keycloak, jose: offlineJose,
      storage: tab.session, location: tab.location, history: tab.history, now, fetch: provider.fetch,
    })
    const renderer = createTestReact()
    const view = renderer.mount(renderer.React.createElement(ExampleApp, {React: renderer.React, login}))
    await login.start()
    assert.equal(view.findById('profil').props['data-status'], 'authenticated')
    assert.equal(view.textOf('kisi'), subject)

    if (mode === 'active') {
      // The ID token expires first. There is no access-token callback or navigation.
      clock += SHORT_TOKEN_SECONDS * 1000 - 1
      t.mock.timers.tick(SHORT_TOKEN_SECONDS * 1000 - 1)
      assert.equal(view.textOf('kisi'), subject)
      clock += 1
      t.mock.timers.tick(1)
      assert.equal(view.findById('profil').props['data-status'], 'guest')
      assert.equal(view.findById('kisi'), null)
      assert.ok(view.findById('giris'))
      assert.equal(Keycloak.instances.at(-1).cleared, 1)
      view.unmount()
      continue
    }

    // Leave Profile for Settings while session expires.
    view.click('ekran-ayarlar')
    assert.ok(view.findById('ayarlar'))
    assert.equal(login.listenerCount, 0)

    clock += (SHORT_TOKEN_SECONDS + 3) * 1000
    t.mock.timers.tick((SHORT_TOKEN_SECONDS + 3) * 1000)
    assert.equal(Keycloak.instances.at(-1).cleared, 0, 'son dinleyici ayrılınca zamanlayıcı iptal edilmeli')
    if (mode === 'callback') Keycloak.instances.at(-1).onTokenExpired()

    // Return to Profile: expired session must never be shown again.
    view.click('ekran-profil')
    assert.equal(view.findById('profil').props['data-status'], 'guest', `${mode}: süresi geçen oturum kapalı olmalı`)
    assert.equal(view.findById('kisi'), null, `${mode}: eski profil tekrar gösterilmemeli`)
    assert.ok(view.findById('giris'), `${mode}: yeniden giriş düğmesi görünmeli`)
    assert.equal(Keycloak.instances.at(-1).authenticated, false)
    view.unmount()

    // Full page reload also stays guest.
    const reloadLogin = createExampleLogin({
      app: appConfig, Keycloak, jose: offlineJose,
      storage: tab.session, location: tab.location, history: tab.history, now, fetch: provider.fetch,
    })
    const reloadRenderer = createTestReact()
    const reloadView = reloadRenderer.mount(reloadRenderer.React.createElement(ExampleApp, {
      React: reloadRenderer.React, login: reloadLogin,
    }))
    await reloadLogin.start()
    assert.equal(reloadView.findById('profil').props['data-status'], 'guest')
    assert.equal(reloadView.findById('kisi'), null)
    reloadView.unmount()
  }
})

// --- Live Keycloak + real Chromium trial on a clean copy of sdk/react/example ---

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

const live = process.env.IDPASS_P315_CANLI === '1'
const chrome = live ? findChrome() : null
const dockerReady = live &&
  spawnSync('docker', ['version', '--format', '{{.Server.Version}}'], {stdio: 'ignore', timeout: 20000}).status === 0
const skip = !live ? 'IDPASS_P315_CANLI=1 verilmedi. Gerçek Keycloak ve tarayıcı denemesi yapılmadı.'
  : !dockerReady ? 'Docker çalışmıyor. Gerçek Keycloak denemesi yapılmadı.'
    : !chrome ? 'Chromium bulunamadı. Gerçek tarayıcı denemesi yapılmadı.' : false

async function until(check, what, tries = 600) {
  let last
  for (let i = 0; i < tries; i++) {
    try {
      const value = await check()
      if (value) return value
    } catch (error) {
      if (error?.fatal) throw error
      last = error
    }
    await wait(100)
  }
  throw new Error(`Beklenen durum gelmedi: ${what}${last ? ` (${last.message})` : ''}`)
}

// Copies sdk/react/example to a clean temp directory, installs the packed @atonota/idpass tarball, and runs npm run build.
function cleanProject(work, keycloak, realm, clientId) {
  const project = join(work, 'react-example')
  cpSync(EXAMPLE_DIR, project, {
    recursive: true,
    filter: src => !src.endsWith('node_modules') && !src.endsWith('dist'),
  })
  const [pack] = JSON.parse(run('npm', ['pack', '--json', '--pack-destination', work], {cwd: ROOT}))
  const files = pack.files.map(file => file.path)
  run('npm', ['install', '--no-audit', '--no-fund', '--ignore-scripts', '--save-exact', join(work, pack.filename)],
    {cwd: project, timeout: 300000})
  const installed = JSON.parse(readFileSync(join(project, 'node_modules/@atonota/idpass/package.json'), 'utf8'))
  if (!files.includes('sdk/react/login.mjs')) return {version: installed.version, files}
  run('npm', ['run', 'build'], {
    cwd: project,
    env: {...process.env, IDPASS_URL: keycloak, IDPASS_REALM: realm, IDPASS_CLIENT: clientId},
  })
  const examplePkg = JSON.parse(readFileSync(join(project, 'package.json'), 'utf8'))
  return {
    out: join(project, 'dist'),
    version: installed.version,
    files,
    dependencies: {...examplePkg.dependencies, ...examplePkg.devDependencies},
  }
}

function serve(dir) {
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://localhost').pathname
    const asset = path === '/app.js'
    res.writeHead(200, {'content-type': asset ? 'text/javascript' : 'text/html; charset=utf-8', 'cache-control': 'no-store'})
    res.end(readFileSync(join(dir, asset ? 'app.js' : 'index.html')))
  })
  return new Promise(done => server.listen(0, '127.0.0.1', () => done(server)))
}

async function launchChrome(work) {
  const profile = join(work, 'chrome')
  mkdirSync(profile)
  const proc = spawn(chrome, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', 'about:blank'], {stdio: 'ignore'})
  const portFile = join(profile, 'DevToolsActivePort')
  await until(() => existsSync(portFile), 'Chromium')
  const [port, path] = readFileSync(portFile, 'utf8').trim().split('\n')
  const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`)
  await new Promise((done, fail) => { socket.onopen = done; socket.onerror = fail })
  let next = 0
  const waiting = new Map()
  socket.onmessage = ({data}) => {
    const message = JSON.parse(data)
    if (!message.id) return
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

test.describe('ID-P315 canlı Keycloak ve Chromium denemesi', () => {
test.before(async () => {
  if (skip) return
  const work = mkdtempSync(join(tmpdir(), 'idpass-p315-'))
  const tag = randomBytes(4).toString('hex')
  const container = `idpass-p315-kc-${tag}`
  const adminPassword = randomBytes(18).toString('base64url')
  trial = {work, container, steps: []}
  run('docker', ['run', '-d', '--name', container, '-p', '127.0.0.1::8080',
    '--tmpfs', '/tmp:rw,exec,nosuid,size=1024m,mode=1777',
    '-e', 'JAVA_OPTS_APPEND=-Xms256m -Xmx512m',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=deneme-yonetici', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
    '--entrypoint', 'sh', IMAGE, '-c', 'cp -a /opt/keycloak /tmp/keycloak && exec /tmp/keycloak/bin/kc.sh start-dev'],
  {env: {...process.env, KC_BOOTSTRAP_ADMIN_PASSWORD: adminPassword}})
  const port = run('docker', ['port', container, '8080/tcp']).trim().split('\n')[0].split(':').pop()
  const keycloak = `http://localhost:${port}`
  trial.keycloak = keycloak
  let polls = 0
  await until(async () => {
    if (++polls % 20 === 0) {
      const state = run('docker', ['inspect', '-f', '{{.State.Running}}', container]).trim()
      if (state !== 'true') {
        const logs = spawnSync('docker', ['logs', '--tail', '40', container], {encoding: 'utf8'})
        throw Object.assign(new Error(`Keycloak kabı kapandı: ${(logs.stdout || '') + (logs.stderr || '')}`), {fatal: true})
      }
    }
    return (await fetch(`${keycloak}/realms/master`)).ok
  }, 'Keycloak', 1200)
  const token = await (await fetch(`${keycloak}/realms/master/protocol/openid-connect/token`, {method: 'POST',
    body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'deneme-yonetici', password: adminPassword})})).json()
  const api = async (path, method = 'GET', body) => {
    const response = await fetch(`${keycloak}/admin/realms${path}`, {method,
      headers: {authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
    if (!response.ok) throw new Error(`Keycloak ${method} ${path}: ${response.status}`)
    return response
  }
  trial.api = api
  trial.realm = `p315-${tag}`
  trial.clientId = 'p315-react'
  await api('', 'POST', {realm: trial.realm, enabled: true, sslRequired: 'external'})

  const project = cleanProject(work, keycloak, trial.realm, trial.clientId)
  trial.project = project
  if (!project.out) return
  const server = await serve(project.out)
  trial.server = server
  trial.app = `http://localhost:${server.address().port}/`
  await api(`/${trial.realm}/clients`, 'POST', {clientId: trial.clientId, protocol: 'openid-connect', publicClient: true,
    standardFlowEnabled: true, directAccessGrantsEnabled: false, implicitFlowEnabled: false,
    redirectUris: [trial.app], webOrigins: ['+'], attributes: {'pkce.code.challenge.method': 'S256'}})
  const [client] = await (await api(`/${trial.realm}/clients?clientId=${trial.clientId}`)).json()
  trial.client = client

  trial.people = {}
  for (const name of ['ayse', 'berk']) {
    const password = randomBytes(18).toString('base64url')
    const created = await api(`/${trial.realm}/users`, 'POST', {username: name, email: `${name}@deneme.test`, emailVerified: true,
      firstName: name, lastName: 'Deneme', enabled: true, credentials: [{type: 'password', value: password, temporary: false}]})
    trial.people[name] = {password, id: created.headers.get('location').split('/').pop()}
  }
  trial.browser = await launchChrome(work)
  trial.versions = {
    idpass: project.version, keycloak: IMAGE, node: process.version,
    chromium: run(chrome, ['--version']).trim(), dependencies: project.dependencies,
  }
  console.log(`ID-P315 ortam: ${JSON.stringify(trial.versions)}`)
})

test.after(async () => {
  if (!trial) return
  await trial.browser?.close().catch(() => {})
  trial.server?.closeAllConnections?.()
  trial.server?.close()
  spawnSync('docker', ['rm', '-f', trial.container], {stdio: 'ignore'})
  rmSync(trial.work, {recursive: true, force: true})
})

async function profileScreen(tab) {
  await until(() => tab.evaluate(`!!document.querySelector('#profil') &&
    !['idle', 'loading'].includes(document.querySelector('#profil').dataset.status)`), 'profil ekranı')
  return tab.evaluate(`({status: document.querySelector('#profil').dataset.status,
    person: document.querySelector('#kisi')?.textContent ?? null, button: !!document.querySelector('#giris'),
    mounts: window.p315.mounts, href: location.href})`)
}

async function signIn(tab, name) {
  await tab.click('#giris')
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.keycloak)}) &&
    document.readyState === 'complete' && !!document.querySelector('#username')`), 'Keycloak giriş formu')
  await tab.evaluate(`(() => {
    document.querySelector('#username').value = ${JSON.stringify(name)}
    document.querySelector('#password').value = ${JSON.stringify(trial.people[name].password)}
    document.querySelector('#kc-form-login').requestSubmit()
  })()`)
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.app)})`), 'uygulamaya dönüş')
  return profileScreen(tab)
}

async function leaveAndReturn(tab, pause = 0) {
  await tab.click('#ekran-ayarlar')
  await until(() => tab.evaluate(`!!document.querySelector('#ayarlar') && !document.querySelector('#profil')`), 'ayarlar ekranı')
  if (pause) await wait(pause)
  await tab.click('#ekran-profil')
  return profileScreen(tab)
}

async function setTokenLifespan(seconds) {
  const attributes = {...trial.client.attributes, 'access.token.lifespan': String(seconds)}
  await trial.api(`/${trial.realm}/clients/${trial.client.id}`, 'PUT', {...trial.client, attributes})
}

test('id-p315.test.mjs#bir: sdk/react/example gerçek Keycloak girişinden sonra ekrana dönünce doğru profili gösterir', {skip}, async () => {
  assert.ok(trial.project.files.includes('sdk/react/login.mjs'), 'Dağıtılan pakette sdk/react/login.mjs yok')
  await setTokenLifespan(300)
  for (const name of ['ayse', 'berk']) {
    const tab = await trial.browser.tab()
    try {
      await tab.go(trial.app)
      const before = await profileScreen(tab)
      assert.equal(before.status, 'guest')
      assert.equal(before.button, true)

      const back = await signIn(tab, name)
      assert.equal(back.status, 'authenticated', `${name}: giriş tamamlandı`)
      assert.equal(back.person, trial.people[name].id, `${name}: kendi Keycloak kimliği görünür`)
      assert.equal(back.href, trial.app)

      const returned = await leaveAndReturn(tab)
      assert.equal(returned.mounts, back.mounts + 1, 'profil ekranı yeniden açıldı')
      assert.equal(returned.status, 'authenticated')
      assert.equal(returned.person, trial.people[name].id, `${name}: ekrana dönünce yine kendi profili görünür`)
      trial.steps.push({name, before: before.status, afterSignIn: back.person, afterReturn: returned.person})
    } finally {
      await tab.close()
    }
  }
  assert.notEqual(trial.people.ayse.id, trial.people.berk.id)
  console.log(`ID-P315 bir: ${JSON.stringify(trial.steps)}`)
})

test('id-p315.test.mjs#iki: sdk/react/example süresi geçen oturumu ekrana dönünce ve sayfa yenilenince yeniden göstermez', {skip}, async () => {
  assert.ok(trial.project.files.includes('sdk/react/login.mjs'), 'Dağıtılan pakette sdk/react/login.mjs yok')
  await setTokenLifespan(SHORT_TOKEN_SECONDS)
  const tab = await trial.browser.tab()
  try {
    await tab.go(trial.app)
    await profileScreen(tab)
    const back = await signIn(tab, 'ayse')
    assert.equal(back.status, 'authenticated')
    assert.equal(back.person, trial.people.ayse.id)

    const returned = await leaveAndReturn(tab, (SHORT_TOKEN_SECONDS + 3) * 1000)
    assert.equal(returned.status, 'guest', 'süresi geçen oturum ekrana dönünce kapalı')
    assert.equal(returned.person, null, 'eski profil gösterilmez')
    assert.equal(returned.button, true)

    await tab.go(trial.app)
    const reloaded = await profileScreen(tab)
    assert.equal(reloaded.status, 'guest')
    assert.equal(reloaded.person, null)
    console.log(`ID-P315 iki: ${JSON.stringify({afterSignIn: back.status, afterReturn: returned.status, afterReload: reloaded.status})}`)
  } finally {
    await tab.close()
    await setTokenLifespan(300)
  }
})
})
