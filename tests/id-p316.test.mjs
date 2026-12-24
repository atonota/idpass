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

// ID-P316 (IP-P21): sdk/vue/example is copied into a clean project outside the repository
// and installs only the packed @atonota/idpass tarball.
//
// Two offline clean-project tests always run in CI with local stand-in adapters so they verify
// packaging, dependency resolution, page transition to a new page, and closed-component disposal.
// Offline adapter runs are never counted as live Keycloak or browser acceptance.
//
// Two live tests (IDPASS_P316_CANLI=1) build sdk/vue/example with real Vue, keycloak-js, jose and
// esbuild and run it in a real Chromium against a real throwaway Keycloak container.

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const EXAMPLE = fileURLToPath(new URL('../sdk/vue/example', import.meta.url))
const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const EXAMPLE_FILES = ['package.json', 'index.html', 'build.mjs', 'src/main.mjs', 'src/app.mjs']

const run = (command, args, options = {}) =>
  execFileSync(command, args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options})
const wait = ms => new Promise(done => setTimeout(done, ms))

function copyExample(destination) {
  assert.equal(existsSync(EXAMPLE), true, 'sdk/vue/example dizini yok')
  for (const rel of EXAMPLE_FILES) {
    assert.equal(existsSync(join(EXAMPLE, rel)), true, `sdk/vue/example/${rel} eksik`)
  }
  cpSync(EXAMPLE, destination, {
    recursive: true,
    filter: source => !source.endsWith('/node_modules') && !source.endsWith('/dist'),
  })
}

const b64 = bytes => Buffer.from(bytes).toString('base64url')
const json64 = value => b64(new TextEncoder().encode(JSON.stringify(value)))
const RS256 = {name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'}

// Stands in for jose in offline runs; checks real RS256 WebCrypto signatures.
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
  get size() { return this.#items.size }
}

function createTab(redirectUri) {
  const tab = {
    session: new MemoryStorage(),
    local: new MemoryStorage(),
    location: {href: redirectUri, assigned: null, assign(url) { this.assigned = url }},
    history: {state: null, replaceState(_state, _title, url) { tab.location.href = new URL(url, tab.location.href).href }},
  }
  return tab
}

async function createOfflineProvider({issuer, clientId}) {
  const pair = await crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
  const {n, e} = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const jwk = {kid: 'p316-k1', kty: 'RSA', alg: 'RS256', use: 'sig', n, e}
  let gate = null
  let paused = 0
  return {
    holdCerts() {
      let releaseFn
      const waitGate = new Promise(resolve => { releaseFn = resolve })
      gate = waitGate
      return {
        paused: () => paused,
        release() {
          gate = null
          releaseFn()
        },
      }
    },
    fetch: async url => {
      assert.equal(url, `${issuer}/protocol/openid-connect/certs`)
      if (gate) {
        paused++
        await gate
      }
      return {ok: true, json: async () => ({keys: [jwk]})}
    },
    async sign(subject, claims = {}) {
      const now = Math.floor(Date.now() / 1000)
      const head = json64({alg: 'RS256', typ: 'JWT', kid: 'p316-k1'})
      const body = json64({typ: 'ID', iss: issuer, aud: clientId, azp: clientId, sub: subject, iat: now, exp: now + 300, ...claims})
      const sig = await crypto.subtle.sign(RS256, pair.privateKey, new TextEncoder().encode(`${head}.${body}`))
      return `${head}.${body}.${b64(new Uint8Array(sig))}`
    },
  }
}

function createOfflineKeycloak(tab, provider, {issuer, clientId, subject}) {
  return class StandInKeycloak {
    static instances = []
    authenticated = false
    cleared = 0

    constructor(config) {
      this.config = config
      StandInKeycloak.instances.push(this)
    }

    async init(options) {
      this.initOptions = options
      this.seenHref = tab.location.href
      const url = new URL(tab.location.href)
      const params = new URLSearchParams(url.hash.slice(1))
      const state = params.get('state')
      const saved = state && tab.local.getItem('kc-callback-' + state)
      if (!saved || !params.get('code')) return false
      tab.local.removeItem('kc-callback-' + state)
      const callback = JSON.parse(saved)
      this.idToken = await provider.sign(subject, {nonce: callback.nonce})
      this.token = 'access-token-secret'
      this.tokenParsed = {iss: issuer, sub: subject, azp: clientId}
      this.authenticated = true
      tab.history.replaceState(null, '', url.origin + url.pathname)
      return true
    }

    async createLoginUrl({redirectUri}) {
      const state = randomUUID(), nonce = randomUUID(), verifier = b64(crypto.getRandomValues(new Uint8Array(32)))
      tab.local.setItem('kc-callback-' + state, JSON.stringify({state, nonce, verifier, redirectUri}))
      const url = new URL(`${this.config.url}/realms/${this.config.realm}/protocol/openid-connect/auth`)
      for (const [name, value] of Object.entries({
        client_id: this.config.clientId, redirect_uri: redirectUri, state, response_mode: this.initOptions.responseMode,
        response_type: 'code', scope: 'openid', nonce,
        code_challenge: b64(createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256',
      })) url.searchParams.set(name, value)
      return url.href
    }

    clearToken() {
      this.cleared++
      this.authenticated = false
      this.idToken = this.token = this.tokenParsed = undefined
    }
  }
}

// Minimal reactive Vue 3 VNode runtime for offline component & scope-disposal checks in CI.
function createMiniVue() {
  let currentInstance = null
  let settingUp = 0
  let flushRoot = () => {}

  const isVNode = value => Boolean(value && typeof value === 'object' && value.__vnode === true)
  const makeCell = initial => {
    let current = initial
    return {
      get value() { return current },
      set value(next) {
        if (Object.is(current, next)) return
        current = next
        if (settingUp === 0) flushRoot()
      },
    }
  }

  function h(type, propsOrChildren, children) {
    let props = {}
    let list = []
    if (arguments.length === 2) {
      if (Array.isArray(propsOrChildren)) list = propsOrChildren
      else if (propsOrChildren == null) list = []
      else if (typeof propsOrChildren !== 'object' || isVNode(propsOrChildren)) list = [propsOrChildren]
      else props = propsOrChildren
    } else if (arguments.length >= 3) {
      props = propsOrChildren ?? {}
      list = children == null ? [] : Array.isArray(children) ? children : [children]
    }
    return {__vnode: true, type, props, children: list.flat().filter(item => item !== null && item !== undefined && item !== false)}
  }

  function unmountNode(node) {
    if (!isVNode(node)) return
    if (node.instance) {
      unmountNode(node.instance.subtree)
      node.instance.active = false
      for (const fn of node.instance.disposers.splice(0)) fn()
      return
    }
    for (const child of node.children) unmountNode(child)
  }

  function reconcile(prev, next) {
    if (!isVNode(next)) {
      if (isVNode(prev)) unmountNode(prev)
      return next
    }
    if (typeof next.type === 'object' && typeof next.type.setup === 'function') {
      if (isVNode(prev) && prev.type === next.type && prev.instance?.active) {
        next.instance = prev.instance
        next.instance.subtree = reconcile(next.instance.subtree, next.instance.render())
        return next
      }
      if (isVNode(prev)) unmountNode(prev)
      const instance = {active: true, disposers: [], render: null, subtree: null}
      const parent = currentInstance
      currentInstance = instance
      settingUp++
      try {
        instance.render = next.type.setup()
      } finally {
        settingUp--
        currentInstance = parent
      }
      next.instance = instance
      instance.subtree = reconcile(null, instance.render())
      return next
    }
    if (isVNode(prev) && prev.type !== next.type) unmountNode(prev)
    const prevChildren = isVNode(prev) && prev.type === next.type ? prev.children : []
    const max = Math.max(prevChildren.length, next.children.length)
    const nextChildren = []
    for (let i = 0; i < max; i++) {
      if (i < next.children.length) nextChildren.push(reconcile(prevChildren[i], next.children[i]))
      else unmountNode(prevChildren[i])
    }
    return {...next, children: nextChildren}
  }

  function findById(node, id) {
    if (!isVNode(node)) return null
    if (node.instance) return findById(node.instance.subtree, id)
    if (node.props?.id === id) return node
    for (const child of node.children) {
      const hit = findById(child, id)
      if (hit) return hit
    }
    return null
  }

  function textOf(node) {
    if (node == null || typeof node === 'boolean') return ''
    if (typeof node === 'string' || typeof node === 'number') return String(node)
    if (!isVNode(node)) return ''
    if (node.instance) return textOf(node.instance.subtree)
    return node.children.map(textOf).join('')
  }

  return {
    defineComponent: definition => definition,
    h,
    ref: makeCell,
    shallowRef: makeCell,
    onScopeDispose(fn) {
      if (!currentInstance) throw new Error('Aktif bileşen kapsamı yok')
      currentInstance.disposers.push(fn)
    },
    createApp(RootComponent) {
      let tree = null
      let rendering = false
      let dirty = false
      const flush = () => {
        if (!tree) return
        if (rendering) { dirty = true; return }
        rendering = true
        try {
          do {
            dirty = false
            tree = reconcile(tree, h(RootComponent))
          } while (dirty && tree)
        } finally {
          rendering = false
        }
      }
      return {
        mount() {
          flushRoot = flush
          rendering = true
          try {
            tree = reconcile(null, h(RootComponent))
          } finally {
            rendering = false
          }
          if (dirty) flush()
          return {
            find: selector => findById(tree, selector.replace(/^#/, '')),
            text: selector => selector ? textOf(findById(tree, selector.replace(/^#/, ''))) : textOf(tree),
            click(selector) {
              const target = findById(tree, selector.replace(/^#/, ''))
              assert.ok(target?.props?.onClick, `${selector} düğmesi bulunamadı`)
              return target.props.onClick()
            },
            unmount() {
              unmountNode(tree)
              tree = null
              flushRoot = () => {}
            },
          }
        },
      }
    },
  }
}

// Installs sdk/vue/example into a clean temp folder outside the repo using only npm pack + offline tarballs.
function installOfflineExample(work) {
  const npm = (cwd, ...args) =>
    run('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'], {cwd})
  const project = join(work, 'clean-vue-example')
  copyExample(project)
  const manifest = JSON.parse(readFileSync(join(project, 'package.json'), 'utf8'))
  assert.equal(manifest.type, 'module')
  assert.equal(typeof manifest.scripts?.build, 'string')
  for (const dep of ['@atonota/idpass', 'vue', 'keycloak-js', 'jose']) {
    assert.ok(manifest.dependencies?.[dep], `sdk/vue/example/package.json içinde ${dep} bağımlılığı yok`)
  }
  assert.ok(manifest.devDependencies?.esbuild, 'sdk/vue/example/package.json içinde esbuild bağımlılığı yok')

  const [idpassPack] = JSON.parse(npm(ROOT, 'pack', '--pack-destination', work, '--json'))
  assert.ok(idpassPack.files.some(item => item.path === 'sdk/vue/login.mjs'), 'Dağıtılan pakette sdk/vue/login.mjs yok')

  const stubs = join(work, 'stubs')
  const localTarballs = {}
  for (const [name, version] of [
    ['vue', manifest.dependencies.vue],
    ['keycloak-js', manifest.dependencies['keycloak-js']],
    ['jose', manifest.dependencies.jose],
    ['esbuild', manifest.devDependencies.esbuild],
  ]) {
    const dir = join(stubs, name)
    mkdirSync(dir, {recursive: true})
    writeFileSync(join(dir, 'package.json'), JSON.stringify({name, version, type: 'module', main: 'index.mjs'}))
    writeFileSync(join(dir, 'index.mjs'), 'export default {}\n')
    const [packed] = JSON.parse(npm(dir, 'pack', '--pack-destination', stubs, '--json'))
    localTarballs[name] = `file:${join(stubs, packed.filename)}`
  }

  writeFileSync(join(project, 'package.json'), JSON.stringify({
    ...manifest,
    dependencies: {
      '@atonota/idpass': `file:${join(work, idpassPack.filename)}`,
      vue: localTarballs.vue,
      'keycloak-js': localTarballs['keycloak-js'],
      jose: localTarballs.jose,
    },
    devDependencies: {esbuild: localTarballs.esbuild},
  }, null, 2))
  npm(project, 'install', '--strict-peer-deps')
  return import(pathToFileURL(join(project, 'src/app.mjs')).href)
}

test('ID-P316-A: temiz projeye kurulan sdk/vue/example sayfa değişiminde yeni sayfada geçerli oturumu gösterir', async t => {
  const work = mkdtempSync(join(tmpdir(), 'idpass-p316-offline-a-'))
  t.after(() => rmSync(work, {recursive: true, force: true}))
  const {createExampleApp} = await installOfflineExample(work)
  const appConfig = {
    url: 'http://localhost:8080',
    realm: 'p316-deneme',
    clientId: 'p316-vue',
    redirectUri: 'http://localhost:5173/',
  }
  const issuer = `${appConfig.url}/realms/${appConfig.realm}`
  const provider = await createOfflineProvider({issuer, clientId: appConfig.clientId})

  for (const subject of ['ayse-deneme-id', 'berk-deneme-id']) {
    const tab = createTab(appConfig.redirectUri)
    const Keycloak = createOfflineKeycloak(tab, provider, {issuer, clientId: appConfig.clientId, subject})

    // First page: visitor is a guest and starts sign-in.
    const firstVue = createMiniVue()
    const firstExample = createExampleApp({
      Vue: firstVue, Keycloak, jose: offlineJose, app: appConfig,
      fetch: provider.fetch, cooldownMs: 0, storage: tab.session, location: tab.location, history: tab.history,
    })
    const firstScreen = firstExample.app.mount()
    await firstExample.login.start()
    assert.equal(firstScreen.find('#profil')?.props['data-status'], 'guest')
    assert.ok(firstScreen.find('#giris'))
    assert.equal(firstScreen.find('#kisi'), null)

    await firstScreen.click('#giris')
    const authUrl = new URL(tab.location.assigned)
    assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256')
    assert.equal(authUrl.searchParams.get('redirect_uri'), appConfig.redirectUri)
    // Leaving the page disposes the first page's Vue tree.
    firstScreen.unmount()
    assert.equal(firstExample.metrics.listeners(), 0)

    // New page load after Keycloak redirects back to the registered redirectUri.
    tab.location.href = `${appConfig.redirectUri}#state=${authUrl.searchParams.get('state')}&session_state=s1&code=c1`
    const secondVue = createMiniVue()
    const secondExample = createExampleApp({
      Vue: secondVue, Keycloak, jose: offlineJose, app: appConfig,
      fetch: provider.fetch, cooldownMs: 0, storage: tab.session, location: tab.location, history: tab.history,
    })
    const secondScreen = secondExample.app.mount()
    assert.equal(secondExample.metrics.renders[0], 'loading')
    await secondExample.login.start()

    assert.equal(secondScreen.find('#profil')?.props['data-status'], 'authenticated')
    assert.equal(secondScreen.text('#kisi'), subject)
    assert.equal(tab.location.href, appConfig.redirectUri, 'dönüş parçası adres çubuğundan temizlendi')
    assert.equal(tab.session.size, 0)
    const adapter = Keycloak.instances.at(-1)
    assert.equal(secondScreen.text().includes(adapter.idToken), false)
    assert.equal(secondScreen.text().includes(adapter.token), false)

    // In-app view switch closes and reopens Profile cleanly, and expiry clears the session.
    secondScreen.click('#kapat')
    assert.equal(secondExample.metrics.listeners(), 0)
    assert.ok(secondScreen.find('#kapali'))
    secondScreen.click('#ac')
    assert.equal(secondExample.metrics.listeners(), 1)
    assert.equal(secondScreen.text('#kisi'), subject)

    adapter.onTokenExpired()
    assert.equal(secondScreen.find('#profil')?.props['data-status'], 'guest')
    assert.equal(secondScreen.find('#kisi'), null)
    secondScreen.unmount()
  }
})

test('ID-P316-B: kapatılan örnek bileşen geciken veya eski yanıtı ekrana yazmaz ve yabancı dönüşü reddeder', async t => {
  const work = mkdtempSync(join(tmpdir(), 'idpass-p316-offline-b-'))
  t.after(() => rmSync(work, {recursive: true, force: true}))
  const {createExampleApp} = await installOfflineExample(work)
  const appConfig = {
    url: 'http://localhost:8080',
    realm: 'p316-deneme',
    clientId: 'p316-vue',
    redirectUri: 'http://localhost:5173/',
  }
  const issuer = `${appConfig.url}/realms/${appConfig.realm}`
  const subject = 'ayse-deneme-id'
  const provider = await createOfflineProvider({issuer, clientId: appConfig.clientId})
  const tab = createTab(appConfig.redirectUri)
  const Keycloak = createOfflineKeycloak(tab, provider, {issuer, clientId: appConfig.clientId, subject})

  // Start sign-in on page 1 and leave for Keycloak.
  const firstExample = createExampleApp({
    Vue: createMiniVue(), Keycloak, jose: offlineJose, app: appConfig,
    fetch: provider.fetch, cooldownMs: 0, storage: tab.session, location: tab.location, history: tab.history,
  })
  const firstScreen = firstExample.app.mount()
  await firstExample.login.start()
  await firstScreen.click('#giris')
  const state = new URL(tab.location.assigned).searchParams.get('state')
  firstScreen.unmount()

  // New page arrives while JWKS key fetch is held in flight.
  const held = provider.holdCerts()
  tab.location.href = `${appConfig.redirectUri}#state=${state}&session_state=s1&code=c1`
  const secondExample = createExampleApp({
    Vue: createMiniVue(), Keycloak, jose: offlineJose, app: appConfig,
    fetch: provider.fetch, cooldownMs: 0, storage: tab.session, location: tab.location, history: tab.history,
  })
  const secondScreen = secondExample.app.mount()
  await until(() => held.paused() === 1, 'anahtar doğrulaması beklemede')
  assert.equal(secondScreen.find('#profil')?.props['data-status'], 'loading')
  assert.equal(secondExample.metrics.listeners(), 1)

  // Close the component before the response resolves.
  secondScreen.click('#kapat')
  assert.equal(secondExample.metrics.listeners(), 0)
  assert.ok(secondScreen.find('#kapali'))
  const rendersAtClose = secondExample.metrics.renders.length

  held.release()
  await secondExample.login.start()
  assert.equal(secondExample.metrics.status(), 'authenticated')
  assert.equal(secondExample.metrics.listeners(), 0, 'kapanan bileşen dinleyici tutmaz')
  assert.equal(secondExample.metrics.renders.length, rendersAtClose, 'kapanan bileşen yeniden çizilmez')
  assert.equal(secondScreen.find('#profil'), null)
  assert.equal(secondScreen.find('#kisi'), null)
  assert.equal(secondScreen.text().includes(subject), false, 'kapanan bileşen eski sonucu ekrana yazmaz')

  // Reopening mounts a fresh component that displays the current valid session.
  secondScreen.click('#ac')
  assert.equal(secondScreen.find('#profil')?.props['data-status'], 'authenticated')
  assert.equal(secondScreen.text('#kisi'), subject)
  secondScreen.unmount()

  // A stale/replayed callback on another page change is rejected and scrubbed.
  tab.location.href = `${appConfig.redirectUri}#state=${state}&session_state=s1&code=c1`
  const staleExample = createExampleApp({
    Vue: createMiniVue(), Keycloak, jose: offlineJose, app: appConfig,
    fetch: provider.fetch, cooldownMs: 0, storage: tab.session, location: tab.location, history: tab.history,
  })
  const staleScreen = staleExample.app.mount()
  await staleExample.login.start()
  assert.equal(staleScreen.find('#profil')?.props['data-status'], 'rejected')
  assert.equal(staleScreen.find('#kisi'), null)
  assert.equal(tab.location.href, appConfig.redirectUri)
  staleScreen.unmount()
})

// --- Live Keycloak + real Chromium trial (IDPASS_P316_CANLI=1) ---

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

const live = process.env.IDPASS_P316_CANLI === '1'
const chrome = live ? findChrome() : null
const dockerReady = live && spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0
const skip = !live ? 'IDPASS_P316_CANLI=1 verilmedi. Gerçek Keycloak ve tarayıcı denemesi yapılmadı.'
  : !dockerReady ? 'Docker çalışmıyor. Gerçek Keycloak denemesi yapılmadı.'
    : !chrome ? 'Chromium bulunamadı. Gerçek tarayıcı denemesi yapılmadı.' : false

async function until(check, what, tries = 600) {
  let last
  for (let i = 0; i < tries; i++) {
    try {
      const value = await check()
      if (value) return value
    } catch (error) { last = error }
    await wait(100)
  }
  throw new Error(`Beklenen durum gelmedi: ${what}${last ? ` (${last.message})` : ''}`)
}

// Copies sdk/vue/example into a clean project, installs the packed @atonota/idpass tarball, and runs npm run build.
function cleanProject(work, keycloak, realm, clientId) {
  const project = join(work, 'vue-app')
  copyExample(project)
  const [pack] = JSON.parse(run('npm', ['pack', '--json', '--pack-destination', work], {cwd: ROOT}))
  const files = pack.files.map(file => file.path)
  run('npm', ['install', '--include=dev', '--no-audit', '--no-fund', '--ignore-scripts', '--save-exact', join(work, pack.filename)],
    {cwd: project, timeout: 300000})
  const installed = JSON.parse(readFileSync(join(project, 'node_modules/@atonota/idpass/package.json'), 'utf8'))
  const examplePkg = JSON.parse(readFileSync(join(project, 'package.json'), 'utf8'))
  if (!files.includes('sdk/vue/login.mjs')) return {version: installed.version, files, dependencies: examplePkg.dependencies}
  run('npm', ['run', 'build'], {
    cwd: project,
    env: {...process.env, IDPASS_URL: keycloak, IDPASS_REALM: realm, IDPASS_CLIENT: clientId},
  })
  return {
    out: join(project, 'dist'),
    version: installed.version,
    files,
    dependencies: {...examplePkg.dependencies, ...examplePkg.devDependencies},
  }
}

// Serves the built sample on a loopback port. Every path that is not the bundle gets the page.
function serve(dir) {
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://localhost').pathname
    const asset = path === '/app.js'
    res.writeHead(200, {'content-type': asset ? 'text/javascript' : 'text/html; charset=utf-8', 'cache-control': 'no-store'})
    res.end(readFileSync(join(dir, asset ? 'app.js' : 'index.html')))
  })
  return new Promise(done => server.listen(0, '127.0.0.1', () => done(server)))
}

// A real Chromium driven over the DevTools protocol. No extra package is needed.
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
  const events = new Set()
  socket.onmessage = ({data}) => {
    const message = JSON.parse(data)
    if (!message.id) {
      for (const listener of events) listener(message)
      return
    }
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
        async hold(urlPattern) {
          const held = []
          events.add(message => {
            if (message.sessionId === sessionId && message.method === 'Fetch.requestPaused') held.push(message.params.requestId)
          })
          await call('Fetch.enable', {patterns: [{urlPattern}]})
          return {
            held: () => held.length,
            async release() {
              for (const requestId of held.splice(0)) await call('Fetch.continueRequest', {requestId})
              await call('Fetch.disable')
            },
          }
        },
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

async function ensureLiveTrial() {
  if (trial) return trial
  const work = mkdtempSync(join(tmpdir(), 'idpass-p316-'))
  const dockerCfg = join(work, 'docker-cfg')
  mkdirSync(dockerCfg, {recursive: true, mode: 0o700})
  writeFileSync(join(dockerCfg, 'config.json'), '{}')
  const tag = randomBytes(4).toString('hex')
  const container = `idpass-p316-kc-${tag}`
  const adminPassword = randomBytes(18).toString('base64url')
  trial = {work, dockerCfg, container, steps: []}
  run('docker', ['run', '-d', '--rm', '--name', container, '-p', '127.0.0.1::8080',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=deneme-yonetici', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD', IMAGE, 'start-dev'],
  {env: {...process.env, DOCKER_CONFIG: dockerCfg, KC_BOOTSTRAP_ADMIN_PASSWORD: adminPassword}})
  const port = run('docker', ['port', container, '8080/tcp'], {env: {...process.env, DOCKER_CONFIG: dockerCfg}})
    .trim().split('\n')[0].split(':').pop()
  const keycloak = `http://localhost:${port}`
  trial.keycloak = keycloak
  await until(async () => (await fetch(`${keycloak}/realms/master`)).ok, 'Keycloak', 1800)
  const token = await (await fetch(`${keycloak}/realms/master/protocol/openid-connect/token`, {method: 'POST',
    body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'deneme-yonetici', password: adminPassword})})).json()
  const api = async (path, method = 'GET', body) => {
    const response = await fetch(`${keycloak}/admin/realms${path}`, {method,
      headers: {authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
    if (!response.ok) throw new Error(`Keycloak ${method} ${path}: ${response.status}`)
    return response
  }
  trial.api = api
  trial.realm = `p316-${tag}`
  trial.clientId = 'p316-vue'
  await api('', 'POST', {realm: trial.realm, enabled: true, sslRequired: 'external'})

  const project = cleanProject(work, keycloak, trial.realm, trial.clientId)
  trial.project = project
  if (!project.out) return trial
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
  console.log(`ID-P316 ortam: ${JSON.stringify(trial.versions)}`)
  return trial
}

test.after(async () => {
  if (!trial) return
  await trial.browser?.close().catch(() => {})
  trial.server?.close()
  spawnSync('docker', ['rm', '-f', trial.container], {
    env: {...process.env, ...(trial.dockerCfg ? {DOCKER_CONFIG: trial.dockerCfg} : {})},
    stdio: 'ignore',
  })
  rmSync(trial.work, {recursive: true, force: true})
})

const SCREEN = `({status: document.querySelector('#profil')?.dataset.status ?? null,
  person: document.querySelector('#kisi')?.textContent ?? null, button: !!document.querySelector('#giris'),
  closed: !!document.querySelector('#kapali'), text: document.body.innerText, renders: [...window.p316.renders],
  listeners: window.p316.listeners(), login: window.p316.status(), href: location.href})`

async function profileScreen(tab) {
  await until(() => tab.evaluate(`!!window.p316 && !!document.querySelector('#profil') &&
    !['idle', 'loading'].includes(document.querySelector('#profil').dataset.status)`), 'profil ekranı')
  return tab.evaluate(SCREEN)
}

async function typePassword(tab, name) {
  await tab.click('#giris')
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.keycloak)}) &&
    document.readyState === 'complete' && !!document.querySelector('#username')`), 'Keycloak giriş formu')
  await tab.evaluate(`(() => {
    document.querySelector('#username').value = ${JSON.stringify(name)}
    document.querySelector('#password').value = ${JSON.stringify(trial.people[name].password)}
    document.querySelector('#kc-form-login').requestSubmit()
  })()`)
  await until(() => tab.evaluate(`location.href.startsWith(${JSON.stringify(trial.app)}) && !!window.p316`), 'uygulamaya dönüş')
}

test('id-p316.test.mjs#bir: Vue örneği gerçek Keycloak girişinden sonra yeni sayfada geçerli oturumu gösterir', {skip}, async () => {
  await ensureLiveTrial()
  assert.ok(trial.project.files.includes('sdk/vue/login.mjs'), 'Dağıtılan pakette sdk/vue/login.mjs yok')
  for (const name of ['ayse', 'berk']) {
    const tab = await trial.browser.tab()
    try {
      await tab.go(trial.app)
      const before = await profileScreen(tab)
      assert.equal(before.status, 'guest')
      assert.equal(before.button, true)

      await typePassword(tab, name)
      const back = await profileScreen(tab)
      assert.equal(back.status, 'authenticated', `${name}: giriş tamamlandı`)
      assert.equal(back.person, trial.people[name].id, `${name}: kendi Keycloak kimliği görünür`)
      assert.equal(back.renders[0], 'loading', 'yeni sayfa önce bekleme durumunu gösterir')
      assert.equal(back.listeners, 1)
      assert.equal(back.href, trial.app)
      trial.steps.push({name, before: before.status, afterSignIn: back.status, person: back.person})
    } finally {
      await tab.close()
    }
  }
  assert.notEqual(trial.people.ayse.id, trial.people.berk.id)
  console.log(`ID-P316 bir: ${JSON.stringify(trial.steps)}`)
})

test('id-p316.test.mjs#iki: doğrulama sürerken kapatılan profil bileşeni sonucu ekrana yazmaz', {skip}, async () => {
  await ensureLiveTrial()
  assert.ok(trial.project.files.includes('sdk/vue/login.mjs'), 'Dağıtılan pakette sdk/vue/login.mjs yok')
  const tab = await trial.browser.tab()
  try {
    await tab.go(trial.app)
    await profileScreen(tab)
    const keys = await tab.hold('*/protocol/openid-connect/certs*')
    await typePassword(tab, 'ayse')
    await until(() => keys.held() > 0, 'anahtar isteği')
    const waiting = await tab.evaluate(SCREEN)
    assert.equal(waiting.status, 'loading')
    assert.equal(waiting.listeners, 1)

    await tab.click('#kapat')
    await until(() => tab.evaluate(`!!document.querySelector('#kapali')`), 'profil kapandı')
    const closedRenders = (await tab.evaluate(SCREEN)).renders.length
    await keys.release()
    await until(() => tab.evaluate(`!['idle', 'loading'].includes(window.p316.status())`), 'giriş sonucu')
    assert.equal(await tab.evaluate(`window.p316.status()`), 'authenticated')
    await wait(500)

    const closed = await tab.evaluate(SCREEN)
    assert.equal(closed.listeners, 0, 'kapanan bileşenin dinleyicisi kalmadı')
    assert.equal(closed.closed, true)
    assert.equal(closed.status, null)
    assert.equal(closed.person, null)
    assert.equal(closed.text.includes(trial.people.ayse.id), false, 'kapanan bileşen sonucu ekrana yazmadı')
    assert.equal(closed.renders.length, closedRenders, 'kapanan bileşen yeniden çizilmedi')

    await tab.click('#ac')
    const reopened = await profileScreen(tab)
    assert.equal(reopened.status, 'authenticated')
    assert.equal(reopened.person, trial.people.ayse.id)
    assert.equal(reopened.listeners, 1)
    console.log(`ID-P316 iki: ${JSON.stringify({waiting: waiting.status, closed: closed.closed, afterResult: closed.login,
      listenersWhileClosed: closed.listeners, reopened: reopened.status})}`)
  } finally {
    await tab.close()
  }
})
