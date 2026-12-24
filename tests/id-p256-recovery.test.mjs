// ID-P256 (IP-B44): examples/recovery moves a person who lost the authenticator phone to a new phone.
// The example runs on the packed package in a clean project. Keycloak 26 and keycloak-js are test
// stand-ins, so this is no live acceptance. Only isolated test data is used.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {createHash, createHmac, randomBytes} from 'node:crypto'
import {cpSync, mkdtempSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {after, test} from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const work = mkdtempSync(join(tmpdir(), 'id-p256-recovery-'))
after(() => rmSync(work, {recursive: true, force: true}))
function npm(cwd, ...args) {
  return execFileSync('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'], {cwd, encoding: 'utf8'})
}
const [pack] = JSON.parse(npm(root, 'pack', '--pack-destination', work, '--json'))
const app = join(work, 'app')
cpSync(join(root, 'examples/recovery'), app, {recursive: true, filter: path => !path.includes('node_modules')})
npm(app, 'install', '--legacy-peer-deps', join(work, pack.filename))
const {mountRecovery, RECOVERY_PATH} = await import(pathToFileURL(join(app, 'page.mjs')))

const url = 'http://localhost:8080'
const realmName = 'idpass-local'
const issuer = `${url}/realms/${realmName}`
const site = 'http://127.0.0.1:5175'
const hash = value => createHash('sha256').update(value).digest('hex')

function totp(secret, time) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(time / 30)))
  const digest = createHmac('sha1', secret).update(counter).digest()
  const offset = digest[digest.length - 1] & 0xf
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

// One isolated Keycloak 26 realm with one test user: sign-in with password and OTP or a recovery
// code, the CONFIGURE_TOTP page and the Account REST credential list. Used codes are deleted.
class TestRealm {
  now = 1_800_000_000
  password = 'deneme-parolasi'
  otp = []
  recovery = []
  tokens = new Set()
  page = null
  #seq = 0

  link(secret, label) {
    const id = `otp-${++this.#seq}`
    this.otp.push({id, secret, label})
    return id
  }

  issueRecoveryCodes() {
    const codes = Array.from({length: 12}, () => randomBytes(6).toString('hex').toUpperCase())
    this.recovery = codes.map(hash)
    return codes
  }

  signIn({password, otp, recoveryCode} = {}) {
    if (password !== this.password) return null
    let ok = typeof otp === 'string' && this.otp.some(cred => totp(cred.secret, this.now) === otp)
    if (!ok && typeof recoveryCode === 'string') {
      const index = this.recovery.indexOf(hash(recoveryCode))
      if (index !== -1) {
        this.recovery.splice(index, 1)
        ok = true
      }
    }
    if (!ok) return null
    const token = `access-${++this.#seq}`
    this.tokens.add(token)
    return token
  }

  // Keycloak keeps the new app only after a valid first code.
  openSetup() {
    const secret = randomBytes(20)
    this.page = {
      secret,
      submit: (code, label) => {
        if (totp(secret, this.now) !== code) return 'error'
        this.link(secret, label)
        this.page = null
        return 'success'
      },
    }
  }

  fetch = async (address, {method = 'GET', headers = {}} = {}) => {
    const target = new URL(address)
    const reply = (status, body) => ({ok: status < 300, status, json: async () => body})
    if (!this.tokens.has(headers.Authorization?.replace(/^Bearer /, ''))) return reply(401)
    const base = `/realms/${realmName}/account/credentials`
    if (method === 'GET' && target.pathname === base) {
      return reply(200, [
        {type: 'password', userCredentialMetadatas: [{credential: {id: 'pw-1', type: 'password'}}]},
        {type: 'otp', userCredentialMetadatas: this.otp.map(({id, label}) => ({credential: {id, type: 'otp', userLabel: label}}))},
      ])
    }
    if (method === 'DELETE' && target.pathname.startsWith(base + '/')) {
      const id = decodeURIComponent(target.pathname.slice(base.length + 1))
      const before = this.otp.length
      this.otp = this.otp.filter(cred => cred.id !== id)
      return reply(before === this.otp.length ? 404 : 204)
    }
    return reply(404)
  }
}

function element(tag = 'div') {
  return Object.assign(new EventTarget(), {
    tagName: tag.toUpperCase(), hidden: false, textContent: '', type: '', children: [], attributes: {},
    setAttribute(name, value) { this.attributes[name] = String(value) },
    removeAttribute(name) { delete this.attributes[name] },
    append(...children) { this.children.push(...children) },
    replaceChildren(...children) { this.children = children },
  })
}

function store() {
  const items = new Map()
  return {getItem: key => items.get(key) ?? null, setItem: (key, value) => items.set(key, String(value)), removeItem: key => items.delete(key)}
}

// One phone with one browser. The storage and the Keycloak session cookie survive page loads.
// `typed` is what the person types on Keycloak's own sign-in page. The page never sees it.
function phone(realm, typed) {
  return {realm, typed, storage: store(), session: null, returned: null, redirects: []}
}

// One page load of examples/recovery on that phone.
async function load(device) {
  const {realm} = device
  const ids = {status: element('p'), 'sign-in': element('button'), devices: element('ul')}
  const window = {
    location: new URL(site + RECOVERY_PATH),
    document: {getElementById: id => ids[id], createElement: tag => element(tag)},
  }
  class Keycloak {
    constructor({url: base, realm: name, clientId}) {
      Object.assign(this, {authServerUrl: base, realm: name, clientId, authenticated: false})
    }
    grant(token) {
      Object.assign(this, {authenticated: true, token})
      this.tokenParsed = {iss: issuer, sub: 'user-p256', azp: this.clientId, exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
    }
    async init() {
      if (device.session && realm.tokens.has(device.session)) this.grant(device.session)
      const back = device.returned
      device.returned = null
      if (back) this.onActionUpdate?.(back, 'CONFIGURE_TOTP')
      return this.authenticated
    }
    // keycloak-js leaves the page here. The next load() is the redirect back.
    async login(options) {
      device.redirects.push(options)
      if (options.action === 'CONFIGURE_TOTP') realm.openSetup()
      else if (!options.action) device.session = realm.signIn(device.typed)
    }
    async updateToken() { if (!realm.tokens.has(this.token)) throw new Error('expired') }
    clearToken() { Object.assign(this, {authenticated: false, token: undefined, tokenParsed: undefined}) }
  }
  const page = mountRecovery(Keycloak, {url, realm: realmName, clientId: 'idpass-local', window, fetch: realm.fetch, storage: device.storage})
  await page.ready
  return {...ids, page}
}

async function click(button) {
  button.dispatchEvent(new Event('click'))
  for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve))
}

const labels = view => view.devices.children.map(item => item.children[0].textContent)

function lostPhone() {
  const realm = new TestRealm()
  const oldSecret = randomBytes(20)
  const oldId = realm.link(oldSecret, 'Eski telefon')
  const codes = realm.issueRecoveryCodes()
  return {realm, oldSecret, oldId, codes}
}

// New phone: recovery code sign-in on Keycloak's page, then the page opens the setup of a new app.
async function signInAndOpenSetup({realm, codes}) {
  const device = phone(realm, {password: realm.password, recoveryCode: codes[0]})
  const first = await load(device)
  assert.equal(first['sign-in'].hidden, false)
  assert.deepEqual(first.devices.children, [])
  await click(first['sign-in'])
  assert.deepEqual(device.redirects.at(-1), {redirectUri: site + RECOVERY_PATH})
  assert.equal(realm.recovery.length, 11, 'Keycloak kullanılan kurtarma kodunu siler')

  const signedIn = await load(device)
  assert.equal(signedIn['sign-in'].hidden, true)
  assert.deepEqual(labels(signedIn), ['Eski telefon'])
  await click(signedIn.devices.children[0].children[1])
  assert.equal(device.redirects.at(-1).action, 'CONFIGURE_TOTP')
  assert.ok(realm.page, 'Keycloak doğrulama uygulaması kurulum sayfasını açar')
  return device
}

test('ID-P256 kurtarma örneği A kurtarma koduyla yeni telefona taşınan kullanıcı yeni uygulamayla giriş yapar', async () => {
  const lost = lostPhone()
  const {realm, oldId} = lost
  const device = await signInAndOpenSetup(lost)
  assert.equal(realm.otp.some(cred => cred.id === oldId), true, 'eski bağ yeni uygulama doğrulanana kadar kalır')

  const newSecret = realm.page.secret
  device.returned = realm.page.submit(totp(newSecret, realm.now), 'Yeni telefon')
  const back = await load(device)
  assert.match(back.status.textContent, /Yeni telefon bağlandı/)
  assert.deepEqual(realm.otp.map(cred => cred.label), ['Yeni telefon'])
  assert.deepEqual(labels(back), ['Yeni telefon'])

  realm.now += 90
  const later = phone(realm, {password: realm.password, otp: totp(newSecret, realm.now)})
  await click((await load(later))['sign-in'])
  const signedIn = await load(later)
  assert.equal(signedIn['sign-in'].hidden, true)
  assert.equal(realm.recovery.length, 11, 'yeni uygulamayla girişte kurtarma kodu harcanmaz')
})

test('ID-P256 kurtarma örneği B iptal eski bağı korur, eski telefon ve tüketilen kod giriş açmaz', async () => {
  const lost = lostPhone()
  const {realm, oldSecret, oldId, codes} = lost

  // The person leaves the setup page without a valid code. Nothing is removed.
  const cancelled = await signInAndOpenSetup(lost)
  cancelled.returned = 'cancelled'
  const kept = await load(cancelled)
  assert.match(kept.status.textContent, /Eski telefon bağlı kaldı/)
  assert.deepEqual(realm.otp.map(cred => cred.id), [oldId])

  // The second try finishes. The old link goes away only now.
  await click(kept.devices.children[0].children[1])
  const newSecret = realm.page.secret
  cancelled.returned = realm.page.submit(totp(newSecret, realm.now), 'Yeni telefon')
  await load(cancelled)
  assert.deepEqual(realm.otp.map(cred => cred.label), ['Yeni telefon'])

  realm.now += 90
  for (const typed of [
    {password: realm.password, otp: totp(oldSecret, realm.now)},
    {password: realm.password, recoveryCode: codes[0]},
    {password: realm.password},
  ]) {
    const other = phone(realm, typed)
    await click((await load(other))['sign-in'])
    assert.equal(other.session, null)
    const again = await load(other)
    assert.equal(again['sign-in'].hidden, false)
    assert.deepEqual(again.devices.children, [])
  }
  assert.equal(realm.recovery.length, 11, 'reddedilen giriş başka kod tüketmez')
})

test('ID-P256 kurtarma örneği sunucusu sayfayı ve paketi verir, dışarıdaki dosyayı vermez', async t => {
  const server = spawn(process.execPath, ['server.mjs'], {cwd: app, env: {...process.env, PORT: '0'}})
  t.after(() => server.kill())
  const base = await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.stdout.once('data', chunk => resolve(new URL(/http:\/\/\S+/.exec(String(chunk))[0]).origin))
  })
  const page = await fetch(base + RECOVERY_PATH)
  assert.equal(page.status, 200)
  assert.match(await page.text(), /type="importmap"/)
  const client = await fetch(base + '/node_modules/@atonota/idpass/headless.mjs')
  assert.equal(client.status, 200)
  await client.body?.cancel()
  for (const path of ['/server.mjs', '/package.json', '/node_modules/%2e%2e/package.json', '/node_modules/other/x.js']) {
    const response = await fetch(base + path)
    assert.equal(response.status, 404, path)
    await response.body?.cancel()
  }
})

test('ID-P256 bağlı uygulama yoksa kullanıcıya hesap ayarlarını gösterir', async () => {
  const {realm, codes} = lostPhone()
  const device = phone(realm, {password: realm.password, recoveryCode: codes[0]})
  await click((await load(device))['sign-in'])
  realm.otp = []
  const view = await load(device)
  assert.deepEqual(labels(view), [])
  assert.match(view.status.textContent, /bağlı doğrulama uygulaması yok/i)
  assert.match(view.status.textContent, /hesap ayarlarından/i)
})
