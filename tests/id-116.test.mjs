import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, MessageLimit} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'
const clientId = realm.clients[0].clientId

// Shared browser storage stand-in. Each test builds its own, so the two examples stay isolated.
class MemoryStorage {
  removeItem(key) { this.#items.delete(key) }
  #items = new Map()
  getItem(key) { return this.#items.has(key) ? this.#items.get(key) : null }
  setItem(key, value) { this.#items.set(key, String(value)) }
  keys() { return [...this.#items.keys()] }
  values() { return [...this.#items.values()] }
}

// Local Keycloak 26 forgot-credentials stand-in with a local mailbox. Nothing leaves the test.
class LocalKeycloak {
  mailbox = []
  #users = new Map([['kayitli@example.test', 'user-1']])
  #forms = new Set()
  #seq = 0

  openForgotCredentials(href) {
    const url = new URL(href)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/forgot-credentials`)
    assert.equal(url.searchParams.get('client_id'), clientId)
    assert.equal(url.searchParams.get('redirect_uri'), returnTo)
    const form = 'reset-' + (++this.#seq)
    this.#forms.add(form)
    return {page: 'login-reset-password.ftl', form}
  }

  submit(form, email) {
    assert.ok(this.#forms.delete(form), 'reset form must be open')
    const subject = this.#users.get(email.trim().toLowerCase())
    if (subject) {
      const link = `${origin}/realms/${realm.realm}/login-actions/action-token?key=act-${++this.#seq}`
      this.mailbox.push({to: email, link, expiresIn: realm.actionTokenGeneratedByUserLifespan})
    }
    return {page: 'login.ftl', messageKey: 'emailSentMessage'}
  }

  adapter() {
    return {
      authenticated: false,
      async init() { return false },
      async createLoginUrl(options) {
        const url = new URL(`${origin}/realms/${realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('code_challenge_method', 'S256')
        return url.href
      },
    }
  }
}

function workspace() {
  const keycloak = new LocalKeycloak()
  const storage = new MemoryStorage()
  const clock = {time: 1_000_000, now() { return this.time }}
  const open = settings => {
    const browser = {screen: null, visits: 0}
    const navigate = url => { browser.visits++; browser.screen = keycloak.openForgotCredentials(url) }
    const app = new Idpass(keycloak.adapter(), {returnTo, navigate, storage, clock: {now: () => clock.now()}, ...settings})
    const request = async email => {
      browser.screen = null
      const state = await app.resetPassword()
      const reply = browser.screen ? keycloak.submit(browser.screen.form, email) : null
      return {state, reply}
    }
    return {app, browser, request}
  }
  return {keycloak, storage, clock, open}
}

test('ID-116-A izinli ilk deneme: yerel kutuya tek bağlantı ulaşır', async () => {
  const {keycloak, storage, open} = workspace()
  const {browser, request} = open()

  const {state, reply} = await request('kayitli@example.test')

  assert.deepEqual(state, {status: 'guest', authenticated: false})
  assert.equal(browser.visits, 1)
  assert.equal(reply.messageKey, 'emailSentMessage')
  assert.equal(keycloak.mailbox.length, 1)
  assert.match(keycloak.mailbox[0].link, /\/login-actions\/action-token\?key=/)
  assert.equal(keycloak.mailbox[0].to, 'kayitli@example.test')
  for (const value of storage.values()) assert.doesNotMatch(value, /@|act-|token/)
})

test('ID-116-B süre içinde aşırı tekrar: yeni ileti üretilmez ve yanıt aynı kalır', async () => {
  const {keycloak, clock, open} = workspace()
  const first = open()
  const allowed = []
  for (let i = 0; i < MessageLimit.DEFAULT.max; i++) {
    allowed.push(await first.request('kayitli@example.test'))
    clock.time += 1_000
  }
  assert.equal(keycloak.mailbox.length, MessageLimit.DEFAULT.max)

  const blocked = await first.request('kayitli@example.test')
  assert.deepEqual(blocked.state, allowed[0].state)
  assert.equal(blocked.reply, null)
  assert.equal(first.browser.visits, MessageLimit.DEFAULT.max)
  assert.equal(keycloak.mailbox.length, MessageLimit.DEFAULT.max)

  // A reloaded page shares the browser counter and still sends nothing.
  const reloaded = open()
  const again = await reloaded.request('kayitli@example.test')
  assert.deepEqual(again.state, {status: 'guest', authenticated: false})
  assert.equal(reloaded.browser.visits, 0)
  assert.equal(keycloak.mailbox.length, MessageLimit.DEFAULT.max)

  // After the window, one new request is allowed again.
  clock.time += MessageLimit.DEFAULT.windowSeconds * 1000
  await reloaded.request('kayitli@example.test')
  assert.equal(keycloak.mailbox.length, MessageLimit.DEFAULT.max + 1)
})

test('İleti sayacı işlem türüne bağlıdır', () => {
  const storage = new MemoryStorage()
  let time = 0
  const limit = new MessageLimit({max: 1, windowSeconds: 60}, {storage, now: () => time})
  assert.equal(limit.take('resetPassword'), true)
  assert.equal(limit.take('resetPassword'), false)
  assert.equal(limit.take('verifyEmail'), true)
  assert.equal(limit.take('verifyEmail'), false)
  time += 60_000
  assert.equal(limit.take('resetPassword'), true)
  assert.throws(() => limit.take(''), TypeError)
  assert.throws(() => new MessageLimit({max: 0}), TypeError)
  assert.equal(storage.keys().every(key => key.startsWith('idpass.messages.')), true)
})

test('Bozuk veya erişilemeyen depolama sayacı açmaz', () => {
  let time = 0
  const broken = {getItem() { throw new Error('blocked') }, setItem() { throw new Error('blocked') }}
  const limit = new MessageLimit({max: 1, windowSeconds: 60}, {storage: broken, now: () => time})
  assert.equal(limit.take('resetPassword'), true)
  assert.equal(limit.take('resetPassword'), false)

  const storage = new MemoryStorage()
  storage.setItem('idpass.messages.resetPassword', '{bozuk')
  const recovered = new MessageLimit({max: 1, windowSeconds: 60}, {storage, now: () => time})
  assert.equal(recovered.take('resetPassword'), true)
  assert.equal(recovered.take('resetPassword'), false)
})
