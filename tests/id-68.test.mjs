import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass, ProtectedPage} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080', realm = 'idpass-local', clientId = 'idpass-local'

function messages(lang) {
  const entries = read(`theme/login/messages/messages_${lang}.properties`).split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)])
  return Object.fromEntries(entries)
}

// Stands in for Keycloak 26 and the keycloak-js adapter. Each test builds its own instance.
// A sign-in flow lives for `loginTimeout` seconds. Every login() opens a new flow with a new state.
// A code is accepted once, and only while its flow is open.
class LocalKeycloak {
  now = 0
  loginTimeout = 1800
  flows = new Map()
  exchanges = []
  #next = 0

  open(options) {
    const state = 'state-' + (++this.#next)
    this.flows.set(state, {state, options, opened: this.now, code: undefined, used: false})
    return state
  }

  // The user posts the sign-in form of a flow. Keycloak answers with a callback address.
  submit(state) {
    const flow = this.flows.get(state)
    if (this.now - flow.opened > this.loginTimeout) {
      return {state, error: 'temporarily_unavailable', error_description: 'authentication_expired'}
    }
    flow.code = 'code-' + state
    return {state, code: flow.code}
  }

  exchange({state, code}) {
    this.exchanges.push(state)
    const flow = this.flows.get(state)
    if (!flow || flow.used || flow.code !== code || this.now - flow.opened > this.loginTimeout) return null
    flow.used = true
    return {iss: authServerUrl + '/realms/' + realm, sub: 'user-68', azp: clientId,
      exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
  }

  // One page load of the application. `callback` is the address the browser arrived with.
  adapter(callback) {
    const server = this
    const client = {
      authServerUrl, realm, clientId, authenticated: false, logins: [], inits: 0,
      async init() {
        client.inits++
        if (!callback) return false
        const data = callback
        callback = undefined
        if (data.error) {
          client.onAuthError?.({error: data.error, error_description: data.error_description})
          throw {error: data.error, error_description: data.error_description}
        }
        const token = server.exchange(data)
        if (!token) {
          client.onAuthError?.()
          throw undefined
        }
        client.authenticated = true
        client.tokenParsed = token
        return true
      },
      async login(options) {
        client.logins.push(server.open(options))
      },
      async updateToken() { return false },
      clearToken() {
        client.authenticated = false
        client.tokenParsed = undefined
      },
    }
    return client
  }
}

test('Süresi geçen sayfa süre hatasını açıklar ve önce yeniden başlatmayı sunar', () => {
  const page = read('theme/login/login-page-expired.ftl')
  const restart = page.indexOf('url.loginRestartFlowUrl'), resume = page.indexOf('url.loginAction')
  assert.ok(restart > 0 && resume > restart, 'the new flow is the first choice')
  assert.match(page, /\$\{msg\("atPageExpiredIntro"\)\}/)
  assert.match(page, /\$\{msg\("atPageExpiredNotSent"\)\}/)
  for (const lang of ['tr', 'en']) {
    const text = messages(lang)
    for (const key of ['pageExpiredTitle', 'atPageExpiredIntro', 'atPageExpiredNotSent', 'atPageExpiredRestart',
      'atPageExpiredContinue', 'loginTimeout', 'expiredCodeMessage']) assert.ok(text[key], `${lang}:${key}`)
  }
  assert.match(messages('tr').atPageExpiredNotSent, /kullanılmadı/)
  assert.match(messages('en').atPageExpiredNotSent, /not used/)
})

test('ID-68-A zaman aşımına uğramış form yeni işlem başlatabilir', async () => {
  const keycloak = new LocalKeycloak()
  const first = new Idpass(keycloak.adapter(), {returnTo})
  await first.start()
  await first.login()
  const [oldState] = keycloak.flows.keys()

  // The user leaves the form open past the login timeout, then sends it.
  keycloak.now += keycloak.loginTimeout + 1
  const client = keycloak.adapter(keycloak.submit(oldState))
  const app = new Idpass(client, {returnTo})
  const seen = []
  app.subscribe(state => seen.push(state.status))
  const state = await app.start()

  assert.deepEqual(state, {status: 'expired', authenticated: false, reason: 'session-expired', relogin: true})
  assert.equal(seen.includes('error'), false, 'a timed-out form is not a service failure')
  await assert.rejects(app.authorize(), {message: 'Yeniden giriş gerekli'})

  const page = new ProtectedPage(app, async () => 'korunan içerik')
  assert.equal(await page.open(), null)
  assert.equal(client.logins.length, 1, 'the protected page starts a new sign-in')
  const newState = client.logins[0]
  assert.notEqual(newState, oldState)
  assert.equal(keycloak.flows.get(newState).options.prompt, 'login')
  assert.equal(keycloak.flows.get(newState).options.redirectUri, returnTo)

  // The new flow finishes on the next page load.
  const done = new Idpass(keycloak.adapter(keycloak.submit(newState)), {returnTo})
  assert.equal((await done.start()).authenticated, true)
  assert.deepEqual(done.identity, {issuer: authServerUrl + '/realms/' + realm, subject: 'user-68'})
})

test('ID-68-B eski form verisinin gönderilmesi önceki isteği yeniden oynatmaz', async () => {
  const keycloak = new LocalKeycloak()
  const opener = new Idpass(keycloak.adapter(), {returnTo})
  await opener.start()
  await opener.login()
  const [oldState] = keycloak.flows.keys()
  const oldCallback = keycloak.submit(oldState)

  // The first page load uses the code. Then the user sends the old data again, for example with Back.
  const used = new Idpass(keycloak.adapter(oldCallback), {returnTo})
  assert.equal((await used.start()).authenticated, true)
  used.close()

  const client = keycloak.adapter({...oldCallback})
  const app = new Idpass(client, {returnTo})
  assert.deepEqual(await app.start(), {status: 'expired', authenticated: false, reason: 'session-expired', relogin: true})
  assert.equal(app.identity, null)
  assert.equal(client.authenticated, false)
  assert.equal(keycloak.flows.get(oldState).used, true)

  // Starting again neither reruns init with the old address nor reuses the old flow.
  assert.equal(await app.start().then(state => state.status), 'expired')
  await app.login()
  assert.equal(client.inits, 1)
  assert.deepEqual(keycloak.exchanges, [oldState, oldState])
  assert.equal(client.logins.length, 1)
  assert.notEqual(client.logins[0], oldState)
  assert.equal(JSON.stringify(keycloak.flows.get(client.logins[0]).options).includes(oldCallback.code), false)
})

test('Kimlik hizmeti dönüş hatası olmadan başlatılamazsa hata durumu korunur', async () => {
  const client = {authServerUrl, realm, clientId, init: async () => { throw new Error('ağ yok') }}
  const app = new Idpass(client, {returnTo})
  await assert.rejects(app.start(), {message: 'Kimlik hizmeti başlatılamadı'})
  assert.equal(app.state.status, 'error')
})
