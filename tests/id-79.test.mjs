import test from 'node:test'
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
import {Idpass} from '@atonota/idpass'
import {claims} from './provider.mjs'

const returnTo = 'http://localhost:5173/'
const ACTION = 'CONFIGURE_RECOVERY_AUTHN_CODES'

// Stands in for Keycloak 26: browser login, recovery code login and the
// CONFIGURE_RECOVERY_AUTHN_CODES page. Each test builds its own instance, so
// "new code" and "old unused code" never share users, codes or sessions.
class LocalKeycloak {
  users = new Map()
  page = null
  log = []

  register(email, password) {
    const user = {id: 'u' + (this.users.size + 1), email, password, codes: []}
    this.users.set(user.id, user)
    return user
  }

  // A new code group replaces the whole previous group, like Keycloak does.
  #store(user, codes) { this.users.get(user.id).codes = codes.map(value => ({value, used: false})) }
  issueCodes(user) {
    const codes = Array.from({length: 12}, () => randomBytes(6).toString('hex'))
    this.#store(user, codes)
    return codes
  }

  adapter(user, {typed = () => ({})} = {}) {
    const server = this
    const adapter = {
      authenticated: false,
      init: async () => false,
      async login(options = {}) {
        server.log.push(JSON.parse(JSON.stringify(options)))
        if (options.action === ACTION) {
          if (!adapter.authenticated) throw new Error('not_logged_in')
          // Fresh authentication: Keycloak ignores the existing session only for prompt=login.
          if (options.prompt !== 'login') throw new Error('reauthentication_required')
          if (typed().password !== server.users.get(user.id).password) throw new Error('invalid_user_credentials')
          const codes = Array.from({length: 12}, () => randomBytes(6).toString('hex'))
          return new Promise(done => {
            const finish = status => { server.page = null; adapter.onActionUpdate?.(status, ACTION); done() }
            server.page = {
              codes,
              save() { server.#store(user, codes); finish('success') },
              cancel: () => finish('cancelled'),
            }
          })
        }
        const record = server.users.get(user.id)
        const input = typed()
        if (input.recoveryCode !== undefined) {
          const code = record.codes.find(entry => entry.value === input.recoveryCode && !entry.used)
          if (!code) throw new Error('invalid_user_credentials')
          code.used = true
        } else if (input.password !== record.password) {
          throw new Error('invalid_user_credentials')
        }
        adapter.authenticated = true
        Object.assign(adapter, claims(user.id))
      },
      clearToken() { adapter.authenticated = false },
      logout: async () => { adapter.authenticated = false },
      updateToken: async () => true,
    }
    return adapter
  }
}

async function regenerated(keycloak, member) {
  const input = {password: member.password}
  const app = new Idpass(keycloak.adapter(member, {typed: () => input}), {returnTo, locale: 'tr'})
  await app.login()
  assert.equal(app.state.authenticated, true)
  const seen = []
  app.subscribe(state => seen.push(state))
  const running = app.regenerateRecoveryCodes()
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(keycloak.log.at(-1), {redirectUri: returnTo, locale: 'tr', action: ACTION, prompt: 'login'})
  const codes = keycloak.page.codes
  keycloak.page.save()
  await running
  assert.deepEqual(app.lastAction, {action: ACTION, status: 'success'})
  assert.deepEqual(app.state, {status: 'authenticated', authenticated: true})
  const shown = JSON.stringify([seen, app.state, app.lastAction, app.identity])
  for (const code of codes) assert.equal(shown.includes(code), false)
  assert.equal(shown.includes(member.password), false)
  await app.logout()
  return codes
}

function loginWith(keycloak, member, input) {
  return new Idpass(keycloak.adapter(member, {typed: () => input}), {returnTo})
}

test('Kurtarma kodu yenileme yalnız giriş yapmış üyeye açılır', async () => {
  const keycloak = new LocalKeycloak()
  const member = keycloak.register('uye@example.test', 'parola-79')
  const app = new Idpass(keycloak.adapter(member), {returnTo})
  await assert.rejects(app.regenerateRecoveryCodes(), /Giriş gerekli/)
  assert.equal(keycloak.page, null)
})

test('Yenileme yeni kimlik doğrulaması olmadan tamamlanmaz', async () => {
  const keycloak = new LocalKeycloak()
  const member = keycloak.register('uye@example.test', 'parola-79')
  const old = keycloak.issueCodes(member)
  const input = {password: member.password}
  const app = new Idpass(keycloak.adapter(member, {typed: () => input}), {returnTo})
  await app.login()
  input.password = 'yanlis'
  await assert.rejects(app.regenerateRecoveryCodes(), /Kimlik işlemi tamamlanamadı/)
  assert.equal(keycloak.page, null)
  assert.deepEqual(keycloak.users.get(member.id).codes.map(code => code.value), old)
})

test('Vazgeçilen yenileme eski kod grubunu korur', async () => {
  const keycloak = new LocalKeycloak()
  const member = keycloak.register('uye@example.test', 'parola-79')
  const old = keycloak.issueCodes(member)
  const app = new Idpass(keycloak.adapter(member, {typed: () => ({password: member.password})}), {returnTo})
  await app.login()
  const running = app.regenerateRecoveryCodes()
  await new Promise(resolve => setImmediate(resolve))
  keycloak.page.cancel()
  await running
  assert.deepEqual(app.lastAction, {action: ACTION, status: 'cancelled'})
  await loginWith(keycloak, member, {recoveryCode: old[0]}).login()
})

test('ID-79-A yeni kurtarma kodu tek kez çalışır', async () => {
  const keycloak = new LocalKeycloak()
  const member = keycloak.register('a@example.test', 'parola-79a')
  keycloak.issueCodes(member)
  const fresh = await regenerated(keycloak, member)

  const first = loginWith(keycloak, member, {recoveryCode: fresh[0]})
  await first.login()
  assert.equal(first.state.authenticated, true)

  const again = loginWith(keycloak, member, {recoveryCode: fresh[0]})
  await assert.rejects(again.login(), /Kimlik işlemi tamamlanamadı/)
  assert.equal(again.state.authenticated, false)
})

test('ID-79-B eski gruptan kullanılmamış kod kabul edilmez', async () => {
  const keycloak = new LocalKeycloak()
  const member = keycloak.register('b@example.test', 'parola-79b')
  const old = keycloak.issueCodes(member)
  const fresh = await regenerated(keycloak, member)
  assert.equal(fresh.some(code => old.includes(code)), false)

  const stale = loginWith(keycloak, member, {recoveryCode: old[3]})
  await assert.rejects(stale.login(), /Kimlik işlemi tamamlanamadı/)
  assert.equal(stale.state.authenticated, false)
  assert.equal(stale.identity, null)
})
