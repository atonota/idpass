import test from 'node:test'
import assert from 'node:assert/strict'
import {createHmac, randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'
import {userAttributeCondition} from './support/keycloak-conditions.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const issuer = 'http://localhost:8080/realms/idpass-local'
const returnTo = 'http://localhost:5173/'

// RFC 6238 code, the same one an authenticator app shows for the secret.
function totp(secret, at = Date.now()) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / realm.otpPolicyPeriod)))
  const mac = createHmac('sha1', secret).update(counter).digest()
  const offset = mac[mac.length - 1] & 15
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** realm.otpPolicyDigits).padStart(realm.otpPolicyDigits, '0')
}

// Stands in for Keycloak 26: walks the browser flow imported from keycloak.json.
// Linking the app runs as the CONFIGURE_TOTP required action and adds no amr value,
// as the local Keycloak 26.8.2 trial showed.
function keycloakServer(users) {
  const flows = new Map(realm.authenticationFlows.map(flow => [flow.alias, flow]))
  const configs = new Map(realm.authenticatorConfig.map(config => [config.alias, config.config]))
  const condition = (step, user) => {
    const config = configs.get(step.authenticatorConfig) ?? {}
    if (step.authenticator === 'conditional-user-configured') return Boolean(user.secret)
    if (step.authenticator === 'conditional-user-role') return user.roles.includes(config.condUserRole) !== (config.negate === 'true')
    if (step.authenticator === 'conditional-user-attribute') return userAttributeCondition(config, user)
    throw new Error('Bilinmeyen koşul ' + step.authenticator)
  }
  const run = (step, user, input, amr, actions) => {
    const reference = configs.get(step.authenticatorConfig)?.['default.reference.value']
    switch (step.authenticator) {
      case 'auth-cookie': return false
      case 'auth-username-password-form':
        if (input.password !== user.password) return false
        break
      case 'auth-otp-form':
        if (!user.secret) {
          actions.push('CONFIGURE_TOTP')
          return true
        }
        if (!user.used || input.code !== totp(user.secret) || input.code === user.used) return false
        user.used = input.code
        break
      default: throw new Error('Bilinmeyen adım ' + step.authenticator)
    }
    if (reference) amr.push(reference)
    return true
  }
  const flow = (alias, user, input, amr, actions) => {
    const steps = [...flows.get(alias).authenticationExecutions].sort((a, b) => a.priority - b.priority)
    if (steps.some(step => step.requirement === 'ALTERNATIVE')) {
      return steps.some(step => step.authenticatorFlow ? flow(step.flowAlias, user, input, amr, actions) : run(step, user, input, amr, actions))
    }
    for (const step of steps) {
      if (step.authenticatorFlow) {
        const sub = flows.get(step.flowAlias).authenticationExecutions
        if (step.requirement === 'CONDITIONAL' &&
            !sub.filter(s => s.authenticator?.startsWith('conditional-')).every(s => condition(s, user))) continue
        if (!flow(step.flowAlias, user, input, amr, actions)) return false
      } else if (step.authenticator.startsWith('conditional-')) {
        continue
      } else if (!run(step, user, input, amr, actions)) {
        return false
      }
    }
    return true
  }
  return {
    attempts: [],
    signIn(username, input, options) {
      this.attempts.push(options)
      const user = users[username]
      const amr = [], actions = []
      if (!user || !flow(realm.browserFlow, user, input, amr, actions)) return null
      for (const action of actions) {
        if (action !== 'CONFIGURE_TOTP') continue
        // The person scans the temporary secret and proves it with one code.
        user.secret = randomBytes(20)
        user.used = totp(user.secret)
      }
      return {sub: user.sub, amr, roles: ['default-roles-idpass-local', ...user.roles]}
    },
  }
}

// Stands in for keycloak-js 26 on the app side. Only the parsed token reaches Idpass.
function keycloakJs(server, typed) {
  const provider = {
    authServerUrl: 'http://localhost:8080', realm: 'idpass-local', clientId: 'idpass-local', cleared: 0,
    init: async () => false,
    async login(options) {
      const result = server.signIn(...typed.shift(), options)
      if (!result) throw new Error('Keycloak girişi tamamlamadı')
      provider.authenticated = true
      provider.token = 'access-secret'
      provider.tokenParsed = {
        iss: issuer, sub: result.sub, azp: 'idpass-local', exp: Math.floor(Date.now() / 1000) + 300,
        email_verified: true, amr: result.amr, realm_access: {roles: result.roles},
      }
    },
    clearToken() {
      provider.cleared++
      provider.authenticated = false
      provider.token = provider.tokenParsed = undefined
    },
  }
  return provider
}

test('ID-09-A Yönetici parolayı ve geçerli kodu girince uygulamaya girer', async () => {
  const admin = {sub: 'admin-1', password: 'yonetici-parolasi', roles: ['idpass-admin']}
  const server = keycloakServer({admin})
  const typed = []
  const provider = keycloakJs(server, typed)
  const app = new Idpass(provider, {returnTo})
  const seen = []
  app.subscribe(state => seen.push(state))

  // First sign-in links the authenticator app. That alone does not open the app.
  typed.push(['admin', {password: admin.password}])
  await app.login()
  assert.ok(admin.secret, 'Doğrulama uygulaması hesaba bağlanmalı')
  assert.deepEqual(app.state, {status: 'rejected', authenticated: false})
  assert.equal(app.identity, null)
  assert.equal(provider.token, undefined)

  // The next sign-in skips the session cookie and asks for the password and a fresh code.
  // A new 30 second period has started, so the setup code no longer blocks the new one.
  admin.used = 'önceki'
  const code = totp(admin.secret)
  typed.push(['admin', {password: admin.password, code}])
  await app.login()
  assert.equal(server.attempts.at(-1).prompt, 'login')
  assert.deepEqual(provider.tokenParsed.amr, ['pwd', 'otp'])
  assert.deepEqual(app.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(app.identity, {issuer, subject: 'admin-1'})
  assert.equal(JSON.stringify(seen).includes(code) || JSON.stringify(seen).includes(admin.password), false)
  app.close()
})

test('ID-09-B Yalnız parola veya hatalı kod yönetici için yeterli olmaz', async () => {
  const admin = {sub: 'admin-2', password: 'yonetici-parolasi', roles: ['idpass-admin'], secret: randomBytes(20), used: 'önceki'}
  const member = {sub: 'user-2', password: 'kullanici-parolasi', roles: []}
  const server = keycloakServer({admin, member})

  // Keycloak stops the admin at the second step when the code is wrong or missing.
  const right = totp(admin.secret)
  const wrong = String((Number(right) + 1) % 10 ** realm.otpPolicyDigits).padStart(realm.otpPolicyDigits, '0')
  for (const input of [{password: admin.password, code: wrong}, {password: admin.password}, {password: 'yanlis', code: right}]) {
    const typed = [['admin', input]]
    const provider = keycloakJs(server, typed)
    const app = new Idpass(provider, {returnTo})
    await assert.rejects(app.login(), /Kimlik işlemi tamamlanamadı/)
    assert.equal(app.state.authenticated, false)
    assert.equal(app.identity, null)
    assert.equal(provider.token, undefined)
  }

  // A token that proves only the password does not open the app for an admin.
  const provider = keycloakJs({signIn: () => ({sub: 'admin-2', amr: ['pwd'], roles: ['idpass-admin']}), attempts: []}, [[]])
  const app = new Idpass(provider, {returnTo})
  await app.login()
  assert.deepEqual(app.state, {status: 'rejected', authenticated: false})
  assert.equal(app.identity, null)
  assert.equal(provider.cleared, 1)
  await assert.rejects(app.authorize(), /Yeniden giriş gerekli/)

  // Out of scope: a normal user still signs in with the password alone.
  const memberClient = keycloakJs(server, [['member', {password: member.password}]])
  const memberApp = new Idpass(memberClient, {returnTo})
  await memberApp.login()
  assert.deepEqual(memberClient.tokenParsed.amr, ['pwd'])
  assert.deepEqual(memberApp.state, {status: 'authenticated', authenticated: true})
  assert.equal(member.secret, undefined)
})
