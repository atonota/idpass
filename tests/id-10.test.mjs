import test from 'node:test'
import {userAttributeCondition} from './support/keycloak-conditions.mjs'
import assert from 'node:assert/strict'
import {createHash, randomInt} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const issuer = 'http://localhost:8080/realms/idpass-local'
const returnTo = 'http://localhost:5173/'
const hash = code => createHash('sha256').update(code).digest('hex')

// Stands in for Keycloak 26.8.2. It walks the browser flow imported from keycloak.json.
// Recovery codes follow RecoveryAuthnCodesCredentialProvider: Keycloak stores only hashes,
// accepts only the next unused code, removes it on success and replaces the old set
// when a new one is saved (createCredential deletes the existing credential).
function keycloakServer(users) {
  const flows = new Map(realm.authenticationFlows.map(flow => [flow.alias, flow]))
  const configs = new Map((realm.authenticatorConfig ?? []).map(config => [config.alias, config.config]))
  const configured = (step, user) => {
    if (step.authenticator === 'auth-recovery-authn-code-form') return user.recovery?.length > 0
    if (step.authenticator === 'auth-otp-form') return Boolean(user.otp)
    return true
  }
  const run = (step, user, input) => {
    switch (step.authenticator) {
      case 'auth-cookie': return false
      case 'auth-username-password-form': return input.password === user.password
      case 'auth-otp-form': return Boolean(user.otp) && input.otp === user.otp
      case 'auth-recovery-authn-code-form': {
        const next = user.recovery?.[0]
        if (!next || typeof input.recoveryCode !== 'string' || hash(input.recoveryCode.replaceAll('-', '')) !== next) return false
        user.recovery.shift()
        return true
      }
      default: throw new Error('Bilinmeyen adım ' + step.authenticator)
    }
  }
  const flow = (alias, user, input) => {
    const steps = [...flows.get(alias).authenticationExecutions]
      .filter(step => step.requirement !== 'DISABLED')
      .sort((a, b) => a.priority - b.priority)
    const conditions = steps.filter(step => step.authenticator?.startsWith('conditional-'))
    const others = steps.filter(step => !conditions.includes(step))
    if (!conditions.every(step => {
      if (step.authenticator === 'conditional-user-configured') {
        return others.some(other => !other.authenticatorFlow && configured(other, user))
      }
      if (step.authenticator === 'conditional-user-role') {
        const config = configs.get(step.authenticatorConfig) ?? {}
        return Boolean(user.roles?.includes(config.condUserRole)) !== (config.negate === 'true')
      }
      if (step.authenticator === 'conditional-user-attribute') {
        return userAttributeCondition(configs.get(step.authenticatorConfig) ?? {}, user)
      }
      throw new Error('Bilinmeyen koşul ' + step.authenticator)
    })) return null
    const enter = step => step.authenticatorFlow ? flow(step.flowAlias, user, input) !== false : run(step, user, input)
    // Keycloak ignores ALTERNATIVE steps when the same flow has REQUIRED or CONDITIONAL steps.
    if (others.some(step => step.requirement === 'REQUIRED' || step.requirement === 'CONDITIONAL')) {
      for (const step of others) {
        if (step.requirement === 'ALTERNATIVE') continue
        const result = step.authenticatorFlow ? flow(step.flowAlias, user, input) : run(step, user, input)
        if (result === false) return false
      }
      return true
    }
    // The person uses one configured alternative, for example the recovery code form.
    return others.filter(step => step.authenticatorFlow || configured(step, user)).some(enter)
  }
  return {
    shown: [],
    signIn(username, input) {
      const user = users[username]
      if (!user || !flow(realm.browserFlow, user, input)) return null
      return {sub: user.sub}
    },
    // Application initiated action (kc_action). Only Keycloak's own page sees the plain codes.
    requiredAction(sub, action) {
      const user = Object.values(users).find(candidate => candidate.sub === sub)
      const declared = realm.requiredActions?.find(item => item.alias === action)
      if (!user || action !== 'CONFIGURE_RECOVERY_AUTHN_CODES' || declared?.enabled === false) return false
      const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
      const codes = Array.from({length: 12}, () => Array.from({length: 12}, () => alphabet[randomInt(alphabet.length)]).join(''))
      this.shown.push({page: 'login-recovery-authn-code-config.ftl', user: sub, codes})
      // The person ticks the confirmation box and saves. The new set replaces the old one.
      user.recovery = codes.map(hash)
      return true
    },
  }
}

// Stands in for keycloak-js 26 on the app side. Only the parsed token reaches Idpass.
function keycloakJs(server, typed) {
  const provider = {
    authServerUrl: 'http://localhost:8080', realm: 'idpass-local', clientId: 'idpass-local', requests: [],
    init: async () => false,
    async login(options) {
      provider.requests.push(options)
      if (options.action) {
        if (!provider.authenticated || !server.requiredAction(provider.tokenParsed.sub, options.action)) {
          throw new Error('Keycloak eylemi tamamlamadı')
        }
        return
      }
      const result = server.signIn(...typed.shift())
      if (!result) throw new Error('Keycloak girişi tamamlamadı')
      provider.authenticated = true
      provider.token = 'access-secret'
      provider.tokenParsed = {iss: issuer, sub: result.sub, azp: 'idpass-local', exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
    },
    clearToken() {
      provider.authenticated = false
      provider.token = provider.tokenParsed = undefined
    },
  }
  return provider
}

async function adminWithCodes() {
  const admin = {sub: 'admin-10', password: 'deneme-parolasi'}
  const server = keycloakServer({admin})
  const provider = keycloakJs(server, [['admin', {password: admin.password}]])
  const app = new Idpass(provider, {returnTo})
  const seen = []
  app.subscribe(state => seen.push(state))
  await app.login()
  await app.recoveryCodes()
  assert.deepEqual(provider.requests.at(-1), {redirectUri: returnTo, action: 'CONFIGURE_RECOVERY_AUTHN_CODES'})
  assert.equal(server.shown.length, 1, 'Keycloak kodları bir kez gösterir')
  const [first, second] = server.shown[0].codes
  assert.equal(admin.recovery.includes(first), false, 'Keycloak kodun yalnız özetini saklar')
  for (const code of server.shown[0].codes) {
    assert.equal(JSON.stringify([seen, app.state, app.identity]).includes(code), false, 'Kod uygulamaya ulaşmaz')
  }
  app.close()
  return {admin, server, first, second}
}

function signIn(server, input) {
  const provider = keycloakJs(server, [['admin', input]])
  return {provider, app: new Idpass(provider, {returnTo})}
}

test('Keycloak girişte kurtarma kodunu kabul eder ve kodları yalnız kendi sayfasında gösterir', () => {
  const flows = new Map(realm.authenticationFlows.map(flow => [flow.alias, flow]))
  const steps = [...flows.values()].flatMap(flow => flow.authenticationExecutions)
  const recovery = steps.find(step => step.authenticator === 'auth-recovery-authn-code-form')
  assert.equal(recovery?.requirement, 'ALTERNATIVE')
  assert.notEqual(realm.requiredActions?.find(item => item.alias === 'CONFIGURE_RECOVERY_AUTHN_CODES')?.enabled, false)
  const page = read('theme/login/login-recovery-authn-code-config.ftl')
  assert.match(page, /generatedRecoveryAuthnCodesList/)
  for (const lang of ['tr', 'en']) {
    assert.match(read(`theme/login/messages/messages_${lang}.properties`), /^recovery-code-config-warning-title=.+/m)
  }
})

test('ID-10-A Geçerli kurtarma kodu yalnız ilk girişte çalışır', async () => {
  const {admin, server, first} = await adminWithCodes()
  const {provider, app} = signIn(server, {password: admin.password, recoveryCode: first.slice(0, 4) + '-' + first.slice(4, 8) + '-' + first.slice(8)})
  await app.login()
  assert.deepEqual(app.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(app.identity, {issuer, subject: 'admin-10'})
  assert.equal(admin.recovery.length, 11, 'Keycloak kullanılan kodu girişte tüketir')
  assert.equal(provider.token, 'access-secret')
  app.close()

  // Without the code the password alone does not open the account.
  const bare = signIn(server, {password: admin.password})
  await assert.rejects(bare.app.login(), /Kimlik işlemi tamamlanamadı/)
  assert.equal(bare.app.state.authenticated, false)
})

test('ID-10-B Aynı kurtarma koduyla ikinci giriş reddedilir', async () => {
  const {admin, server, first, second} = await adminWithCodes()
  const once = signIn(server, {password: admin.password, recoveryCode: first})
  await once.app.login()
  assert.equal(once.app.state.authenticated, true)

  const again = signIn(server, {password: admin.password, recoveryCode: first})
  await assert.rejects(again.app.login(), /Kimlik işlemi tamamlanamadı/)
  assert.deepEqual(again.app.state, {status: 'error', authenticated: false})
  assert.equal(again.app.identity, null)
  assert.equal(again.provider.token, undefined)

  // A new set cancels the old one. The unused old code no longer works.
  await once.app.recoveryCodes()
  const fresh = server.shown.at(-1).codes[0]
  assert.notEqual(fresh, second)
  const old = signIn(server, {password: admin.password, recoveryCode: second})
  await assert.rejects(old.app.login(), /Kimlik işlemi tamamlanamadı/)
  const renewed = signIn(server, {password: admin.password, recoveryCode: fresh})
  await renewed.app.login()
  assert.equal(renewed.app.state.authenticated, true)
})

test('Kurtarma kodu üretimi oturum ister', async () => {
  const server = keycloakServer({})
  const provider = keycloakJs(server, [])
  const app = new Idpass(provider, {returnTo})
  await app.start()
  await assert.rejects(app.recoveryCodes(), /Giriş gerekli/)
  assert.equal(provider.requests.length, 0)
  assert.equal(server.shown.length, 0)
})
