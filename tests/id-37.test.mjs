import test from 'node:test'
import assert from 'node:assert/strict'
import {createHmac, randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'
import {userAttributeCondition} from './support/keycloak-conditions.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const issuer = 'http://localhost:8080/realms/idpass-local'
const returnTo = 'http://localhost:5173/'

// Two organizations in the same app. Only "kurum-a" asks for a second factor.
// The server reads its rule from the environment at realm import. The app gets the same rule.
const serverEnv = {IDPASS_SECOND_FACTOR_ORGANIZATIONS: 'kurum-a'}
const organizationPolicies = {'kurum-a': {secondFactor: true}, 'kurum-b': {secondFactor: false}}

function totp(secret, at = Date.now()) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / realm.otpPolicyPeriod)))
  const mac = createHmac('sha1', secret).update(counter).digest()
  const offset = mac[mac.length - 1] & 15
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** realm.otpPolicyDigits).padStart(realm.otpPolicyDigits, '0')
}

// Stands in for Keycloak 26: walks the browser flow imported from keycloak.json.
// The organization is the admin-only idp_tenant attribute, copied into the token by the "organization" mapper.
function keycloakServer(users) {
  const flows = new Map(realm.authenticationFlows.map(flow => [flow.alias, flow]))
  const configs = new Map(realm.authenticatorConfig.map(config => [config.alias, config.config]))
  const condition = (step, user) => {
    const config = configs.get(step.authenticatorConfig) ?? {}
    if (step.authenticator === 'conditional-user-configured') return Boolean(user.secret)
    if (step.authenticator === 'conditional-user-role') return user.roles.includes(config.condUserRole) !== (config.negate === 'true')
    if (step.authenticator === 'conditional-user-attribute') return userAttributeCondition(config, user, serverEnv)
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
      case 'auth-recovery-authn-code-form': return false
      default: throw new Error('Bilinmeyen adım ' + step.authenticator)
    }
    if (reference) amr.push(reference)
    return true
  }
  const flow = (alias, user, input, amr, actions) => {
    const steps = [...flows.get(alias).authenticationExecutions].sort((a, b) => a.priority - b.priority)
    if (steps.some(step => step.requirement === 'ALTERNATIVE') && !steps.some(step => step.requirement === 'REQUIRED' && !step.authenticator?.startsWith('conditional-'))) {
      return steps.filter(step => !step.authenticator?.startsWith('conditional-'))
        .some(step => step.authenticatorFlow ? flow(step.flowAlias, user, input, amr, actions) : run(step, user, input, amr, actions))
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
        user.secret = randomBytes(20)
        user.used = totp(user.secret)
      }
      return {sub: user.sub, amr, roles: ['default-roles-idpass-local', ...user.roles], tenant: user.attributes?.idp_tenant}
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
        ...(result.tenant ? {idp_tenant: result.tenant} : {}),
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

const memberOf = (organization, extra = {}) => ({password: 'uye-parolasi-12', roles: [], attributes: {idp_tenant: organization}, ...extra})

test('ID-37-A Ek doğrulama isteyen kurumun üyesi parola ve kodla girer', async () => {
  const ayse = memberOf('kurum-a', {sub: 'a-uye-1'})
  const server = keycloakServer({ayse})
  const typed = []
  const provider = keycloakJs(server, typed)
  const app = new Idpass(provider, {returnTo, organizationPolicies})
  const seen = []
  app.subscribe(state => seen.push(state))

  // The password alone is not enough. Keycloak first links the authenticator app.
  typed.push(['ayse', {password: ayse.password}])
  await app.login()
  assert.ok(ayse.secret, 'Kurum kuralı normal üyeye doğrulama uygulamasını bağlatmalı')
  assert.deepEqual(app.state, {status: 'rejected', authenticated: false})
  assert.equal(app.identity, null)
  assert.equal(provider.token, undefined)

  // Now the app is linked. A password without a code stops at Keycloak.
  ayse.used = 'önceki'
  typed.push(['ayse', {password: ayse.password}])
  await assert.rejects(app.login(), /Kimlik işlemi tamamlanamadı/)
  assert.equal(app.state.authenticated, false)

  // Password and a fresh code complete the sign-in.
  const code = totp(ayse.secret)
  typed.push(['ayse', {password: ayse.password, code}])
  await app.login()
  assert.deepEqual(provider.tokenParsed.amr, ['pwd', 'otp'])
  assert.deepEqual(app.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(app.identity, {issuer, subject: 'a-uye-1'})
  assert.equal(JSON.stringify(seen).includes(code) || JSON.stringify(seen).includes(ayse.password), false)
  app.close()

  // A kurum-a token that proves only the password never opens the app, even if it skipped the flow.
  const bypass = keycloakJs({signIn: () => ({sub: 'a-uye-1', amr: ['pwd'], roles: [], tenant: 'kurum-a'}), attempts: []}, [[]])
  const guarded = new Idpass(bypass, {returnTo, organizationPolicies})
  await guarded.login()
  assert.deepEqual(guarded.state, {status: 'rejected', authenticated: false})
  assert.equal(guarded.identity, null)
  assert.equal(bypass.cleared, 1)
  await assert.rejects(guarded.authorize(), /Yeniden giriş gerekli/)
  guarded.close()
})

test('ID-37-B İkinci kurumun üyesine ilk kurumun şartı taşınmaz, mevcut korumalar sürer', async () => {
  const bora = memberOf('kurum-b', {sub: 'b-uye-1'})
  const cem = memberOf('kurum-b', {sub: 'b-uye-2', secret: randomBytes(20), used: 'önceki'})
  const yonetici = memberOf('kurum-b', {sub: 'b-yonetici', roles: ['idpass-admin']})
  const server = keycloakServer({bora, cem, yonetici})

  // A kurum-b member signs in with the password alone. No authenticator app is forced.
  const boraClient = keycloakJs(server, [['bora', {password: bora.password}]])
  const boraApp = new Idpass(boraClient, {returnTo, organizationPolicies})
  await boraApp.login()
  assert.deepEqual(boraClient.tokenParsed.amr, ['pwd'])
  assert.equal(boraClient.tokenParsed.idp_tenant, 'kurum-b')
  assert.deepEqual(boraApp.state, {status: 'authenticated', authenticated: true})
  assert.equal(bora.secret, undefined)
  boraApp.close()

  // A kurum-b member who linked an app keeps the existing second step.
  const cemWithout = keycloakJs(server, [['cem', {password: cem.password}]])
  await assert.rejects(new Idpass(cemWithout, {returnTo, organizationPolicies}).login(), /Kimlik işlemi tamamlanamadı/)
  const cemCode = totp(cem.secret)
  const cemClient = keycloakJs(server, [['cem', {password: cem.password, code: cemCode}]])
  const cemApp = new Idpass(cemClient, {returnTo, organizationPolicies})
  await cemApp.login()
  assert.deepEqual(cemClient.tokenParsed.amr, ['pwd', 'otp'])
  assert.equal(cemApp.state.authenticated, true)
  cemApp.close()

  // The admin rule still applies inside kurum-b. The organization rule does not weaken it.
  const adminClient = keycloakJs(server, [['yonetici', {password: yonetici.password}]])
  const adminApp = new Idpass(adminClient, {returnTo, organizationPolicies})
  await adminApp.login()
  assert.ok(yonetici.secret, 'Yönetici yine doğrulama uygulamasını bağlamalı')
  assert.deepEqual(adminApp.state, {status: 'rejected', authenticated: false})
  const adminBypass = keycloakJs({signIn: () => ({sub: 'b-yonetici', amr: ['pwd'], roles: ['idpass-admin'], tenant: 'kurum-b'}), attempts: []}, [[]])
  const guarded = new Idpass(adminBypass, {returnTo, organizationPolicies})
  await guarded.login()
  assert.deepEqual(guarded.state, {status: 'rejected', authenticated: false})
  adminApp.close()
  guarded.close()

  // A policy that is not a plain yes or no is refused when the app starts.
  assert.throws(() => new Idpass(keycloakJs(server, []), {returnTo, organizationPolicies: {'kurum-b': {secondFactor: 'evet'}}}), /Geçersiz kurum politikası/)
  assert.throws(() => new Idpass(keycloakJs(server, []), {returnTo, organizationPolicies: ['kurum-a']}), /Geçersiz kurum politikası/)
})
