// IP-B15 (ID-P227): an admin opens the management panel only after the second step.
// Related work: ID-9 (admin second factor) and ID-37 (organization second factor).
// Everything runs against an isolated stand-in. No live Keycloak, account or customer data is used.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createHmac, randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {
  Idpass,
  IdentityConfigGateway,
  IdentityConfigManager,
  IdentityConfigPanel,
  MemoryConfigChangeLog,
  identityConfigHandler,
} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {userAttributeCondition} from './support/keycloak-conditions.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/idpass-local`
const returnTo = 'http://localhost:5173/'
const endpoint = 'http://localhost:5173/admin/identity-config'

function totp(secret, at = Date.now()) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / realm.otpPolicyPeriod)))
  const mac = createHmac('sha1', secret).update(counter).digest()
  const offset = mac[mac.length - 1] & 15
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** realm.otpPolicyDigits).padStart(realm.otpPolicyDigits, '0')
}

// Stands in for Keycloak 26. Sign-in walks the browser flow imported from keycloak.json.
// It also answers the admin REST calls the management server makes.
// A refresh keeps the amr of the sign-in and reads the current realm roles, as Keycloak does.
function keycloakServer(users) {
  const flows = new Map(realm.authenticationFlows.map(flow => [flow.alias, flow]))
  const configs = new Map(realm.authenticatorConfig.map(config => [config.alias, config.config]))
  const sessions = new Map()
  const serviceToken = 'hizmet-' + randomBytes(8).toString('hex')
  const settings = {realm: 'idpass-local', ssoSessionIdleTimeout: 1800, ssoSessionMaxLifespan: 36000}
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
  const claimsOf = session => ({
    iss: issuer, sub: session.user.sub, azp: 'idpass-local', exp: Math.floor(Date.now() / 1000) + 300,
    jti: randomBytes(8).toString('hex'),
    email_verified: true, amr: [...session.amr], realm_access: {roles: ['default-roles-idpass-local', ...session.user.roles]},
  })
  // Keycloak access tokens are signed JWTs. Only Keycloak can tell whether one is still valid.
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const issue = session => {
    const claims = claimsOf(session)
    const token = `${encode({alg: 'RS256', typ: 'JWT'})}.${encode(claims)}.imza-${randomBytes(8).toString('hex')}`
    sessions.set(token, session)
    return {token, claims}
  }
  const byId = id => Object.values(users).find(user => user.sub === id)
  const server = {
    settings,
    serviceToken,
    writes: 0,
    signIn(username, input) {
      const user = users[username]
      const amr = [], actions = []
      if (!user || !flow(realm.browserFlow, user, input, amr, actions)) return null
      for (const action of actions) {
        if (action !== 'CONFIGURE_TOTP') continue
        user.secret = randomBytes(20)
        user.used = totp(user.secret)
      }
      return issue({user, amr})
    },
    refresh(token) {
      const session = sessions.get(token)
      if (!session) return null
      sessions.delete(token)
      return issue(session)
    },
    end(token) { sessions.delete(token) },
    // Userinfo and the admin REST calls that KeycloakAdmin makes for the management server.
    async fetch(input, init = {}) {
      const url = new URL(input)
      const auth = /^Bearer (.+)$/.exec(init.headers?.authorization ?? '')?.[1]
      if (url.pathname === '/realms/idpass-local/protocol/openid-connect/userinfo') {
        const session = sessions.get(auth)
        return session ? Response.json({sub: session.user.sub}) : new Response(null, {status: 401})
      }
      if (auth !== serviceToken) return new Response(null, {status: 403})
      const path = url.pathname.slice('/admin/realms/idpass-local'.length)
      if (path === '' && (init.method ?? 'GET') === 'GET') return Response.json({...settings})
      if (path === '' && init.method === 'PUT') {
        const next = JSON.parse(init.body)
        settings.ssoSessionIdleTimeout = next.ssoSessionIdleTimeout
        settings.ssoSessionMaxLifespan = next.ssoSessionMaxLifespan
        server.writes++
        return new Response(null, {status: 204})
      }
      const roles = /^\/users\/([^/]+)\/role-mappings\/realm\/composite$/.exec(path)
      if (roles) return Response.json(['default-roles-idpass-local', ...(byId(decodeURIComponent(roles[1]))?.roles ?? [])].map(name => ({name})))
      const one = /^\/users\/([^/]+)$/.exec(path)
      if (one) {
        const user = byId(decodeURIComponent(one[1]))
        return user ? Response.json({id: user.sub, enabled: true}) : new Response(null, {status: 404})
      }
      return new Response(null, {status: 404})
    },
  }
  return server
}

// Stands in for keycloak-js 26 in the browser. The panel sees only the parsed token.
function keycloakJs(server, typed) {
  const provider = {
    authServerUrl: origin, realm: 'idpass-local', clientId: 'idpass-local',
    init: async () => false,
    async login() {
      const result = server.signIn(...typed.shift())
      if (!result) throw new Error('Keycloak girişi tamamlamadı')
      provider.authenticated = true
      provider.token = result.token
      provider.tokenParsed = result.claims
    },
    async updateToken() {
      const result = server.refresh(provider.token)
      if (!result) throw new Error('session_expired')
      provider.token = result.token
      provider.tokenParsed = result.claims
      provider.onAuthRefreshSuccess?.()
      return true
    },
    clearToken() {
      if (provider.token) server.end(provider.token)
      provider.authenticated = false
      provider.token = provider.tokenParsed = undefined
    },
  }
  return provider
}

function managementPanel(server, provider) {
  const keycloak = new KeycloakAdmin({url: origin, realm: 'idpass-local', token: async () => server.serviceToken, fetch: server.fetch})
  const manager = new IdentityConfigManager({keycloak, store: new MemoryConfigChangeLog(), timeZone: 'UTC'})
  const handler = identityConfigHandler(manager)
  const requests = []
  const gateway = new IdentityConfigGateway(provider, {
    endpoint,
    fetch: (url, init) => {
      requests.push(new URL(url).pathname)
      return handler(new Request(url, init))
    },
  })
  const auth = new Idpass(provider, {returnTo, tabs: false})
  return {auth, panel: new IdentityConfigPanel(auth, gateway), handler, requests}
}

const admin = (sub, extra = {}) => ({sub, password: `${sub}-parola-12`, roles: ['idpass-admin'], ...extra})

test('ID-P227-A Yeni ve mevcut yönetici ikinci adımı tamamlayınca yönetim panelini açar', async () => {
  const yeni = admin('yeni-yonetici')
  const mevcut = admin('mevcut-yonetici', {secret: randomBytes(20), used: 'önceki'})
  const server = keycloakServer({yeni, mevcut})

  // New admin: the first sign-in only links the authenticator app. The panel stays closed.
  const yeniTyped = [['yeni', {password: yeni.password}]]
  const yeniClient = keycloakJs(server, yeniTyped)
  const yeniSide = managementPanel(server, yeniClient)
  await yeniSide.auth.login()
  assert.ok(yeni.secret, 'Yeni yönetici doğrulama uygulamasını bağlamalı')
  assert.equal(yeniSide.auth.state.authenticated, false)
  await assert.rejects(yeniSide.panel.load(), /giriş gerekli/i)
  assert.deepEqual(yeniSide.requests, [])

  // New admin: password and a fresh code open the panel and allow a change.
  yeni.used = 'önceki'
  yeniTyped.push(['yeni', {password: yeni.password, code: totp(yeni.secret)}])
  await yeniSide.auth.login()
  assert.deepEqual(yeniClient.tokenParsed.amr, ['pwd', 'otp'])
  assert.equal(yeniSide.auth.state.status, 'authenticated')
  assert.equal((await yeniSide.panel.load()).status, 'ready')
  const entry = await yeniSide.panel.updateRealm({ssoSessionIdleTimeout: 1200})
  assert.equal(entry.actor.subject, 'yeni-yonetici')
  assert.equal(server.settings.ssoSessionIdleTimeout, 1200)

  // Existing admin: the app is already linked. Password and code open the panel at once.
  const mevcutClient = keycloakJs(server, [['mevcut', {password: mevcut.password, code: totp(mevcut.secret)}]])
  const mevcutSide = managementPanel(server, mevcutClient)
  await mevcutSide.auth.login()
  assert.deepEqual(mevcutClient.tokenParsed.amr, ['pwd', 'otp'])
  assert.equal((await mevcutSide.panel.load()).status, 'ready')
  await mevcutSide.panel.updateRealm({ssoSessionMaxLifespan: 28800})
  assert.equal(server.settings.ssoSessionMaxLifespan, 28800)
  assert.equal(server.writes, 2)
  yeniSide.auth.close()
  mevcutSide.auth.close()
})

test('ID-P227-B Yalnız parolayla açılan oturum ayrıcalıklı yönetim işlemi yapamaz', async () => {
  const mevcut = admin('parola-yonetici', {secret: randomBytes(20), used: 'önceki'})
  const bora = {sub: 'sonradan-yonetici', password: 'uye-parolasi-12', roles: []}
  const server = keycloakServer({mevcut, bora})

  // An existing admin without the code stops at Keycloak. The panel never calls the server.
  const noCode = keycloakJs(server, [['mevcut', {password: mevcut.password}]])
  const noCodeSide = managementPanel(server, noCode)
  await assert.rejects(noCodeSide.auth.login(), /Kimlik işlemi tamamlanamadı/)
  await assert.rejects(noCodeSide.panel.updateRealm({ssoSessionIdleTimeout: 60}), /giriş gerekli/i)
  assert.deepEqual(noCodeSide.requests, [])
  noCodeSide.auth.close()

  // A member signs in with the password alone. A realm owner then grants the admin role.
  // The refreshed token now carries the admin role but still proves only the password.
  const boraClient = keycloakJs(server, [['bora', {password: bora.password}]])
  const boraSide = managementPanel(server, boraClient)
  await boraSide.auth.login()
  assert.deepEqual(boraClient.tokenParsed.amr, ['pwd'])
  assert.equal(boraSide.auth.state.authenticated, true)
  bora.roles.push('idpass-admin')

  await assert.rejects(boraSide.panel.updateRealm({ssoSessionIdleTimeout: 60}))
  assert.equal(boraSide.auth.state.authenticated, false)
  assert.equal(boraSide.panel.state.status, 'idle')

  // The management server refuses the same password-only session when it is called directly.
  const direct = keycloakJs(server, [['bora', {password: bora.password}]])
  await direct.login()
  assert.deepEqual(direct.tokenParsed.amr, ['pwd'])
  assert.ok(direct.tokenParsed.realm_access.roles.includes('idpass-admin'))
  const answer = await boraSide.handler(new Request(endpoint + '/realm', {
    method: 'PUT',
    headers: {authorization: 'Bearer ' + direct.token, 'content-type': 'application/json'},
    body: JSON.stringify({ssoSessionIdleTimeout: 60}),
  }))
  assert.equal(answer.status, 403)
  assert.equal(server.settings.ssoSessionIdleTimeout, 1800)
  assert.equal(server.writes, 0)
  boraSide.auth.close()
})
