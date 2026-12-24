// ID-P338 (IP-E05): grant timed organization admin privilege with second-factor verification
// and verify that an open session never keeps the privilege once the time boundary ends
// or when second-factor proof is missing.
// Keycloak 26 and the authenticator device are represented by isolated local stand-ins;
// live external Keycloak and physical device verification are not run here.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createHmac, randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {EnterpriseRegistry, Idpass, MemoryConfigChangeLog, OrganizationPolicy} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {
  OrganizationConnections,
  organizationConnectionsHandler,
  ORG_ADMIN_ROLE,
  ORG_ADMIN_UNTIL,
} from '@atonota/idpass/org-admin'
import {userAttributeCondition} from './support/keycloak-conditions.mjs'

const realmTemplate = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const origin = 'http://localhost:8080'
const realmName = realmTemplate.realm
const issuer = `${origin}/realms/${realmName}`
const returnTo = 'http://localhost:5173/'

const START = Date.parse('2026-12-24T09:00:00.000Z')
const UNTIL = '2026-12-24T09:30:00.000Z'
const serverEnv = {IDPASS_SECOND_FACTOR_ORGANIZATIONS: 'kurum-a', IDPASS_SAML_ORGANIZATION: 'kurum-a'}
const organizationPolicies = {'kurum-a': {secondFactor: true}, 'kurum-b': {secondFactor: false}}

const imported = value => JSON.parse(
  JSON.stringify(value).replace(/\$\{([A-Z0-9_]+):([^}]*)\}/g, (_, key, fallback) => serverEnv[key] ?? fallback),
)

function totp(secret, at) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / realmTemplate.otpPolicyPeriod)))
  const mac = createHmac('sha1', secret).update(counter).digest()
  const offset = mac[mac.length - 1] & 15
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** realmTemplate.otpPolicyDigits)
    .padStart(realmTemplate.otpPolicyDigits, '0')
}

// Isolated Keycloak 26 stand-in: executes the browser flow from keycloak.json and serves
// userinfo + admin REST endpoints while tokens remain active across the admin expiry boundary.
function createTrial({secondFactor = false} = {}) {
  const copy = structuredClone(realmTemplate)
  const firstSaml = copy.identityProviders.find(item => item.alias === 'kurum-saml')
  const secondSaml = structuredClone(firstSaml)
  secondSaml.alias = 'kurum-b-saml'
  secondSaml.displayName = 'Kurum B girişi'
  secondSaml.config.idpEntityId = 'https://kurum-b.invalid/saml'
  secondSaml.config.singleSignOnServiceUrl = 'https://kurum-b.invalid/saml/sso'
  copy.identityProviders.push(secondSaml)

  const firstMapper = copy.identityProviderMappers.find(item => item.identityProviderAlias === 'kurum-saml')
  copy.identityProviderMappers.push({
    ...structuredClone(firstMapper),
    identityProviderAlias: 'kurum-b-saml',
    config: {...firstMapper.config, 'attribute.value': 'kurum-b'},
  })

  const resolvedProviders = imported(copy.identityProviders)
  const resolvedMappers = imported(copy.identityProviderMappers)
  copy.identityProviders = resolvedProviders
  copy.identityProviderMappers = resolvedMappers
  const registry = EnterpriseRegistry.fromRealm(copy)

  const clock = {now: START}
  const flows = new Map(copy.authenticationFlows.map(flow => [flow.alias, flow]))
  const configs = new Map(copy.authenticatorConfig.map(config => [config.alias, config.config]))
  const providers = new Map(resolvedProviders.map(item => [item.alias, structuredClone(item)]))
  const mappers = resolvedMappers.filter(item => item.config?.attribute === 'idp_tenant')
  const sessions = new Map()
  const serviceToken = 'svc-p338-' + randomBytes(8).toString('hex')
  const writes = []

  const users = {
    ayse: {
      sub: 'a-yonetici-1',
      password: 'ayse-deneme-parolasi-12',
      roles: [],
      attributes: {idp_tenant: ['kurum-a']},
    },
    bora: {
      sub: 'b-yonetici-1',
      password: 'bora-deneme-parolasi-12',
      roles: [ORG_ADMIN_ROLE, `${ORG_ADMIN_ROLE}:kurum-b`],
      attributes: {idp_tenant: ['kurum-b'], [ORG_ADMIN_UNTIL]: [UNTIL]},
    },
  }

  const bySub = id => Object.values(users).find(user => user.sub === id)

  const condition = (step, user) => {
    const config = configs.get(step.authenticatorConfig) ?? {}
    if (step.authenticator === 'conditional-user-configured') return Boolean(user.secret)
    if (step.authenticator === 'conditional-user-role') {
      return user.roles.includes(config.condUserRole) !== (config.negate === 'true')
    }
    if (step.authenticator === 'conditional-user-attribute') {
      return userAttributeCondition(config, user, serverEnv)
    }
    throw new Error('Bilinmeyen koşul ' + step.authenticator)
  }

  const run = (step, user, input, amr, actions) => {
    const reference = configs.get(step.authenticatorConfig)?.['default.reference.value']
    switch (step.authenticator) {
      case 'auth-cookie':
        return false
      case 'auth-username-password-form':
        if (input.password !== user.password) return false
        break
      case 'auth-otp-form':
        if (!user.secret) {
          actions.push('CONFIGURE_TOTP')
          return true
        }
        if (input.code !== totp(user.secret, clock.now) || input.code === user.used) return false
        user.used = input.code
        break
      case 'auth-recovery-authn-code-form':
        return false
      default:
        throw new Error('Bilinmeyen adım ' + step.authenticator)
    }
    if (reference) amr.push(reference)
    return true
  }

  const runFlow = (alias, user, input, amr, actions) => {
    const steps = [...flows.get(alias).authenticationExecutions].sort((a, b) => a.priority - b.priority)
    if (steps.some(step => step.requirement === 'ALTERNATIVE') &&
        !steps.some(step => step.requirement === 'REQUIRED' && !step.authenticator?.startsWith('conditional-'))) {
      return steps.filter(step => !step.authenticator?.startsWith('conditional-'))
        .some(step => step.authenticatorFlow ? runFlow(step.flowAlias, user, input, amr, actions) : run(step, user, input, amr, actions))
    }
    for (const step of steps) {
      if (step.authenticatorFlow) {
        const sub = flows.get(step.flowAlias).authenticationExecutions
        if (step.requirement === 'CONDITIONAL' &&
            !sub.filter(s => s.authenticator?.startsWith('conditional-')).every(s => condition(s, user))) {
          continue
        }
        if (!runFlow(step.flowAlias, user, input, amr, actions)) return false
      } else if (step.authenticator.startsWith('conditional-')) {
        continue
      } else if (!run(step, user, input, amr, actions)) {
        return false
      }
    }
    return true
  }

  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')

  const issue = (user, amr) => {
    const nowSec = Math.floor(clock.now / 1000)
    const tenant = user.attributes?.idp_tenant?.[0]
    const claims = {
      iss: issuer,
      sub: user.sub,
      azp: 'idpass-local',
      iat: nowSec,
      auth_time: nowSec,
      // Session token stays valid for 2 hours so the session remains open past UNTIL (30 minutes).
      exp: nowSec + 7200,
      jti: randomBytes(8).toString('hex'),
      email_verified: true,
      amr: [...amr],
      realm_access: {roles: ['default-roles-idpass-local', ...user.roles]},
      ...(tenant ? {idp_tenant: tenant} : {}),
    }
    const token = `${encode({alg: 'RS256', typ: 'JWT'})}.${encode(claims)}.imza-${randomBytes(8).toString('hex')}`
    sessions.set(token, {user, amr: [...amr]})
    return {token, claims}
  }

  const server = {
    users,
    providers,
    writes,
    grantTimedAdmin(username, organization, untilInstant) {
      const user = users[username]
      user.roles = [...new Set([...user.roles, ORG_ADMIN_ROLE, `${ORG_ADMIN_ROLE}:${organization}`])]
      user.attributes[ORG_ADMIN_UNTIL] = [untilInstant]
    },
    revokeTimedAdmin(username) {
      delete users[username].attributes[ORG_ADMIN_UNTIL]
    },
    signIn(username, input) {
      const user = users[username]
      const amr = []
      const actions = []
      if (!user || !runFlow(copy.browserFlow, user, input, amr, actions)) return null
      for (const action of actions) {
        if (action !== 'CONFIGURE_TOTP') continue
        user.secret = randomBytes(20)
        user.used = totp(user.secret, clock.now)
      }
      return issue(user, amr)
    },
    issueDirect(username, amr) {
      return issue(users[username], amr)
    },
    refresh(token) {
      const session = sessions.get(token)
      if (!session) return null
      sessions.delete(token)
      return issue(session.user, session.amr)
    },
    end(token) {
      sessions.delete(token)
    },
    async fetch(input, init = {}) {
      const url = new URL(input)
      const auth = /^Bearer ([^\s]+)$/.exec(init.headers?.authorization ?? '')?.[1]
      if (url.pathname === `/realms/${realmName}/protocol/openid-connect/userinfo`) {
        const session = sessions.get(auth)
        return session ? Response.json({sub: session.user.sub}) : new Response(null, {status: 401})
      }
      if (!url.pathname.startsWith(`/admin/realms/${realmName}/`)) return new Response(null, {status: 404})
      if (auth !== serviceToken) return new Response(null, {status: 403})
      const rest = url.pathname.slice(`/admin/realms/${realmName}`.length)
      const rolesMatch = /^\/users\/([^/]+)\/role-mappings\/realm\/composite$/.exec(rest)
      if (rolesMatch) {
        const user = bySub(decodeURIComponent(rolesMatch[1]))
        return user
          ? Response.json(['default-roles-idpass-local', ...user.roles].map(name => ({name})))
          : new Response(null, {status: 404})
      }
      const userMatch = /^\/users\/([^/]+)$/.exec(rest)
      if (userMatch) {
        const user = bySub(decodeURIComponent(userMatch[1]))
        return user
          ? Response.json({id: user.sub, enabled: true, attributes: structuredClone(user.attributes)})
          : new Response(null, {status: 404})
      }
      if (rest.endsWith('/mappers')) {
        return Response.json(
          mappers.filter(item => rest === '/identity-provider/instances/' + item.identityProviderAlias + '/mappers'),
        )
      }
      const providerMatch = /^\/identity-provider\/instances\/([^/]+)$/.exec(rest)
      if (providerMatch) {
        const alias = decodeURIComponent(providerMatch[1])
        if (!providers.has(alias)) return new Response(null, {status: 404})
        if ((init.method ?? 'GET') === 'PUT') {
          writes.push(alias)
          providers.set(alias, JSON.parse(init.body))
          return new Response(null, {status: 204})
        }
        return Response.json(structuredClone(providers.get(alias)))
      }
      return new Response(null, {status: 404})
    },
  }

  const keycloakAdmin = new KeycloakAdmin({
    url: origin,
    realm: realmName,
    token: async () => serviceToken,
    fetch: server.fetch,
  })
  const audit = new MemoryConfigChangeLog()
  const connections = new OrganizationConnections({
    keycloak: keycloakAdmin,
    registry,
    organizationPolicies,
    secondFactor,
    audit,
    now: () => clock.now,
    timeZone: 'UTC',
  })
  const handler = organizationConnectionsHandler(connections)
  return {clock, server, audit, handler}
}

function browserAdapter(server, typed) {
  const provider = {
    authServerUrl: origin,
    realm: realmName,
    clientId: 'idpass-local',
    authenticated: false,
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
      provider.token = undefined
      provider.tokenParsed = undefined
    },
  }
  return provider
}

const call = (handler, token, {method = 'GET', path = '', body} = {}) => handler(new Request(
  'http://localhost:3000/organization/connections' + path, {
    method,
    headers: {
      ...(token ? {authorization: 'Bearer ' + token} : {}),
      ...(body !== undefined ? {'content-type': 'application/json'} : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  },
))

test('ID-P338-A İkinci doğrulamayla verilen süreli yönetici yetkisi izinli sürede çalışır', async t => {
  const {clock, server, audit, handler} = createTrial()
  const {ayse} = server.users
  const typed = []
  const provider = browserAdapter(server, typed)
  const app = new Idpass(provider, {returnTo, organizationPolicies, tabs: false, now: () => clock.now})
  t.after(() => app.close())

  // First sign-in links the authenticator app (CONFIGURE_TOTP) and does not open an authenticated session.
  typed.push(['ayse', {password: ayse.password}])
  await app.login()
  assert.ok(ayse.secret, 'İkinci doğrulama uygulaması bağlanmalı')
  assert.deepEqual(app.state, {status: 'rejected', authenticated: false})

  // Timed organization admin right is granted until UNTIL; Ayşe signs in with password + fresh OTP.
  server.grantTimedAdmin('ayse', 'kurum-a', UNTIL)
  clock.now += 30_000
  const otpCode = totp(ayse.secret, clock.now)
  typed.push(['ayse', {password: ayse.password, code: otpCode}])
  await app.login()
  assert.deepEqual(provider.tokenParsed.amr, ['pwd', 'otp'])
  assert.deepEqual(app.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(app.identity, {issuer, subject: 'a-yonetici-1'})

  // During the permitted window, listing and updating kurum-a's connection succeed.
  const listed = await call(handler, provider.token)
  assert.equal(listed.status, 200)
  const listedBody = await listed.json()
  assert.equal(listedBody.organization, 'kurum-a')
  assert.deepEqual(listedBody.connections.map(item => item.alias), ['kurum-saml'])

  // One second before UNTIL, the timed privilege still permits a write.
  clock.now = Date.parse(UNTIL) - 1_000
  const updated = await call(handler, provider.token, {
    method: 'PUT',
    path: '/kurum-saml',
    body: {displayName: 'Kurum A Süreli Giriş'},
  })
  assert.equal(updated.status, 200)
  assert.equal((await updated.json()).connection.displayName, 'Kurum A Süreli Giriş')
  assert.equal(server.providers.get('kurum-saml').displayName, 'Kurum A Süreli Giriş')
  assert.deepEqual(server.writes, ['kurum-saml'])
  assert.equal(audit.list().length, 1)
  assert.deepEqual(audit.list()[0].actor, {issuer, subject: 'a-yonetici-1'})

  // No password, OTP code, raw token or expiry field leaks into outputs.
  const serialized = JSON.stringify({listedBody, audit: audit.list(), state: app.state})
  for (const secret of [ayse.password, otpCode, provider.token, ORG_ADMIN_UNTIL]) {
    assert.equal(serialized.includes(secret), false)
  }
})

test('ID-P338-B Süre sonunda veya ikinci doğrulama eksikse açık oturum yetkiyi korumaz', async t => {
  const {clock, server, audit, handler} = createTrial()
  const {ayse} = server.users
  ayse.secret = randomBytes(20)
  ayse.used = 'onceki'
  server.grantTimedAdmin('ayse', 'kurum-a', UNTIL)

  // 1. A password-only session (without second-factor proof) cannot use the timed admin privilege,
  // even while UNTIL is still in the future.
  const passwordOnly = server.issueDirect('ayse', ['pwd'])
  assert.equal((await call(handler, passwordOnly.token)).status, 403)
  assert.equal((await call(handler, passwordOnly.token, {
    method: 'PUT',
    path: '/kurum-saml',
    body: {displayName: 'Parolayla Değişiklik'},
  })).status, 403)
  assert.deepEqual(server.writes, [])

  // 2. When OrganizationConnections enforces secondFactor: true for every timed admin,
  // a password-only token in kurum-b is also refused, while pwd + otp works only until UNTIL.
  const strictTrial = createTrial({secondFactor: true})
  const boraPwdOnly = strictTrial.server.issueDirect('bora', ['pwd'])
  assert.equal((await call(strictTrial.handler, boraPwdOnly.token)).status, 403)
  strictTrial.server.users.bora.secret = randomBytes(20)
  strictTrial.server.users.bora.used = 'onceki'
  const boraOtp = strictTrial.server.signIn('bora', {
    password: strictTrial.server.users.bora.password,
    code: totp(strictTrial.server.users.bora.secret, strictTrial.clock.now),
  })
  assert.equal((await call(strictTrial.handler, boraOtp.token)).status, 200)
  strictTrial.clock.now = Date.parse(UNTIL)
  assert.equal((await call(strictTrial.handler, boraOtp.token)).status, 403)

  // Invalid second-factor rules or missing signInMethods are refused at construction.
  const copy = structuredClone(realmTemplate)
  copy.identityProviders = imported(copy.identityProviders)
  copy.identityProviderMappers = imported(copy.identityProviderMappers)
  const reg = EnterpriseRegistry.fromRealm(copy)
  const kc = new KeycloakAdmin({url: origin, realm: realmName, token: async () => 'svc', fetch: server.fetch})
  assert.ok(new OrganizationConnections({
    keycloak: kc,
    registry: reg,
    organizationPolicies: new OrganizationPolicy(organizationPolicies),
  }))
  assert.throws(() => new OrganizationConnections({keycloak: kc, registry: reg, secondFactor: 'evet'}), /Geçersiz ikinci doğrulama kuralı/)
  assert.throws(() => new OrganizationConnections({
    keycloak: kc,
    registry: reg,
    organizationPolicies: {'kurum-a': {secondFactor: 'evet'}},
  }), /Geçersiz kurum politikası/)

  // 3. Ayşe opens a full pwd + otp session during the permitted window and confirms it works.
  const typed = [['ayse', {password: ayse.password, code: totp(ayse.secret, clock.now)}]]
  const provider = browserAdapter(server, typed)
  const app = new Idpass(provider, {returnTo, organizationPolicies, tabs: false, now: () => clock.now})
  t.after(() => app.close())

  await app.login()
  assert.equal(app.state.authenticated, true)
  assert.equal((await call(handler, provider.token)).status, 200)
  const beforeExpiry = structuredClone(server.providers.get('kurum-saml'))

  // 4. At the exact end instant and after it, the session is STILL open (and even refreshed),
  // yet every new management operation is refused with 403 and makes no change.
  for (const instant of [Date.parse(UNTIL), Date.parse(UNTIL) + 60_000]) {
    clock.now = instant
    await provider.updateToken()
    assert.equal(app.state.authenticated, true)
    assert.deepEqual(provider.tokenParsed.amr, ['pwd', 'otp'])

    const listedAfter = await call(handler, provider.token)
    assert.equal(listedAfter.status, 403)
    assert.deepEqual(await listedAfter.json(), {error: 'Yönetici yetkisinin süresi doldu'})

    const updatedAfter = await call(handler, provider.token, {
      method: 'PUT',
      path: '/kurum-saml',
      body: {displayName: 'Süre Sonrası Değişiklik'},
    })
    assert.equal(updatedAfter.status, 403)
    assert.deepEqual(await updatedAfter.json(), {error: 'Yönetici yetkisinin süresi doldu'})
  }

  assert.deepEqual(server.writes, [])
  assert.deepEqual(server.providers.get('kurum-saml'), beforeExpiry)
  assert.deepEqual(audit.list(), [])

  // 5. Explicit revocation before UNTIL also stops an already-open pwd + otp session immediately.
  const earlyTrial = createTrial()
  earlyTrial.server.users.ayse.secret = randomBytes(20)
  earlyTrial.server.users.ayse.used = 'onceki'
  earlyTrial.server.grantTimedAdmin('ayse', 'kurum-a', UNTIL)
  const earlyToken = earlyTrial.server.signIn('ayse', {
    password: earlyTrial.server.users.ayse.password,
    code: totp(earlyTrial.server.users.ayse.secret, earlyTrial.clock.now),
  }).token
  assert.equal((await call(earlyTrial.handler, earlyToken)).status, 200)
  earlyTrial.server.revokeTimedAdmin('ayse')
  const revokedRes = await call(earlyTrial.handler, earlyToken, {
    method: 'PUT',
    path: '/kurum-saml',
    body: {enabled: false},
  })
  assert.equal(revokedRes.status, 403)
  assert.deepEqual(await revokedRes.json(), {error: 'Yönetici yetkisinin süresi doldu'})
  assert.deepEqual(earlyTrial.server.writes, [])
})
