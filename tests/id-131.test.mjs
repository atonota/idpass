import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {
  Idpass,
  EnterpriseRegistry,
  ConfigChangeSummary,
  MemoryConfigChangeLog,
  IdentityConfigManager,
  IdentityConfigGateway,
  IdentityConfigPanel,
  identityConfigHandler,
} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {REDACTED, ADMIN_ROLE} from '@atonota/idpass/config-audit'
import {
  OrganizationConnections,
  organizationConnectionsHandler,
  ORG_ADMIN_ROLE,
  ORG_ADMIN_UNTIL,
} from '@atonota/idpass/org-admin'

const REALM_PATH = new URL('../keycloak.json', import.meta.url)
const REALM_TEXT = readFileSync(REALM_PATH, 'utf8')
const REALM_CONFIG = JSON.parse(REALM_TEXT)

// Stands in for Keycloak 26 inside an isolated id-131 trial space.
// Verifies passwords and TOTP codes only inside Keycloak, never in the UI or app layer.
class LocalId131Keycloak {
  adminEvents = []
  realmWrites = 0
  providerWrites = []
  failNextWrite = false
  #tokens = new Map()
  #pendingPrompt = null
  #clock

  constructor({origin, realmCopy, users, clock}) {
    this.origin = origin
    this.realm = structuredClone(realmCopy)
    this.issuer = `${origin}/realms/${this.realm.realm}`
    this.users = new Map(users.map(user => [user.id, structuredClone(user)]))
    this.providers = new Map((this.realm.identityProviders ?? []).map(item => [item.alias, structuredClone(item)]))
    this.mappers = structuredClone(this.realm.identityProviderMappers ?? [])
    this.#clock = clock
  }

  // Creates a headless keycloak-js 26 stand-in bound to this trial server's redirect flow.
  createBrowserAdapter({clientId = 'idpass-local', returnTo = 'http://localhost:5173/'}) {
    const server = this
    const adapter = {
      authServerUrl: server.origin,
      realm: server.realm.realm,
      clientId,
      authenticated: false,
      token: undefined,
      tokenParsed: undefined,
      idTokenParsed: undefined,
      async init() { return adapter.authenticated },
      login(options = {}) {
        return new Promise((resolve, reject) => {
          server.#pendingPrompt = {adapter, clientId, returnTo, options, resolve, reject}
        })
      },
      async logout() {
        if (adapter.token) server.#tokens.delete(adapter.token)
        adapter.authenticated = false
        adapter.token = undefined
        adapter.tokenParsed = undefined
        adapter.idTokenParsed = undefined
      },
      async updateToken(minValidity = 30) {
        if (!adapter.token || !server.#tokens.has(adapter.token)) throw new Error('session_expired')
        const nowSec = Math.floor(server.#clock.now / 1000)
        if (adapter.tokenParsed && (minValidity < 0 || adapter.tokenParsed.exp - nowSec <= minValidity)) {
          const nextExp = nowSec + (server.realm.ssoSessionIdleTimeout ?? 300)
          adapter.tokenParsed = {...adapter.tokenParsed, exp: nextExp}
          if (adapter.idTokenParsed) adapter.idTokenParsed = {...adapter.idTokenParsed, exp: nextExp}
          return true
        }
        return false
      },
      clearToken() {
        if (adapter.token) server.#tokens.delete(adapter.token)
        const wasAuthenticated = adapter.authenticated
        adapter.authenticated = false
        adapter.token = undefined
        adapter.tokenParsed = undefined
        adapter.idTokenParsed = undefined
        if (wasAuthenticated) adapter.onAuthLogout?.()
      },
    }
    return adapter
  }

  // Simulates the person completing the Keycloak-hosted login + OTP screen after redirect.
  completeRedirectLogin({email, password, otp}) {
    const prompt = this.#pendingPrompt
    this.#pendingPrompt = null
    assert.ok(prompt, 'giriş yönlendirmesi başlatılmış olmalı')
    const user = [...this.users.values()].find(candidate => candidate.email === email && candidate.enabled !== false)
    if (!user || user.password !== password) {
      prompt.reject({error: 'access_denied'})
      return
    }
    const requiresOtp = (user.roles ?? []).includes(ADMIN_ROLE)
    if (requiresOtp && (!user.otpCode || user.otpCode !== otp)) {
      prompt.reject({error: 'invalid_grant'})
      return
    }
    const nowSec = Math.floor(this.#clock.now / 1000)
    const amr = requiresOtp ? ['pwd', 'otp'] : ['pwd']
    const acr = requiresOtp ? '2' : '1'
    const claims = {
      iss: this.issuer,
      sub: user.id,
      aud: prompt.clientId,
      azp: prompt.clientId,
      iat: nowSec,
      auth_time: nowSec,
      exp: nowSec + (this.realm.ssoSessionIdleTimeout ?? 300),
      amr,
      acr,
      email: user.email,
      email_verified: true,
      realm_access: {roles: [...(user.roles ?? [])]},
      ...(user.attributes?.idp_tenant?.[0] ? {idp_tenant: user.attributes.idp_tenant[0]} : {}),
    }
    const sessionToken = this.#jwt({...claims, jti: `kc-at-${user.id}-${this.#tokens.size + 1}`})
    this.#tokens.set(sessionToken, {subject: user.id, sessionId: `kc-sid-${user.id}`})
    prompt.adapter.authenticated = true
    prompt.adapter.token = sessionToken
    prompt.adapter.tokenParsed = structuredClone(claims)
    prompt.adapter.idTokenParsed = structuredClone({...claims, typ: 'ID'})
    prompt.resolve()
  }

  // Direct token helper for server-level negative tests (disabled users, forged tokens, org admins).
  issueTokenFor(subject) {
    const token = this.#jwt({iss: this.issuer, sub: subject, amr: ['pwd'], jti: `kc-direct-${subject}-${this.#tokens.size + 1}`})
    this.#tokens.set(token, {subject, sessionId: `kc-sid-${subject}`})
    return token
  }

  // Keycloak access tokens are signed JWTs. The management server reads amr only after userinfo accepts one.
  #jwt(claims) {
    const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
    return `${part({alg: 'RS256', typ: 'JWT'})}.${part(claims)}.imza-${this.#tokens.size + 1}`
  }

  #recordAdminEvent(resourceType, resourcePath, representation) {
    if (!this.realm.adminEventsEnabled) return
    const event = {
      id: `adm-ev-${this.adminEvents.length + 1}`,
      time: this.#clock.now,
      realmId: this.realm.realm,
      operationType: 'UPDATE',
      resourceType,
      resourcePath,
    }
    // Keycloak includes raw representation only when adminEventsDetailsEnabled is true.
    if (this.realm.adminEventsDetailsEnabled) {
      event.representation = JSON.stringify(representation)
    }
    this.adminEvents.push(event)
  }

  fetch = async (input, init = {}) => {
    const url = new URL(input)
    const auth = (init.headers?.authorization ?? init.headers?.Authorization ?? '').replace(/^Bearer /, '')
    const realmName = this.realm.realm

    if (url.pathname === `/realms/${realmName}/protocol/openid-connect/userinfo`) {
      const session = this.#tokens.get(auth)
      const user = session ? this.users.get(session.subject) : null
      if (!user || user.enabled === false) return new Response(null, {status: 401})
      return Response.json({sub: user.id})
    }

    const prefix = `/admin/realms/${realmName}`
    if (url.pathname !== prefix && !url.pathname.startsWith(prefix + '/')) {
      return new Response(null, {status: 404})
    }
    if (auth !== this.serviceToken) return new Response(null, {status: 403})

    const rest = url.pathname.slice(prefix.length)
    const method = init.method ?? 'GET'

    if (rest === '' || rest === '/') {
      if (method === 'GET') {
        const snapshot = structuredClone(this.realm)
        snapshot.identityProviders = [...this.providers.values()].map(item => structuredClone(item))
        return Response.json(snapshot)
      }
      if (method === 'PUT') {
        if (this.failNextWrite) {
          this.failNextWrite = false
          return new Response(null, {status: 500})
        }
        const updated = JSON.parse(init.body)
        this.realm = structuredClone(updated)
        this.realmWrites += 1
        this.#recordAdminEvent('REALM', 'realm', updated)
        return new Response(null, {status: 204})
      }
    }

    if (rest === '/admin-events' && method === 'GET') {
      const first = Number(url.searchParams.get('first') ?? 0)
      const max = Number(url.searchParams.get('max') ?? 100)
      return Response.json(this.adminEvents.slice(first, first + max))
    }

    const roleMatch = /^\/users\/([^/]+)\/role-mappings\/realm\/composite$/.exec(rest)
    if (roleMatch && method === 'GET') {
      const user = this.users.get(decodeURIComponent(roleMatch[1]))
      return user ? Response.json((user.roles ?? []).map(name => ({name}))) : new Response(null, {status: 404})
    }

    const userMatch = /^\/users\/([^/]+)$/.exec(rest)
    if (userMatch && method === 'GET') {
      const user = this.users.get(decodeURIComponent(userMatch[1]))
      if (!user) return new Response(null, {status: 404})
      return Response.json({
        id: user.id,
        username: user.email,
        enabled: user.enabled !== false,
        attributes: structuredClone(user.attributes ?? {}),
      })
    }

    const mapperMatch = /^\/identity-providers\/instances\/([^/]+)\/mappers$/.exec(rest)
    if (mapperMatch && method === 'GET') {
      const alias = decodeURIComponent(mapperMatch[1])
      return Response.json(this.mappers.filter(item => item.identityProviderAlias === alias))
    }

    const providerMatch = /^\/identity-providers\/instances\/([^/]+)$/.exec(rest)
    if (providerMatch) {
      const alias = decodeURIComponent(providerMatch[1])
      if (!this.providers.has(alias)) return new Response(null, {status: 404})
      if (method === 'GET') {
        return Response.json(structuredClone(this.providers.get(alias)))
      }
      if (method === 'PUT') {
        if (this.failNextWrite) {
          this.failNextWrite = false
          return new Response(null, {status: 500})
        }
        const updated = JSON.parse(init.body)
        this.providers.set(alias, structuredClone(updated))
        this.providerWrites.push(alias)
        this.#recordAdminEvent('IDENTITY_PROVIDER', `identity-providers/instances/${alias}`, updated)
        return new Response(null, {status: 204})
      }
    }

    return new Response(null, {status: 404})
  }
}

// Opens a dedicated, fully isolated trial space for id-131 scenarios.
function openId131Trial(spaceName, {authorize, initialProviders} = {}) {
  const clock = {now: Date.UTC(2026, 11, 23, 10, 0, 0)}
  const origin = 'http://localhost:8080'
  const apiEndpoint = `http://localhost:3000/${spaceName}/admin/identity-config`
  const apiBase = `/${spaceName}/admin/identity-config`
  const returnTo = 'http://localhost:5173/'

  const realmCopy = structuredClone(REALM_CONFIG)
  // Resolve local trial SAML entity/attribute placeholders on the isolated copy only.
  const saml = realmCopy.identityProviders.find(item => item.alias === 'kurum-saml')
  if (saml) {
    saml.config.idpEntityId = 'https://kurum-a.invalid/saml'
    saml.config.singleSignOnServiceUrl = 'https://kurum-a.invalid/saml/sso'
  }
  const samlMapper = realmCopy.identityProviderMappers.find(item => item.identityProviderAlias === 'kurum-saml')
  if (samlMapper) samlMapper.config['attribute.value'] = 'kurum-a'

  if (initialProviders) initialProviders(realmCopy)

  const adminSubject = `yonetici-${spaceName}`
  const adminPassword = `Parola-${spaceName}-Gizli!91`
  const adminOtp = spaceName === 'id-131-a' ? '739184' : '518263'
  const serviceToken = `svc-token-${spaceName}-gizli`

  const keycloakServer = new LocalId131Keycloak({
    origin,
    realmCopy,
    clock,
    users: [
      {
        id: adminSubject,
        email: `${adminSubject}@id-131.example.test`,
        password: adminPassword,
        otpCode: adminOtp,
        enabled: true,
        roles: [ADMIN_ROLE],
      },
      {
        id: `uye-${spaceName}`,
        email: `uye-${spaceName}@id-131.example.test`,
        password: `Uye-${spaceName}-Parola!12`,
        enabled: true,
        roles: [],
      },
      {
        id: `kurum-yonetici-${spaceName}`,
        email: `kurum-${spaceName}@id-131.example.test`,
        password: `Kurum-${spaceName}-Parola!34`,
        enabled: true,
        roles: [ORG_ADMIN_ROLE, `${ORG_ADMIN_ROLE}:kurum-a`],
        attributes: {
          idp_tenant: ['kurum-a'],
          [ORG_ADMIN_UNTIL]: ['2026-12-31T23:59:59.000Z'],
        },
      },
    ],
  })
  keycloakServer.serviceToken = serviceToken

  const keycloakAdmin = new KeycloakAdmin({
    url: origin,
    realm: realmCopy.realm,
    token: async () => serviceToken,
    fetch: keycloakServer.fetch,
  })
  const store = new MemoryConfigChangeLog()
  const manager = new IdentityConfigManager({
    keycloak: keycloakAdmin,
    store,
    authorize,
    now: () => clock.now,
    timeZone: 'UTC',
    idPrefix: spaceName,
  })
  const handler = identityConfigHandler(manager, {base: apiBase})

  const browserAdapter = keycloakServer.createBrowserAdapter({returnTo})
  const auth = new Idpass(browserAdapter, {returnTo, tabs: false, now: () => clock.now})
  const gateway = new IdentityConfigGateway(browserAdapter, {
    endpoint: apiEndpoint,
    fetch: (url, init) => handler(new Request(url, init)),
  })
  const panel = new IdentityConfigPanel(auth, gateway)

  async function signInAdmin() {
    const loginPromise = auth.login()
    await new Promise(resolve => setImmediate(resolve))
    keycloakServer.completeRedirectLogin({
      email: `${adminSubject}@id-131.example.test`,
      password: adminPassword,
      otp: adminOtp,
    })
    await loginPromise
    assert.equal(auth.state.status, 'authenticated')
    assert.deepEqual(auth.identity, {issuer: keycloakAdmin.issuer, subject: adminSubject})
  }

  return {
    spaceName,
    clock,
    origin,
    apiEndpoint,
    adminSubject,
    adminPassword,
    adminOtp,
    serviceToken,
    keycloakServer,
    keycloakAdmin,
    store,
    manager,
    handler,
    browserAdapter,
    auth,
    gateway,
    panel,
    signInAdmin,
    close() { auth.close() },
  }
}

// Track store reference from A purely to assert zero shared state with B.
const observedSpaces = new Set()

test('id-131.test.mjs#bir: ID-131-A ayarlı oturum süresi değişimi eski ve yeni süreyle yöneticiye eşlenerek kaydedilir', async t => {
  const trialA = openId131Trial('id-131-a')
  t.after(() => trialA.close())
  observedSpaces.add(trialA.store)

  assert.equal(trialA.keycloakServer.realm.ssoSessionIdleTimeout, 300)
  assert.equal(trialA.keycloakServer.realm.actionTokenGeneratedByUserLifespan, 900)

  await trialA.signInAdmin()

  // Headless UI panel refuses any direct login credential fields.
  await assert.rejects(
    trialA.panel.updateRealm({ssoSessionIdleTimeout: 600, password: trialA.adminPassword}),
    TypeError,
  )

  // Step 1: Change configured session idle timeout from 300s (keycloak.json default) to 900s.
  const firstRecord = await trialA.panel.updateRealm({ssoSessionIdleTimeout: 900})
  assert.equal(trialA.keycloakServer.realm.ssoSessionIdleTimeout, 900)
  assert.deepEqual(firstRecord, {
    id: 'id-131-a-1',
    time: '2026-12-23T10:00:00.000Z',
    when: '23 Aralık 2026 Çarşamba 10:00',
    actor: {
      issuer: 'http://localhost:8080/realms/idpass-local',
      subject: 'yonetici-id-131-a',
    },
    target: {kind: 'realm', realm: 'idpass-local'},
    changes: [
      {
        setting: 'ssoSessionIdleTimeout',
        redacted: false,
        previous: 300,
        next: 900,
      },
    ],
  })

  // Step 2: Advance clock and change session idle timeout (900 -> 1800) + max lifespan (unset -> 36000).
  trialA.clock.now += 5 * 60_000
  const secondRecord = await trialA.panel.updateRealm({
    ssoSessionIdleTimeout: 1800,
    ssoSessionMaxLifespan: 36000,
  })
  assert.equal(trialA.keycloakServer.realm.ssoSessionIdleTimeout, 1800)
  assert.equal(trialA.keycloakServer.realm.ssoSessionMaxLifespan, 36000)
  assert.deepEqual(secondRecord.actor, {
    issuer: 'http://localhost:8080/realms/idpass-local',
    subject: 'yonetici-id-131-a',
  })
  assert.deepEqual(secondRecord.changes, [
    {setting: 'ssoSessionIdleTimeout', redacted: false, previous: 900, next: 1800},
    {setting: 'ssoSessionMaxLifespan', redacted: false, previous: null, next: 36000},
  ])

  // Both old and new durations are traceable in newest-first order through the headless UI and HTTP endpoint.
  assert.equal(trialA.panel.state.status, 'ready')
  assert.equal(trialA.panel.state.entries.length, 2)
  assert.deepEqual(
    trialA.panel.state.entries.map(entry => entry.changes[0]),
    [
      {setting: 'ssoSessionIdleTimeout', redacted: false, previous: 900, next: 1800},
      {setting: 'ssoSessionIdleTimeout', redacted: false, previous: 300, next: 900},
    ],
  )

  const historyRes = await trialA.handler(new Request(`${trialA.apiEndpoint}/history?setting=ssoSessionIdleTimeout`, {
    headers: {authorization: `Bearer ${trialA.browserAdapter.token}`},
  }))
  assert.equal(historyRes.status, 200)
  assert.equal(historyRes.headers.get('cache-control'), 'no-store')
  const historyBody = await historyRes.json()
  assert.equal(historyBody.entries.length, 2)

  // Invalid or no-op session duration updates are rejected without mutating Keycloak or adding audit rows.
  for (const invalid of [
    {ssoSessionIdleTimeout: 1800}, // unchanged
    {ssoSessionIdleTimeout: 0},
    {ssoSessionIdleTimeout: -60},
    {ssoSessionIdleTimeout: '900'},
    {ssoSessionIdleTimeout: 50000}, // exceeds ssoSessionMaxLifespan (36000)
  ]) {
    await assert.rejects(trialA.panel.updateRealm(invalid), {code: 'INVALID_CONFIG'})
  }
  assert.equal(trialA.keycloakServer.realmWrites, 2)
  assert.equal(trialA.store.list().length, 2)

  // No login password, OTP code, session ID, access token or service token enters the audit records.
  const serialized = JSON.stringify({
    entries: trialA.store.list(),
    uiState: trialA.panel.state,
    httpHistory: historyBody,
  })
  for (const forbidden of [
    trialA.adminPassword,
    trialA.adminOtp,
    trialA.serviceToken,
    trialA.browserAdapter.token,
    'kc-sid-',
  ]) {
    assert.equal(serialized.includes(forbidden), false, `gizli oturum bilgisi sızmamalı: ${forbidden}`)
  }

  // Reference keycloak.json file on disk is untouched.
  assert.equal(readFileSync(REALM_PATH, 'utf8'), REALM_TEXT)
})

test('id-131.test.mjs#iki: ID-131-B sağlayıcı sırrı değişimi ayrı alanda sınanır ve gizli değerler geçmişe girmez', async t => {
  const oldGoogleSecret = 'eski-google-istemci-sirri-ZZ-131B'
  const newGoogleSecret = 'yeni-google-istemci-sirri-ZZ-131B'
  const oldSamlCert = 'MIIB-eski-saml-imza-sertifikasi-ZZ-131B'
  const newSamlCert = 'MIIB-yeni-saml-imza-sertifikasi-ZZ-131B'

  const trialB = openId131Trial('id-131-b', {
    initialProviders(realmCopy) {
      const google = realmCopy.identityProviders.find(item => item.alias === 'google')
      google.config.clientSecret = oldGoogleSecret
      const saml = realmCopy.identityProviders.find(item => item.alias === 'kurum-saml')
      saml.config.signingCertificate = oldSamlCert
    },
  })
  t.after(() => trialB.close())

  // Strict isolation from ID-131-A: separate store, starts empty, no ID-131-A duration change exists here.
  assert.equal(observedSpaces.has(trialB.store), false)
  assert.deepEqual(trialB.store.list(), [])
  assert.equal(trialB.keycloakServer.realm.ssoSessionIdleTimeout, 300)

  await trialB.signInAdmin()

  // 1. Rotate Google identity provider clientSecret through the product entry point.
  const secretEntry = await trialB.panel.updateProvider('google', {
    config: {clientSecret: newGoogleSecret},
  })

  // Keycloak received the new secret for real broker authentication.
  assert.equal(trialB.keycloakServer.providers.get('google').config.clientSecret, newGoogleSecret)

  // The audit entry links the change to the administrator ({issuer, subject}) and masks old & new secrets.
  assert.deepEqual(secretEntry, {
    id: 'id-131-b-1',
    time: '2026-12-23T10:00:00.000Z',
    when: '23 Aralık 2026 Çarşamba 10:00',
    actor: {
      issuer: 'http://localhost:8080/realms/idpass-local',
      subject: 'yonetici-id-131-b',
    },
    target: {kind: 'identity-provider', realm: 'idpass-local', alias: 'google'},
    changes: [
      {
        setting: 'config.clientSecret',
        redacted: true,
        previous: REDACTED,
        next: REDACTED,
      },
    ],
  })

  // 2. Rotate SAML signingCertificate alongside a safe non-secret setting (displayName) via HTTP PUT.
  trialB.clock.now += 60_000
  const putRes = await trialB.handler(new Request(`${trialB.apiEndpoint}/providers/kurum-saml`, {
    method: 'PUT',
    headers: {
      authorization: `Bearer ${trialB.browserAdapter.token}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      displayName: 'Kurum SAML Yeni',
      config: {signingCertificate: newSamlCert},
    }),
  }))
  assert.equal(putRes.status, 200)
  const putBody = await putRes.json()
  assert.equal(trialB.keycloakServer.providers.get('kurum-saml').config.signingCertificate, newSamlCert)
  assert.deepEqual(putBody.entry.changes, [
    {setting: 'displayName', redacted: false, previous: 'Kurumsal giriş', next: 'Kurum SAML Yeni'},
    {setting: 'config.signingCertificate', redacted: true, previous: REDACTED, next: REDACTED},
  ])

  // Masked placeholder asterisks or empty secrets are refused before reaching Keycloak.
  for (const badSecret of ['**********', '   ', '']) {
    await assert.rejects(
      trialB.panel.updateProvider('google', {config: {clientSecret: badSecret}}),
      {code: 'INVALID_CONFIG'},
    )
  }
  assert.equal(trialB.keycloakServer.providers.get('google').config.clientSecret, newGoogleSecret)

  // If Keycloak fails during secret rotation, no false change entry is recorded and no secret leaks in errors.
  trialB.keycloakServer.failNextWrite = true
  const unreleasedSecret = 'yazilmayan-gizli-sir-ZZ-131B'
  await assert.rejects(
    trialB.panel.updateProvider('google', {config: {clientSecret: unreleasedSecret}}),
    error => !String(error?.message).includes(unreleasedSecret),
  )
  assert.equal(trialB.store.list().length, 2)

  // Refresh panel and inspect every stored, returned and logged structure.
  await trialB.panel.load()
  const historyRes = await trialB.handler(new Request(`${trialB.apiEndpoint}/history`, {
    headers: {authorization: `Bearer ${trialB.browserAdapter.token}`},
  }))
  const historyBody = await historyRes.json()
  const kcAdminEvents = await trialB.keycloakAdmin.adminEvents()
  assert.equal(kcAdminEvents.length, 2)

  const everything = JSON.stringify({
    store: trialB.store.list(),
    panelState: trialB.panel.state,
    putBody,
    historyBody,
    kcAdminEvents,
  })

  for (const secret of [
    oldGoogleSecret,
    newGoogleSecret,
    oldSamlCert,
    newSamlCert,
    unreleasedSecret,
    trialB.adminPassword,
    trialB.adminOtp,
    trialB.serviceToken,
    trialB.browserAdapter.token,
    'vault.',
    'id-131-a',
  ]) {
    assert.equal(everything.includes(secret), false, `gizli değer geçmişe veya yanıta girmemeli: ${secret}`)
  }

  // Even a direct store write attempt carrying a non-redacted value on a redacted item is rejected.
  assert.throws(() => trialB.store.append({
    id: 'bozuk-kayit',
    time: '2026-12-23T10:05:00.000Z',
    when: '23 Aralık 2026 Çarşamba 10:05',
    actor: {issuer: trialB.keycloakAdmin.issuer, subject: trialB.adminSubject},
    target: {kind: 'identity-provider', realm: 'idpass-local', alias: 'google'},
    changes: [{setting: 'config.clientSecret', redacted: true, previous: oldGoogleSecret, next: REDACTED}],
  }), TypeError)

  // Signing out clears headless UI state immediately.
  await trialB.auth.logout()
  assert.deepEqual(trialB.panel.state, {status: 'idle', entries: []})
})

test('Giriş ile uygulama yetkisi ayrı denetlenir, kurum bağlantısı değişimi kaydedilir ve keycloak.json ayarları tamdır', async t => {
  let appAllowsAdmin = false
  const trial = openId131Trial('id-131-policy', {
    authorize: (identity, operation) => appAllowsAdmin &&
      identity.issuer === 'http://localhost:8080/realms/idpass-local' &&
      typeof operation?.action === 'string',
  })
  t.after(() => trial.close())

  // 1. Unauthenticated or unknown token -> 401.
  const noAuth = await trial.handler(new Request(`${trial.apiEndpoint}/realm`, {
    method: 'PUT',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({ssoSessionIdleTimeout: 600}),
  }))
  assert.equal(noAuth.status, 401)

  const badAuth = await trial.handler(new Request(`${trial.apiEndpoint}/history`, {
    headers: {authorization: 'Bearer gecersiz-anahtar'},
  }))
  assert.equal(badAuth.status, 401)

  // 2. Signed-in regular member (valid Keycloak token, lacks idpass-admin role) -> 403.
  const memberToken = trial.keycloakServer.issueTokenFor('uye-id-131-policy')
  const memberAttempt = await trial.handler(new Request(`${trial.apiEndpoint}/realm`, {
    method: 'PUT',
    headers: {authorization: `Bearer ${memberToken}`, 'content-type': 'application/json'},
    body: JSON.stringify({ssoSessionIdleTimeout: 600}),
  }))
  assert.equal(memberAttempt.status, 403)

  // 3. Signed-in Keycloak admin when application-owned authorization denies -> 403.
  await trial.signInAdmin()
  await assert.rejects(trial.panel.updateRealm({ssoSessionIdleTimeout: 600}), {code: 'FORBIDDEN'})
  assert.equal(trial.keycloakServer.realm.ssoSessionIdleTimeout, 300)
  assert.deepEqual(trial.store.list(), [])

  // 4. Forged actor fields and attempts to weaken audit/TLS protections are rejected.
  appAllowsAdmin = true
  for (const forbiddenBody of [
    {ssoSessionIdleTimeout: 600, subject: 'baska-yonetici'},
    {adminEventsDetailsEnabled: true},
    {adminEventsEnabled: false},
    {eventsEnabled: false},
    {sslRequired: 'none'},
  ]) {
    const refused = await trial.handler(new Request(`${trial.apiEndpoint}/realm`, {
      method: 'PUT',
      headers: {
        authorization: `Bearer ${trial.browserAdapter.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(forbiddenBody),
    }))
    assert.equal(refused.status, 400)
  }
  assert.equal(trial.store.list().length, 0)

  // 5. OrganizationConnections records SAML connection updates into the shared audit log without secrets.
  const registry = EnterpriseRegistry.fromRealm(trial.keycloakServer.realm)
  const orgConnections = new OrganizationConnections({
    keycloak: trial.keycloakAdmin,
    registry,
    audit: trial.store,
    now: () => trial.clock.now,
    timeZone: 'UTC',
  })
  const orgHandler = organizationConnectionsHandler(orgConnections)
  const orgAdminToken = trial.keycloakServer.issueTokenFor('kurum-yonetici-id-131-policy')
  const orgRes = await orgHandler(new Request('http://localhost:3000/organization/connections/kurum-saml', {
    method: 'PUT',
    headers: {authorization: `Bearer ${orgAdminToken}`, 'content-type': 'application/json'},
    body: JSON.stringify({singleSignOnServiceUrl: 'https://kurum-a.invalid/saml/sso-v2'}),
  }))
  assert.equal(orgRes.status, 200)
  const [orgEntry] = trial.store.list()
  assert.deepEqual(orgEntry.actor, {
    issuer: 'http://localhost:8080/realms/idpass-local',
    subject: 'kurum-yonetici-id-131-policy',
  })
  assert.deepEqual(orgEntry.target, {
    kind: 'identity-provider',
    realm: 'idpass-local',
    alias: 'kurum-saml',
    organization: 'kurum-a',
  })
  assert.deepEqual(orgEntry.changes, [{
    setting: 'config.singleSignOnServiceUrl',
    redacted: false,
    previous: 'https://kurum-a.invalid/saml/sso',
    next: 'https://kurum-a.invalid/saml/sso-v2',
  }])

  // 6. Full-realm snapshot comparison redacts provider vault secrets while showing duration changes.
  const snapBefore = structuredClone(REALM_CONFIG)
  const snapAfter = structuredClone(REALM_CONFIG)
  snapAfter.ssoSessionIdleTimeout = 720
  snapAfter.identityProviders.find(item => item.alias === 'microsoft').config.clientSecret = 'yeni-ms-sir-999'
  assert.deepEqual(ConfigChangeSummary.forRealm(snapBefore, snapAfter), [
    {
      setting: 'identityProviders.microsoft.config.clientSecret',
      redacted: true,
      previous: REDACTED,
      next: REDACTED,
    },
    {
      setting: 'ssoSessionIdleTimeout',
      redacted: false,
      previous: 300,
      next: 720,
    },
  ])

  // 7. Reference keycloak.json declares admin event auditing without raw representations.
  assert.equal(REALM_CONFIG.adminEventsEnabled, true)
  assert.equal(REALM_CONFIG.adminEventsDetailsEnabled, false)
  assert.ok(REALM_CONFIG.roles.realm.some(role => role.name === ADMIN_ROLE))
  const serviceClient = REALM_CONFIG.clients.find(item => item.clientId === 'idpass-config-admin')
  assert.equal(serviceClient?.publicClient, false)
  assert.equal(serviceClient?.serviceAccountsEnabled, true)
  const serviceUser = REALM_CONFIG.users.find(item => item.serviceAccountClientId === 'idpass-config-admin')
  for (const requiredRole of ['view-realm', 'manage-realm', 'view-identity-providers', 'manage-identity-providers']) {
    assert.ok(serviceUser?.clientRoles?.['realm-management']?.includes(requiredRole), requiredRole)
  }
})
