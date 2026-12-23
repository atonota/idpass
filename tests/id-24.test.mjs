import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createServer} from 'node:http'
import test from 'node:test'
import {
  AccountClosureNotifier,
  Idpass,
  KeycloakClosedAccountSessions,
  LogoutReceiver,
  ProtectedPage,
} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const authServerUrl = 'http://localhost:8080'
const issuer = `${authServerUrl}/realms/${realm.realm}`
const ORG_FIRST = '11111111-1111-4111-8111-111111111111'
const ORG_SECOND = '22222222-2222-4222-8222-222222222222'

const signingKeysPromise = (async () => {
  const pair = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  )
  const publicJwk = await globalThis.crypto.subtle.exportKey('jwk', pair.publicKey)
  return {
    privateKey: pair.privateKey,
    kid: 'realm-sig-id24',
    jwks: {
      keys: [{
        kty: 'RSA',
        kid: 'realm-sig-id24',
        use: 'sig',
        alg: 'RS256',
        n: publicJwk.n,
        e: publicJwk.e,
      }],
    },
  }
})()

function decodeJwtPayload(jwt) {
  const parts = jwt.split('.')
  assert.equal(parts.length, 3)
  return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
}

// Application-owned package authorization kept strictly separate from Keycloak sign-in.
class ApplicationWorkspace {
  #grants = new Map()

  grant({issuer: userIssuer, subject}, plan) {
    this.#grants.set(`${userIssuer}|${subject}`, plan)
  }

  hasAccess(identity, requiredPlan) {
    if (!identity) return false
    return this.#grants.get(`${identity.issuer}|${identity.subject}`) === requiredPlan
  }
}

// In-memory Keycloak 26 stand-in exposing OIDC certs, keycloak-js adapters, and Admin REST user/session endpoints.
class LocalKeycloak {
  #keys
  #clients = new Map()
  #users = new Map()
  #sessions = new Map()
  #tokens = new Map()
  #endpoints = new Map()
  #serviceToken = 'svc-view-users-secret-token'
  #seq = 0
  nowMs = Date.now()
  httpDeliveries = []
  adminRequests = []

  constructor(keys, extraClients = []) {
    this.#keys = keys
    for (const client of [...realm.clients, ...extraClients]) {
      this.#clients.set(client.clientId, {
        ...client,
        uuid: `client-uuid-${client.clientId}`,
      })
    }
  }

  get serviceToken() { return this.#serviceToken }

  createUser({email, organization = null, roles = [], enabled = true}) {
    const id = `00000000-0000-4000-8000-${String(++this.#seq).padStart(12, '0')}`
    const record = {
      id,
      username: email,
      email,
      emailVerified: true,
      enabled,
      firstName: 'Deneme',
      lastName: 'Kullanici',
      roles: [...roles],
      attributes: organization ? {idp_tenant: [organization]} : {},
    }
    this.#users.set(id, record)
    return Object.freeze({issuer, subject: id, email, organization})
  }

  closeUserDirect(subject) {
    const user = this.#users.get(subject)
    assert.ok(user, `unknown user ${subject}`)
    user.enabled = false
  }

  createSsoSession(subject) {
    const user = this.#users.get(subject)
    assert.ok(user && user.enabled, 'active user is required to open a session')
    const sid = `sso-id24-${++this.#seq}`
    this.#sessions.set(sid, {
      id: sid,
      userId: subject,
      active: true,
      clients: new Map(),
    })
    return sid
  }

  injectSessionClient(sid, clientId) {
    const session = this.#sessions.get(sid)
    const client = this.#clients.get(clientId)
    assert.ok(session && client)
    session.clients.set(client.uuid, client.clientId)
  }

  registerReceiver(logoutUrl, handler) {
    this.#endpoints.set(logoutUrl, handler)
  }

  isSessionActive(sid) {
    const session = this.#sessions.get(sid)
    if (!session || !session.active) return false
    const user = this.#users.get(session.userId)
    return Boolean(user && user.enabled)
  }

  #authorizeAdmin(headers, requiredRole) {
    const rawAuth = typeof headers?.get === 'function'
      ? headers.get('authorization')
      : (headers?.authorization ?? headers?.Authorization)
    if (typeof rawAuth !== 'string' || !rawAuth.startsWith('Bearer ')) return 401
    const token = rawAuth.slice('Bearer '.length)
    if (token === this.#serviceToken) {
      return requiredRole === 'view-users' ? 200 : 403
    }
    const callerId = this.#tokens.get(token)
    const caller = callerId ? this.#users.get(callerId) : null
    if (!caller || !caller.enabled) return 401
    if (!caller.roles.includes(requiredRole) && !caller.roles.includes('manage-users')) return 403
    return 200
  }

  fetch = async (rawUrl, init = {}) => {
    const url = new URL(String(rawUrl))
    const method = (init.method ?? 'GET').toUpperCase()

    if (url.href === `${issuer}/protocol/openid-connect/certs` && method === 'GET') {
      return {
        ok: true,
        status: 200,
        json: async () => this.#keys.jwks,
      }
    }

    if (this.#endpoints.has(url.href)) {
      const handler = this.#endpoints.get(url.href)
      const bodyText = typeof init.body === 'string' ? init.body : String(init.body ?? '')
      const params = new URLSearchParams(bodyText)
      const rawToken = params.get('logout_token')
      const decoded = rawToken ? decodeJwtPayload(rawToken) : null
      this.httpDeliveries.push({
        logoutUrl: url.href,
        method,
        aud: decoded?.aud,
        sid: decoded?.sid,
        sub: decoded?.sub,
      })
      return handler({
        method,
        url: url.href,
        headers: init.headers,
        body: bodyText,
      })
    }

    const userMatch = url.pathname.match(/^\/admin\/realms\/([^/]+)\/users\/([^/]+)$/)
    if (userMatch && decodeURIComponent(userMatch[1]) === realm.realm) {
      this.adminRequests.push(`${method} ${url.pathname}`)
      const targetId = decodeURIComponent(userMatch[2])
      const role = method === 'GET' ? 'view-users' : 'manage-users'
      const authStatus = this.#authorizeAdmin(init.headers, role)
      if (authStatus !== 200) return {ok: false, status: authStatus, json: async () => ({})}
      const user = this.#users.get(targetId)
      if (!user) return {ok: false, status: 404, json: async () => ({})}
      if (method === 'GET') {
        const {roles, ...publicView} = user
        return {ok: true, status: 200, json: async () => structuredClone(publicView)}
      }
      if (method === 'PUT') {
        const patch = JSON.parse(init.body)
        if (typeof patch.enabled === 'boolean') user.enabled = patch.enabled
        return {ok: true, status: 204, json: async () => null}
      }
      return {ok: false, status: 405, json: async () => ({})}
    }

    const sessionsMatch = url.pathname.match(/^\/admin\/realms\/([^/]+)\/users\/([^/]+)\/sessions$/)
    if (sessionsMatch && decodeURIComponent(sessionsMatch[1]) === realm.realm && method === 'GET') {
      this.adminRequests.push(`${method} ${url.pathname}`)
      const authStatus = this.#authorizeAdmin(init.headers, 'view-users')
      if (authStatus !== 200) return {ok: false, status: authStatus, json: async () => ({})}
      const targetId = decodeURIComponent(sessionsMatch[2])
      if (!this.#users.has(targetId)) return {ok: false, status: 404, json: async () => ({})}
      const userSessions = [...this.#sessions.values()]
        .filter(session => session.active && session.userId === targetId)
        .map(session => ({
          id: session.id,
          userId: session.userId,
          start: this.nowMs - 30_000,
          lastAccess: this.nowMs,
          clients: Object.fromEntries(session.clients.entries()),
        }))
      return {ok: true, status: 200, json: async () => userSessions}
    }

    const deleteSessionMatch = url.pathname.match(/^\/admin\/realms\/([^/]+)\/sessions\/([^/]+)$/)
    if (deleteSessionMatch && decodeURIComponent(deleteSessionMatch[1]) === realm.realm && method === 'DELETE') {
      this.adminRequests.push(`${method} ${url.pathname}`)
      const authStatus = this.#authorizeAdmin(init.headers, 'manage-users')
      if (authStatus !== 200) return {ok: false, status: authStatus, json: async () => ({})}
      const sid = decodeURIComponent(deleteSessionMatch[2])
      const existing = this.#sessions.get(sid)
      if (!existing) return {ok: false, status: 404, json: async () => ({})}
      existing.active = false
      this.#sessions.delete(sid)
      return {ok: true, status: 204, json: async () => null}
    }

    return {ok: false, status: 404, json: async () => ({})}
  }

  adapter(clientId, ssoSessionId) {
    const clientConfig = this.#clients.get(clientId)
    assert.ok(clientConfig, `unknown client ${clientId}`)
    const server = this
    const adapter = {
      authServerUrl,
      realm: realm.realm,
      clientId,
      authenticated: false,
      sessionId: undefined,
      token: undefined,
      tokenParsed: undefined,
      idTokenParsed: undefined,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.ok(clientConfig.redirectUris.includes(config.redirectUri))
        return false
      },
      async login(options) {
        assert.ok(clientConfig.redirectUris.includes(options.redirectUri))
        const session = server.#sessions.get(ssoSessionId)
        const user = session ? server.#users.get(session.userId) : null
        assert.ok(session && session.active && user && user.enabled, 'active account and session required')
        session.clients.set(clientConfig.uuid, clientId)
        const exp = Math.floor(server.nowMs / 1000) + 300
        const accessToken = `tok-${clientId}-${session.id}-${++server.#seq}-secret`
        server.#tokens.set(accessToken, user.id)
        const tenant = user.attributes?.idp_tenant?.[0]
        const isAdmin = user.roles.includes('idpass-admin')
        adapter.authenticated = true
        adapter.sessionId = session.id
        adapter.token = accessToken
        adapter.tokenParsed = {
          iss: issuer,
          sub: user.id,
          azp: clientId,
          sid: session.id,
          exp,
          email_verified: true,
          ...(tenant ? {identity_provider: 'microsoft', idp_tenant: tenant} : {}),
          ...(isAdmin ? {realm_access: {roles: ['idpass-admin']}, amr: ['pwd', 'otp']} : {}),
        }
        adapter.idTokenParsed = {
          iss: issuer,
          sub: user.id,
          aud: clientId,
          azp: clientId,
          sid: session.id,
          exp,
          ...(tenant ? {identity_provider: 'microsoft', idp_tenant: tenant} : {}),
        }
      },
      async updateToken() {
        const session = server.#sessions.get(ssoSessionId)
        const user = session ? server.#users.get(session.userId) : null
        if (!adapter.authenticated || !session?.active || !user?.enabled || !session.clients.has(clientConfig.uuid)) {
          adapter.onAuthRefreshError?.()
          throw new Error('invalid_grant')
        }
        return true
      },
      async logout() {
        const session = server.#sessions.get(ssoSessionId)
        if (session) session.active = false
      },
      clearToken() {
        adapter.authenticated = false
        adapter.sessionId = undefined
        adapter.token = undefined
        adapter.tokenParsed = undefined
        adapter.idTokenParsed = undefined
      },
    }
    return adapter
  }
}

async function setupMultiAppTrial() {
  const keys = await signingKeysPromise
  const secondOrgClient = {
    clientId: 'idpass-second-org',
    enabled: true,
    protocol: 'openid-connect',
    publicClient: true,
    standardFlowEnabled: true,
    implicitFlowEnabled: false,
    directAccessGrantsEnabled: false,
    frontchannelLogout: false,
    redirectUris: ['http://localhost:5175/'],
    webOrigins: ['http://localhost:5175'],
    attributes: {
      'pkce.code.challenge.method': 'S256',
      'post.logout.redirect.uris': 'http://localhost:5175/',
      'backchannel.logout.url': 'http://localhost:5175/backchannel-logout',
      'backchannel.logout.session.required': 'true',
      'backchannel.logout.revoke.offline.tokens': 'false',
      'idpass.organization': ORG_SECOND,
    },
  }

  const keycloak = new LocalKeycloak(keys, [secondOrgClient])
  const extendedRealm = {...realm, clients: [...realm.clients, secondOrgClient]}
  const workspace = new ApplicationWorkspace()

  const createRecipient = (clientConfig, {organization, plan = 'kurumsal', boot} = {}) => {
    const receiver = LogoutReceiver.forClient(extendedRealm, clientConfig.clientId, {
      authServerUrl,
      fetch: (url, init) => keycloak.fetch(url, init),
      now: () => keycloak.nowMs,
    })
    const notifications = []
    receiver.subscribe(event => notifications.push(event))
    keycloak.registerReceiver(receiver.logoutUrl, req => receiver.handle(req))

    return {
      clientId: clientConfig.clientId,
      logoutUrl: receiver.logoutUrl,
      returnTo: clientConfig.redirectUris[0],
      receiver,
      notifications,
      connectSession(ssoSessionId, label = clientConfig.clientId) {
        const adapter = keycloak.adapter(clientConfig.clientId, ssoSessionId)
        const authOptions = {
          returnTo: clientConfig.redirectUris[0],
          logoutReceiver: receiver,
          fetch: keycloak.fetch,
          ...(organization
            ? {providers: ['microsoft'], organizations: {microsoft: [organization]}}
            : {}),
        }
        const auth = boot && !organization
          ? fromFrappe(adapter, boot, authOptions)
          : new Idpass(adapter, authOptions)
        const page = new ProtectedPage(auth, async () => {
          if (!workspace.hasAccess(auth.identity, plan)) throw new Error('403')
          return `${label}:${ssoSessionId}`
        })
        return {adapter, auth, page}
      },
    }
  }

  const [firstClient, secondClient] = realm.clients
  const first = createRecipient(firstClient, {organization: ORG_FIRST, plan: 'kurum-a-paket'})
  const second = createRecipient(secondClient, {organization: ORG_FIRST, plan: 'kurum-a-paket'})
  const secondOrgApp = createRecipient(secondOrgClient, {organization: ORG_SECOND, plan: 'kurum-b-paket'})

  const sessions = new KeycloakClosedAccountSessions({
    url: authServerUrl,
    realm: realm.realm,
    token: async () => keycloak.serviceToken,
    fetch: keycloak.fetch,
  })

  const notifier = AccountClosureNotifier.forRealm(extendedRealm, {
    authServerUrl,
    sessions,
    organizations: {
      [firstClient.clientId]: ORG_FIRST,
      [secondClient.clientId]: ORG_FIRST,
      [secondOrgClient.clientId]: ORG_SECOND,
    },
    signingKey: {privateKey: keys.privateKey, kid: keys.kid, alg: 'RS256'},
    fetch: keycloak.fetch,
    now: () => keycloak.nowMs,
  })

  return {keycloak, keys, workspace, first, second, secondOrgApp, sessions, notifier}
}

test('Keycloak referans ayarları iki yerel çıkış alıcısını, kurum niteliğini ve kullanıcı okuma yetkisini tanımlar', () => {
  const registered = realm.clients.filter(client =>
    client.enabled === true &&
    client.protocol === 'openid-connect' &&
    client.frontchannelLogout === false &&
    typeof client.attributes?.['backchannel.logout.url'] === 'string' &&
    client.attributes['backchannel.logout.url'].length > 0
  )
  assert.equal(registered.length, 2)
  assert.deepEqual(registered.map(c => c.clientId), ['idpass-local', 'idpass-portal'])

  const profile = JSON.parse(
    realm.components['org.keycloak.userprofile.UserProfileProvider'][0].config['kc.user.profile.config'][0]
  )
  assert.ok(profile.attributes.some(attr => attr.name === 'idp_tenant'))

  const serviceAccount = realm.users.find(u => u.serviceAccountClientId === 'idpass-alerts')
  assert.ok(serviceAccount?.clientRoles?.['realm-management']?.includes('view-users'))
})

test('id-24.test.mjs#bir: ID-24-A deneme alıcılarında her hedef kapatılan hesabın yalnız kendi oturumu için bir bildirim alır', async () => {
  const {keycloak, workspace, first, second, notifier} = await setupMultiAppTrial()

  const adminUser = keycloak.createUser({
    email: 'yonetici@kurum-a.test',
    roles: ['idpass-admin', 'manage-users', 'view-users'],
  })
  const closedUser = keycloak.createUser({email: 'ayse@kurum-a.test', organization: ORG_FIRST})
  const activePeer = keycloak.createUser({email: 'mehmet@kurum-a.test', organization: ORG_FIRST})

  workspace.grant(closedUser, 'kurum-a-paket')
  workspace.grant(activePeer, 'kurum-a-paket')

  // Connect the two local notification receivers to sample user sessions of the account to be closed.
  const ayseFirstSso = keycloak.createSsoSession(closedUser.subject)
  const ayseSecondSso = keycloak.createSsoSession(closedUser.subject)
  const mehmetFirstSso = keycloak.createSsoSession(activePeer.subject)
  const mehmetSecondSso = keycloak.createSsoSession(activePeer.subject)

  const ayseFirstApp = first.connectSession(ayseFirstSso, 'uygulama-1')
  const ayseSecondApp = second.connectSession(ayseSecondSso, 'uygulama-2')
  const mehmetFirstApp = first.connectSession(mehmetFirstSso, 'mehmet-1')
  const mehmetSecondApp = second.connectSession(mehmetSecondSso, 'mehmet-2')

  for (const app of [ayseFirstApp, ayseSecondApp, mehmetFirstApp, mehmetSecondApp]) {
    await app.auth.loginWith('microsoft')
    assert.ok(await app.page.open())
  }
  assert.equal(ayseFirstApp.page.content, `uygulama-1:${ayseFirstSso}`)
  assert.equal(ayseSecondApp.page.content, `uygulama-2:${ayseSecondSso}`)

  // Close the account through the real Idpass admin entry point, then notify connected applications.
  const adminSso = keycloak.createSsoSession(adminUser.subject)
  const adminAuth = new Idpass(keycloak.adapter(first.clientId, adminSso), {
    returnTo: first.returnTo,
    fetch: keycloak.fetch,
  })
  await adminAuth.login()
  const frozen = await adminAuth.freezeAccount(closedUser.subject, {confirm: async () => true})
  assert.deepEqual(frozen, {subject: closedUser.subject, status: 'frozen'})

  const observed = []
  notifier.subscribe(summary => observed.push(summary))
  const summary = await notifier.notify({issuer, subject: closedUser.subject})

  // ID-24-A: Compare target and session counts across the trial receivers.
  assert.equal(summary.targets, 2)
  assert.equal(summary.sessions, 2)
  assert.equal(summary.sent, 2)
  assert.equal(summary.failed, 0)
  assert.deepEqual(summary.deliveries, [
    {clientId: first.clientId, sessions: 1, sent: 1, failed: 0},
    {clientId: second.clientId, sessions: 1, sent: 1, failed: 0},
  ])
  assert.equal(observed.length, 1)

  assert.equal(first.receiver.received, 1)
  assert.equal(second.receiver.received, 1)
  assert.deepEqual(first.notifications, [{
    issuer,
    clientId: first.clientId,
    subject: closedUser.subject,
    sessionId: ayseFirstSso,
    closed: 1,
  }])
  assert.deepEqual(second.notifications, [{
    issuer,
    clientId: second.clientId,
    subject: closedUser.subject,
    sessionId: ayseSecondSso,
    closed: 1,
  }])

  // Each application received strictly its own audience and its own session id.
  assert.deepEqual(keycloak.httpDeliveries, [
    {logoutUrl: first.logoutUrl, method: 'POST', aud: first.clientId, sid: ayseFirstSso, sub: closedUser.subject},
    {logoutUrl: second.logoutUrl, method: 'POST', aud: second.clientId, sid: ayseSecondSso, sub: closedUser.subject},
  ])

  // Closed user's sessions on both applications are terminated and protected pages are cleared.
  for (const closedApp of [ayseFirstApp, ayseSecondApp]) {
    assert.deepEqual(closedApp.auth.state, {status: 'guest', authenticated: false})
    assert.equal(closedApp.auth.identity, null)
    assert.equal(closedApp.adapter.token, undefined)
    assert.equal(closedApp.page.content, null)
    await assert.rejects(closedApp.auth.authorize(), {message: 'Giriş gerekli'})
  }

  // Active peer in the same applications keeps active sessions and authorized pages.
  assert.deepEqual(mehmetFirstApp.auth.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(mehmetSecondApp.auth.state, {status: 'authenticated', authenticated: true})
  assert.equal(mehmetFirstApp.page.content, `mehmet-1:${mehmetFirstSso}`)
  assert.equal(mehmetSecondApp.page.content, `mehmet-2:${mehmetSecondSso}`)

  // Summaries and notifications never carry tokens, passwords, or service credentials.
  const serialized = JSON.stringify({summary, observed, first: first.notifications, second: second.notifications})
  for (const secret of ['secret', 'logout_token', keycloak.serviceToken]) {
    assert.equal(serialized.includes(secret), false)
  }

  for (const app of [ayseFirstApp, ayseSecondApp, mehmetFirstApp, mehmetSecondApp]) {
    app.page.close()
    app.auth.close()
  }
  adminAuth.close()
})

test('id-24.test.mjs#iki: ID-24-B ikinci kurumun uygulamasına kapatma çıkış bildirimi gitmez', async () => {
  const {keycloak, workspace, first, second, secondOrgApp, notifier} = await setupMultiAppTrial()

  const firstOrgUser = keycloak.createUser({email: 'elif@kurum-a.test', organization: ORG_FIRST})
  const secondOrgUser = keycloak.createUser({email: 'ali@kurum-b.test', organization: ORG_SECOND})
  workspace.grant(firstOrgUser, 'kurum-a-paket')
  workspace.grant(secondOrgUser, 'kurum-b-paket')

  // First organization's user shares one SSO session across both first-org receivers.
  const firstOrgSharedSso = keycloak.createSsoSession(firstOrgUser.subject)
  const elifFirstApp = first.connectSession(firstOrgSharedSso, 'kurum-a-1')
  const elifSecondApp = second.connectSession(firstOrgSharedSso, 'kurum-a-2')
  await elifFirstApp.auth.loginWith('microsoft')
  await elifSecondApp.auth.loginWith('microsoft')
  assert.equal(await elifFirstApp.page.open(), `kurum-a-1:${firstOrgSharedSso}`)
  assert.equal(await elifSecondApp.page.open(), `kurum-a-2:${firstOrgSharedSso}`)

  // Second organization's user has an active session in the second organization's application.
  const secondOrgSso = keycloak.createSsoSession(secondOrgUser.subject)
  const aliSecondOrgApp = secondOrgApp.connectSession(secondOrgSso, 'kurum-b-uygulama')
  await aliSecondOrgApp.auth.loginWith('microsoft')
  assert.equal(await aliSecondOrgApp.page.open(), `kurum-b-uygulama:${secondOrgSso}`)

  // Even if a session entry erroneously lists the second organization's client, organization isolation blocks it.
  keycloak.injectSessionClient(firstOrgSharedSso, secondOrgApp.clientId)

  keycloak.closeUserDirect(firstOrgUser.subject)
  const summary = await notifier.notify({issuer, subject: firstOrgUser.subject, organization: ORG_FIRST})

  assert.equal(summary.organization, ORG_FIRST)
  assert.equal(summary.sessions, 1)
  assert.equal(summary.targets, 2)
  assert.equal(summary.sent, 2)
  assert.equal(summary.failed, 0)
  assert.equal(first.receiver.received, 1)
  assert.equal(second.receiver.received, 1)

  // ID-24-B: Count notifications on the second organization's application: must be zero.
  assert.equal(secondOrgApp.receiver.received, 0)
  assert.deepEqual(secondOrgApp.notifications, [])
  assert.equal(
    keycloak.httpDeliveries.some(delivery => delivery.logoutUrl === secondOrgApp.logoutUrl || delivery.aud === secondOrgApp.clientId),
    false
  )

  // Second organization's user session stays open and authorized.
  assert.deepEqual(aliSecondOrgApp.auth.state, {status: 'authenticated', authenticated: true})
  assert.equal(aliSecondOrgApp.page.content, `kurum-b-uygulama:${secondOrgSso}`)
  assert.equal((await aliSecondOrgApp.auth.authorize()).authenticated, true)

  // Calling notify with a mismatched organization filter refuses before sending any notification.
  keycloak.closeUserDirect(secondOrgUser.subject)
  await assert.rejects(
    notifier.notify({issuer, subject: secondOrgUser.subject, organization: ORG_FIRST}),
    {message: 'Kurum kimliği eşleşmedi'}
  )
  assert.equal(secondOrgApp.receiver.received, 0)

  for (const app of [elifFirstApp, elifSecondApp, aliSecondOrgApp]) {
    app.page.close()
    app.auth.close()
  }
})

test('Kapsam dışı: başarısız çıkış bildirimi bu işte yeniden gönderilmez ve diğer hedefi engellemez', async () => {
  const {keycloak, workspace, first, second, notifier} = await setupMultiAppTrial()

  const closedUser = keycloak.createUser({email: 'zeynep@kurum-a.test', organization: ORG_FIRST})
  workspace.grant(closedUser, 'kurum-a-paket')

  const ssoOne = keycloak.createSsoSession(closedUser.subject)
  const ssoTwo = keycloak.createSsoSession(closedUser.subject)
  const firstApp = first.connectSession(ssoOne, 'uygulama-1')
  const secondApp = second.connectSession(ssoTwo, 'uygulama-2')
  await firstApp.auth.loginWith('microsoft')
  await secondApp.auth.loginWith('microsoft')

  let firstEndpointAttempts = 0
  keycloak.registerReceiver(first.logoutUrl, async () => {
    firstEndpointAttempts++
    return {ok: false, status: 503}
  })

  keycloak.closeUserDirect(closedUser.subject)
  const summary = await notifier.notify({issuer, subject: closedUser.subject})

  // Single attempt on the failing target (no retry), while the healthy target receives its notification.
  assert.equal(firstEndpointAttempts, 1)
  assert.equal(first.receiver.received, 0)
  assert.equal(second.receiver.received, 1)
  assert.deepEqual(summary, {
    issuer,
    subject: closedUser.subject,
    organization: ORG_FIRST,
    sessions: 2,
    targets: 2,
    sent: 1,
    failed: 1,
    deliveries: [
      {clientId: first.clientId, sessions: 1, sent: 0, failed: 1},
      {clientId: second.clientId, sessions: 1, sent: 1, failed: 0},
    ],
  })
  assert.deepEqual(secondApp.auth.state, {status: 'guest', authenticated: false})

  firstApp.page.close()
  firstApp.auth.close()
  secondApp.page.close()
  secondApp.auth.close()
})

test('Gerçek yerel HTTP sunucuları üzerinden kapatılan hesabın çoklu oturumları alıcılara bildirilir, açık hesap reddedilir', async () => {
  const keys = await signingKeysPromise
  const openAccountId = 'user-open-1'
  const closedAccountId = 'user-closed-1'

  let kcOrigin = ''
  let firstReceiver
  let secondReceiver

  const readBody = req => new Promise((resolve, reject) => {
    const chunks = []
    req.on('data', chunk => chunks.push(chunk))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })

  const kcServer = createServer((req, res) => {
    const url = new URL(req.url, kcOrigin)
    if (url.pathname === `/realms/${realm.realm}/protocol/openid-connect/certs`) {
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(keys.jwks))
      return
    }
    if (req.headers.authorization !== 'Bearer real-http-service-token') {
      res.writeHead(401).end()
      return
    }
    if (url.pathname === `/admin/realms/${realm.realm}/users/${openAccountId}`) {
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
        id: openAccountId,
        enabled: true,
      }))
      return
    }
    if (url.pathname === `/admin/realms/${realm.realm}/users/${closedAccountId}`) {
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
        id: closedAccountId,
        enabled: false,
      }))
      return
    }
    if (url.pathname === `/admin/realms/${realm.realm}/users/${closedAccountId}/sessions`) {
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify([
        {id: 'http-sso-desktop', userId: closedAccountId, clients: {u1: 'idpass-local', u2: 'idpass-portal'}},
        {id: 'http-sso-mobile', userId: closedAccountId, clients: {u1: 'idpass-local'}},
      ]))
      return
    }
    res.writeHead(404).end()
  })

  const makeReceiverServer = getReceiver => createServer(async (req, res) => {
    const body = await readBody(req)
    const outcome = await getReceiver().handle({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body,
    })
    res.writeHead(outcome.status, outcome.headers).end()
  })

  const appServerOne = makeReceiverServer(() => firstReceiver)
  const appServerTwo = makeReceiverServer(() => secondReceiver)

  await Promise.all([
    new Promise(ok => kcServer.listen(0, '127.0.0.1', ok)),
    new Promise(ok => appServerOne.listen(0, '127.0.0.1', ok)),
    new Promise(ok => appServerTwo.listen(0, '127.0.0.1', ok)),
  ])

  try {
    kcOrigin = `http://127.0.0.1:${kcServer.address().port}`
    const localIssuer = `${kcOrigin}/realms/${realm.realm}`
    const firstLogoutUrl = `http://127.0.0.1:${appServerOne.address().port}/backchannel-logout`
    const secondLogoutUrl = `http://127.0.0.1:${appServerTwo.address().port}/backchannel-logout`

    firstReceiver = new LogoutReceiver({issuer: localIssuer, clientId: 'idpass-local', logoutUrl: firstLogoutUrl})
    secondReceiver = new LogoutReceiver({issuer: localIssuer, clientId: 'idpass-portal', logoutUrl: secondLogoutUrl})

    const buildBoundApp = (clientId, returnTo, sid, receiver, useFrappe = false) => {
      const exp = Math.floor(Date.now() / 1000) + 300
      const adapter = {
        authServerUrl: kcOrigin,
        realm: realm.realm,
        clientId,
        authenticated: true,
        sessionId: sid,
        token: `tok-${clientId}-${sid}`,
        tokenParsed: {iss: localIssuer, sub: closedAccountId, azp: clientId, sid, exp, email_verified: true},
        idTokenParsed: {iss: localIssuer, sub: closedAccountId, aud: clientId, azp: clientId, sid, exp},
        init: async () => true,
        updateToken: async () => true,
        clearToken() {
          this.authenticated = false
          this.token = undefined
          this.tokenParsed = undefined
          this.idTokenParsed = undefined
        },
      }
      const auth = useFrappe
        ? fromFrappe(adapter, {lang: 'tr_TR'}, {returnTo, logoutReceiver: receiver})
        : new Idpass(adapter, {returnTo, logoutReceiver: receiver})
      return {adapter, auth}
    }

    const desktopLocal = buildBoundApp('idpass-local', 'http://localhost:5173/', 'http-sso-desktop', firstReceiver)
    const mobileLocal = buildBoundApp('idpass-local', 'http://localhost:5173/', 'http-sso-mobile', firstReceiver, true)
    const desktopPortal = buildBoundApp('idpass-portal', 'http://localhost:5174/', 'http-sso-desktop', secondReceiver)
    await Promise.all([desktopLocal.auth.start(), mobileLocal.auth.start(), desktopPortal.auth.start()])

    const sessions = new KeycloakClosedAccountSessions({
      url: kcOrigin,
      realm: realm.realm,
      token: async () => 'real-http-service-token',
    })
    const notifier = new AccountClosureNotifier({
      issuer: localIssuer,
      sessions,
      targets: [
        {clientId: 'idpass-local', logoutUrl: firstLogoutUrl},
        {clientId: 'idpass-portal', logoutUrl: secondLogoutUrl},
      ],
      signingKey: {privateKey: keys.privateKey, kid: keys.kid},
    })

    // An open (enabled: true) account must never trigger closure logout notifications.
    await assert.rejects(
      notifier.notify({issuer: localIssuer, subject: openAccountId}),
      {message: 'Hesap kapalı değil'}
    )
    assert.equal(firstReceiver.received, 0)
    assert.equal(secondReceiver.received, 0)

    // Closed account with 2 sessions in idpass-local and 1 session in idpass-portal notifies each accordingly.
    const result = await notifier.notify({issuer: localIssuer, subject: closedAccountId})
    assert.deepEqual(result, {
      issuer: localIssuer,
      subject: closedAccountId,
      organization: null,
      sessions: 2,
      targets: 2,
      sent: 3,
      failed: 0,
      deliveries: [
        {clientId: 'idpass-local', sessions: 2, sent: 2, failed: 0},
        {clientId: 'idpass-portal', sessions: 1, sent: 1, failed: 0},
      ],
    })
    assert.equal(firstReceiver.received, 2)
    assert.equal(secondReceiver.received, 1)
    for (const bound of [desktopLocal, mobileLocal, desktopPortal]) {
      assert.deepEqual(bound.auth.state, {status: 'guest', authenticated: false})
    }

    // Security & lifecycle validations.
    assert.throws(() => new KeycloakClosedAccountSessions({
      url: 'http://insecure.example.com',
      realm: 'r',
      token: async () => 't',
    }), TypeError)
    await assert.rejects(
      notifier.notify({issuer: 'https://other.example.com/realms/x', subject: closedAccountId}),
      {message: 'Sağlayıcı adresi eşleşmedi'}
    )
    await assert.rejects(
      notifier.notify({issuer: localIssuer, subject: '../escape'}),
      TypeError
    )

    notifier.close()
    await assert.rejects(
      notifier.notify({issuer: localIssuer, subject: closedAccountId}),
      {message: 'Bildirici kapalı'}
    )
    desktopLocal.auth.close()
    mobileLocal.auth.close()
    desktopPortal.auth.close()
    firstReceiver.close()
    secondReceiver.close()
  } finally {
    await Promise.all([
      new Promise(ok => kcServer.close(ok)),
      new Promise(ok => appServerOne.close(ok)),
      new Promise(ok => appServerTwo.close(ok)),
    ])
  }
})
