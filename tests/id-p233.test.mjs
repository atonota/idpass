// ID-P233 (IP-B21): İki uygulamada ortak giriş ve tüm cihazlardan çıkışı doğrula.
// A üzerinden giriş yapılır, B uygulaması yeniden parola istemeden ortak oturumla açılır.
// Tüm cihazlardan çıkış seçildiğinde iki uygulama da tüm cihazlarda erişimi reddeder.
// Yalnız yalıtılmış deneme verisi ve bellek içi HTTP yönlendirmesi kullanılır; dış ağa çıkılmaz.
// Canlı Keycloak kapsayıcısı verilmediğinde canlı deneme atlanır; atlanan test geçmiş sayılmaz.
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, LogoutReceiver, ProtectedPage} from '@atonota/idpass'
import {LogoutRelay} from '@atonota/idpass/logout'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const authServerUrl = 'http://localhost:8080'
const issuer = `${authServerUrl}/realms/${realm.realm}`
const [clientA, clientB] = ['idpass-local', 'idpass-portal'].map(id =>
  realm.clients.find(entry => entry.clientId === id)
)

const USER_TRIAL = '11111111-0233-4111-8111-000000000001'
const USER_OTHER = '22222222-0233-4222-8222-000000000002'
const TRIAL_SECRET_MARKER = 'Gecici-Deneme-Parolasi-233!'
const BACKCHANNEL_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
const RS256 = {
  name: 'RSASSA-PKCS1-v1_5',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
}

const b64url = input => Buffer.from(input).toString('base64url')

const keysPromise = (async () => {
  const pair = await globalThis.crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
  const publicJwk = await globalThis.crypto.subtle.exportKey('jwk', pair.publicKey)
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    jwks: {
      keys: [{
        kty: 'RSA',
        kid: 'p233-realm-rs256',
        use: 'sig',
        alg: 'RS256',
        n: publicJwk.n,
        e: publicJwk.e,
      }],
    },
  }
})()

async function signJwt(privateKey, header, payload) {
  const encodedHeader = b64url(JSON.stringify(header))
  const encodedPayload = b64url(JSON.stringify(payload))
  const signingInput = `${encodedHeader}.${encodedPayload}`
  const signature = await globalThis.crypto.subtle.sign(
    {name: 'RSASSA-PKCS1-v1_5'},
    privateKey,
    new TextEncoder().encode(signingInput)
  )
  return `${signingInput}.${b64url(new Uint8Array(signature))}`
}

async function verifyRs256Jwt(publicKey, token, {expectedIssuer, audience} = {}) {
  if (typeof token !== 'string') throw new Error('missing_token')
  const parts = token.split('.')
  if (parts.length !== 3) throw new Error('malformed_token')
  const [rawHeader, rawPayload, rawSignature] = parts
  const header = JSON.parse(Buffer.from(rawHeader, 'base64url').toString('utf8'))
  if (header.alg !== 'RS256' || header.kid !== 'p233-realm-rs256') throw new Error('invalid_header')
  const valid = await globalThis.crypto.subtle.verify(
    {name: 'RSASSA-PKCS1-v1_5'},
    publicKey,
    Buffer.from(rawSignature, 'base64url'),
    new TextEncoder().encode(`${rawHeader}.${rawPayload}`)
  )
  if (!valid) throw new Error('invalid_signature')
  const payload = JSON.parse(Buffer.from(rawPayload, 'base64url').toString('utf8'))
  const now = Math.floor(Date.now() / 1000)
  if (expectedIssuer !== undefined && payload.iss !== expectedIssuer) throw new Error('invalid_issuer')
  if (!Number.isFinite(payload.exp) || payload.exp <= now) throw new Error('expired_token')
  if (audience !== undefined) {
    const allowed = Array.isArray(audience) ? audience : [audience]
    const tokenAud = Array.isArray(payload.aud) ? payload.aud : [payload.aud]
    if (!tokenAud.some(entry => allowed.includes(entry))) throw new Error('invalid_audience')
  }
  return payload
}

// Isolated trial environment wiring Keycloak 26 OIDC SSO, Account Sessions REST API,
// OIDC Back-Channel Logout 1.0 (LogoutReceiver & LogoutRelay) and two protected app APIs.
async function createTrialEnvironment() {
  const keys = await keysPromise
  const clients = new Map([clientA, clientB].map(client => [client.clientId, client]))
  const appRoutes = new Map()
  const ssoSessions = new Map()
  const accountRequests = []
  const backchannelDeliveries = []
  const promptsByUser = new Map()
  let seq = 0

  const trialFetch = async (input, init = {}) => {
    const request = input instanceof Request ? input : new Request(String(input), init)
    const url = new URL(request.url)

    if (url.origin === authServerUrl) {
      if (request.method === 'GET' && url.pathname === `/realms/${realm.realm}/protocol/openid-connect/certs`) {
        return Response.json(keys.jwks, {status: 200, headers: {'cache-control': 'no-store'}})
      }
      if (request.method === 'DELETE' && url.pathname === `/realms/${realm.realm}/account/sessions`) {
        accountRequests.push({method: request.method, pathname: url.pathname, search: url.search})
        const bearer = /^Bearer\s+(.+)$/i.exec(request.headers.get('authorization') ?? '')?.[1]
        let claims
        try {
          claims = await verifyRs256Jwt(keys.publicKey, bearer, {expectedIssuer: issuer})
        } catch {
          return Response.json({error: 'unauthorized'}, {status: 401})
        }
        const callerSession = ssoSessions.get(claims.sid)
        if (!callerSession || !callerSession.active || callerSession.subject !== claims.sub) {
          return Response.json({error: 'session_inactive'}, {status: 401})
        }
        const includeCurrent = url.searchParams.get('current') === 'true'
        for (const session of [...ssoSessions.values()]) {
          if (!session.active || session.subject !== claims.sub) continue
          if (!includeCurrent && session.sid === callerSession.sid) continue
          await terminateSession(session)
        }
        return new Response(null, {status: 204})
      }
      return new Response(null, {status: 404})
    }

    const appHandler = appRoutes.get(url.origin)
    if (appHandler) return appHandler(request, url)
    return new Response(null, {status: 404})
  }

  async function terminateSession(session) {
    if (!session.active) return
    session.active = false
    if (session.device) session.device.ssoSessionId = null
    const now = Math.floor(Date.now() / 1000)
    for (const joinedClientId of session.participatingClients) {
      const joined = clients.get(joinedClientId)
      const logoutUrl = joined?.attributes?.['backchannel.logout.url']
      if (!joined || joined.enabled === false || joined.frontchannelLogout === true || !logoutUrl) continue
      const logoutToken = await signJwt(
        keys.privateKey,
        {alg: 'RS256', typ: 'logout+jwt', kid: 'p233-realm-rs256'},
        {
          iss: issuer,
          sub: session.subject,
          aud: joinedClientId,
          iat: now,
          exp: now + 120,
          jti: `bcl-${++seq}`,
          sid: session.sid,
          events: {[BACKCHANNEL_EVENT]: {}},
        }
      )
      const response = await trialFetch(logoutUrl, {
        method: 'POST',
        headers: {'content-type': 'application/x-www-form-urlencoded'},
        body: new URLSearchParams({logout_token: logoutToken}).toString(),
      })
      backchannelDeliveries.push({
        clientId: joinedClientId,
        logoutUrl,
        sessionId: session.sid,
        status: response.status,
      })
    }
  }

  function createAppServer(clientConfig) {
    const appOrigin = new URL(clientConfig.redirectUris[0]).origin
    const receiver = LogoutReceiver.forClient(realm, clientConfig.clientId, {
      authServerUrl,
      fetch: trialFetch,
    })
    const relay = new LogoutRelay({
      issuer,
      verify: async (token, options) => {
        const payload = await verifyRs256Jwt(keys.publicKey, token, {
          expectedIssuer: options.issuer,
          audience: options.audience,
        })
        return {payload}
      },
    })
    const revokedSessions = new Set()
    const relayListeners = new Set()
    const relayEvents = []
    relay.register(clientConfig.clientId, event => {
      relayEvents.push(event)
      if (event.session) revokedSessions.add(event.session)
      for (const listener of relayListeners) listener(event)
    })

    appRoutes.set(appOrigin, async (request, url) => {
      if (url.href === receiver.logoutUrl) {
        const rawBody = await request.text()
        const result = await receiver.handle({
          method: request.method,
          url: url.href,
          headers: {'content-type': request.headers.get('content-type') ?? ''},
          body: rawBody,
        })
        if (result.ok) {
          const logoutToken = new URLSearchParams(rawBody).get('logout_token')
          await relay.receive(logoutToken)
        }
        return new Response(null, {status: result.status, headers: result.headers})
      }
      if (request.method === 'GET' && url.pathname === '/api/protected') {
        const bearer = /^Bearer\s+(.+)$/i.exec(request.headers.get('authorization') ?? '')?.[1]
        try {
          const claims = await verifyRs256Jwt(keys.publicKey, bearer, {
            expectedIssuer: issuer,
            audience: clientConfig.clientId,
          })
          if (claims.typ !== 'Bearer' || claims.azp !== clientConfig.clientId) {
            throw new Error('wrong_client_token')
          }
          if (revokedSessions.has(claims.sid) || ssoSessions.get(claims.sid)?.active !== true) {
            throw new Error('revoked_session')
          }
          return Response.json(
            {app: clientConfig.clientId, subject: claims.sub, sessionId: claims.sid},
            {status: 200, headers: {'cache-control': 'no-store'}}
          )
        } catch {
          return Response.json(
            {error: 'Erişim reddedildi'},
            {status: 401, headers: {'cache-control': 'no-store'}}
          )
        }
      }
      return new Response(null, {status: 404})
    })

    return {
      client: clientConfig,
      origin: appOrigin,
      receiver,
      relay,
      relayEvents,
      revokedSessions,
      subscribeRelay(listener) {
        relayListeners.add(listener)
        return () => relayListeners.delete(listener)
      },
      async requestProtected(token, signal) {
        const response = await trialFetch(`${appOrigin}/api/protected`, {
          headers: token ? {authorization: `Bearer ${token}`} : {},
          signal,
        })
        return {status: response.status, body: await response.json()}
      },
      close() {
        relayListeners.clear()
        receiver.close()
      },
    }
  }

  const appServerA = createAppServer(clientA)
  const appServerB = createAppServer(clientB)

  function createDevice(subject) {
    // Only the local realm stand-in holds credentials; apps never see them.
    const credential = Object.freeze({subject, secret: TRIAL_SECRET_MARKER})
    const device = {subject: credential.subject, ssoSessionId: null}

    async function mintTokens(adapter, clientId, session) {
      session.participatingClients.add(clientId)
      const now = Math.floor(Date.now() / 1000)
      const exp = now + 300
      const accessClaims = {
        iss: issuer,
        sub: session.subject,
        aud: clientId,
        azp: clientId,
        typ: 'Bearer',
        sid: session.sid,
        iat: now,
        exp,
        email_verified: true,
      }
      const idClaims = {
        iss: issuer,
        sub: session.subject,
        aud: clientId,
        azp: clientId,
        typ: 'ID',
        sid: session.sid,
        iat: now,
        exp,
        email_verified: true,
      }
      adapter.token = await signJwt(keys.privateKey, {alg: 'RS256', typ: 'JWT', kid: 'p233-realm-rs256'}, accessClaims)
      adapter.idToken = await signJwt(keys.privateKey, {alg: 'RS256', typ: 'JWT', kid: 'p233-realm-rs256'}, idClaims)
      adapter.authenticated = true
      adapter.sessionId = session.sid
      adapter.tokenParsed = accessClaims
      adapter.idTokenParsed = idClaims
    }

    function openApp(appServer, {delivery = 'receiver'} = {}) {
      const clientConfig = appServer.client
      assert.ok(clients.has(clientConfig.clientId))
      const adapter = {
        authServerUrl,
        realm: realm.realm,
        clientId: clientConfig.clientId,
        authenticated: false,
        sessionId: undefined,
        token: undefined,
        idToken: undefined,
        tokenParsed: undefined,
        idTokenParsed: undefined,
        inits: [],
        logins: [],
        async init(config) {
          adapter.inits.push(config)
          assert.equal(config.flow, 'standard')
          assert.equal(config.pkceMethod, 'S256')
          assert.ok(clientConfig.redirectUris.includes(config.redirectUri))
          // check-sso uses prompt=none: Keycloak never displays a password prompt here.
          if (config.onLoad === 'check-sso' && device.ssoSessionId) {
            const active = ssoSessions.get(device.ssoSessionId)
            if (active?.active) {
              await mintTokens(adapter, clientConfig.clientId, active)
              return true
            }
          }
          return false
        },
        async login(options) {
          adapter.logins.push(options)
          assert.ok(clientConfig.redirectUris.includes(options.redirectUri))
          let active = device.ssoSessionId ? ssoSessions.get(device.ssoSessionId) : null
          if (!active?.active || options.prompt === 'login') {
            assert.equal(credential.secret, TRIAL_SECRET_MARKER)
            promptsByUser.set(subject, (promptsByUser.get(subject) ?? 0) + 1)
            const sid = `sso-p233-${++seq}`
            active = {
              sid,
              subject,
              active: true,
              device,
              participatingClients: new Set(),
            }
            ssoSessions.set(sid, active)
            device.ssoSessionId = sid
          }
          await mintTokens(adapter, clientConfig.clientId, active)
        },
        async updateToken() {
          const active = adapter.sessionId ? ssoSessions.get(adapter.sessionId) : null
          if (!adapter.authenticated || !active?.active || !active.participatingClients.has(clientConfig.clientId)) {
            adapter.onAuthRefreshError?.()
            throw new Error('invalid_grant')
          }
          await mintTokens(adapter, clientConfig.clientId, active)
          return true
        },
        async logout(options) {
          const allowed = (clientConfig.attributes?.['post.logout.redirect.uris'] ?? '').split('##')
          assert.ok(allowed.includes(options.redirectUri))
          const active = (adapter.sessionId && ssoSessions.get(adapter.sessionId)) ||
            (device.ssoSessionId && ssoSessions.get(device.ssoSessionId))
          if (active?.active) await terminateSession(active)
        },
        clearToken() {
          adapter.authenticated = false
          adapter.sessionId = undefined
          adapter.token = undefined
          adapter.idToken = undefined
          adapter.tokenParsed = undefined
          adapter.idTokenParsed = undefined
        },
      }

      const auth = new Idpass(adapter, {
        returnTo: clientConfig.redirectUris[0],
        sharedSession: true,
        fetch: trialFetch,
        ...(delivery === 'receiver' ? {logoutReceiver: appServer.receiver} : {}),
      })
      const detachRelay = delivery === 'relay'
        ? appServer.subscribeRelay(event => auth.receive(event))
        : null
      const page = new ProtectedPage(auth, async ({signal} = {}) => {
        const result = await appServer.requestProtected(adapter.token, signal)
        if (result.status !== 200) throw new Error(`HTTP ${result.status}`)
        return result.body
      })
      return {
        adapter,
        auth,
        page,
        close() {
          detachRelay?.()
          page.close()
          auth.close()
        },
      }
    }

    return {device, openApp}
  }

  return {
    issuer,
    appServerA,
    appServerB,
    accountRequests,
    backchannelDeliveries,
    createDevice,
    passwordPromptsFor: subject => promptsByUser.get(subject) ?? 0,
    activeSessionCount: subject =>
      [...ssoSessions.values()].filter(session => session.active && session.subject === subject).length,
    close() {
      appServerA.close()
      appServerB.close()
    },
  }
}

test('ID-P233-A A üzerinden girişten sonra B ilk girişte parola istemez ve tüm cihazlardan çıkış oturumları kapatır', async () => {
  assert.ok(clientA && clientB)
  assert.notEqual(clientA.clientId, clientB.clientId)
  assert.notDeepEqual(clientA.redirectUris, clientB.redirectUris)

  const env = await createTrialEnvironment()
  const views = []
  try {
    const firstDevice = env.createDevice(USER_TRIAL)
    const appA1 = firstDevice.openApp(env.appServerA)
    views.push(appA1)

    // 1. Sign in through A: first open checks SSO, redirects to Keycloak login once, then loads A's protected data.
    assert.equal(await appA1.page.open(), null)
    assert.equal(appA1.adapter.inits[0].onLoad, 'check-sso')
    assert.equal(env.passwordPromptsFor(USER_TRIAL), 1)
    const contentA1 = await appA1.page.open()
    assert.equal(contentA1.app, clientA.clientId)
    assert.equal(contentA1.subject, USER_TRIAL)

    // 2. Open B on the same browser: sharedSession check-sso opens B immediately without asking for a password.
    const appB1 = firstDevice.openApp(env.appServerB)
    views.push(appB1)
    const contentB1 = await appB1.page.open()
    assert.equal(env.passwordPromptsFor(USER_TRIAL), 1)
    assert.equal(appB1.adapter.logins.length, 0)
    assert.equal(appB1.adapter.inits[0].onLoad, 'check-sso')
    assert.equal(appB1.adapter.inits[0].redirectUri, clientB.redirectUris[0])
    assert.deepEqual(contentB1, {
      app: clientB.clientId,
      subject: USER_TRIAL,
      sessionId: contentA1.sessionId,
    })
    assert.deepEqual(appB1.auth.identity, {issuer: env.issuer, subject: USER_TRIAL})
    assert.deepEqual(appB1.auth.identity, appA1.auth.identity)
    assert.deepEqual(appB1.auth.state, {status: 'authenticated', authenticated: true})
    assert.equal(JSON.stringify([appA1.auth.state, appB1.auth.state]).includes(TRIAL_SECRET_MARKER), false)

    // A second device also signs in through A and opens B without an extra password prompt on that device.
    const secondDevice = env.createDevice(USER_TRIAL)
    const appA2 = secondDevice.openApp(env.appServerA)
    const appB2 = secondDevice.openApp(env.appServerB, {delivery: 'relay'})
    views.push(appA2, appB2)

    assert.equal(await appA2.page.open(), null)
    assert.equal(env.passwordPromptsFor(USER_TRIAL), 2)
    const contentA2 = await appA2.page.open()
    const contentB2 = await appB2.page.open()
    assert.equal(env.passwordPromptsFor(USER_TRIAL), 2)
    assert.equal(appB2.adapter.logins.length, 0)
    assert.notEqual(contentA2.sessionId, contentA1.sessionId)
    assert.equal(contentB2.sessionId, contentA2.sessionId)
    assert.equal(env.activeSessionCount(USER_TRIAL), 2)

    // 3. Select "sign out of all devices" from B.
    const finalState = await appB1.auth.logoutAll()
    assert.equal(finalState.status, 'guest')
    assert.equal(finalState.authenticated, false)
    assert.equal(env.activeSessionCount(USER_TRIAL), 0)
    assert.deepEqual(env.accountRequests, [{
      method: 'DELETE',
      pathname: `/realms/${realm.realm}/account/sessions`,
      search: '',
    }])
    assert.equal(env.appServerA.receiver.received, 2)
    assert.equal(env.appServerB.receiver.received, 2)
    assert.equal(env.appServerA.relayEvents.length, 2)
    assert.equal(env.appServerB.relayEvents.length, 2)
    assert.equal(env.backchannelDeliveries.every(item => item.status === 200), true)

    for (const opened of [appA1, appB1, appA2, appB2]) {
      assert.equal(opened.auth.state.authenticated, false)
      assert.equal(opened.auth.identity, null)
      assert.equal(opened.page.content, null)
      assert.equal(opened.adapter.token, undefined)
    }
  } finally {
    for (const view of views) view.close()
    env.close()
  }
})

test('ID-P233-B çıkıştan sonra iki uygulama da tüm cihazlarda erişimi, eski jetonları ve sessiz girişi reddeder', async () => {
  const env = await createTrialEnvironment()
  const views = []
  try {
    const firstDevice = env.createDevice(USER_TRIAL)
    const secondDevice = env.createDevice(USER_TRIAL)
    const otherUserDevice = env.createDevice(USER_OTHER)

    const appA1 = firstDevice.openApp(env.appServerA)
    const appB1 = firstDevice.openApp(env.appServerB, {delivery: 'relay'})
    const appA2 = secondDevice.openApp(env.appServerA)
    // Remote tab without push notification must still fail closed on refresh/authorize after logoutAll.
    const appB2WithoutPush = secondDevice.openApp(env.appServerB, {delivery: 'none'})
    const otherA = otherUserDevice.openApp(env.appServerA)
    const otherB = otherUserDevice.openApp(env.appServerB)
    views.push(appA1, appB1, appA2, appB2WithoutPush, otherA, otherB)

    await appA1.page.open()
    assert.ok(await appA1.page.open())
    assert.ok(await appB1.page.open())

    await appA2.page.open()
    assert.ok(await appA2.page.open())
    assert.ok(await appB2WithoutPush.page.open())

    await otherA.page.open()
    assert.ok(await otherA.page.open())
    assert.ok(await otherB.page.open())
    assert.equal(env.passwordPromptsFor(USER_OTHER), 1)

    const staleTokenA1 = appA1.adapter.token
    const staleTokenB1 = appB1.adapter.token
    const staleTokenA2 = appA2.adapter.token
    const staleTokenB2 = appB2WithoutPush.adapter.token

    // Cross-application token misuse is rejected even before logout.
    assert.equal((await env.appServerA.requestProtected(staleTokenB1)).status, 401)
    assert.equal((await env.appServerB.requestProtected(staleTokenA1)).status, 401)

    // Initiate sign-out of all devices from A.
    await appA1.auth.logoutAll()
    assert.equal(env.activeSessionCount(USER_TRIAL), 0)

    // 1. Both applications on every device reject authorization and clear protected screen state.
    await assert.rejects(appA1.auth.authorize(), {message: 'Giriş gerekli'})
    await assert.rejects(appB1.auth.authorize(), {message: 'Giriş gerekli'})
    await assert.rejects(appA2.auth.authorize(), {message: 'Giriş gerekli'})
    await assert.rejects(appB2WithoutPush.auth.authorize(), {message: 'Yeniden giriş gerekli'})
    assert.equal(appB2WithoutPush.auth.state.status, 'expired')
    for (const closed of [appA1, appB1, appA2, appB2WithoutPush]) {
      assert.equal(closed.page.content, null)
      assert.equal(closed.auth.identity, null)
      assert.equal(closed.adapter.token, undefined)
    }

    // 2. Both application servers reject pre-logout Bearer tokens and missing tokens with 401.
    for (const token of [staleTokenA1, staleTokenA2, staleTokenB1, undefined]) {
      assert.equal((await env.appServerA.requestProtected(token)).status, 401)
    }
    for (const token of [staleTokenB1, staleTokenB2, staleTokenA1, undefined]) {
      assert.equal((await env.appServerB.requestProtected(token)).status, 401)
    }

    // 3. Reopening A or B with sharedSession (check-sso) finds no shared session and refuses silent access.
    const promptsBeforeReopen = env.passwordPromptsFor(USER_TRIAL)
    const reopenedA = firstDevice.openApp(env.appServerA)
    views.push(reopenedA)
    assert.equal(await reopenedA.page.open(), null)
    assert.equal(reopenedA.adapter.inits[0].onLoad, 'check-sso')
    assert.equal(env.passwordPromptsFor(USER_TRIAL), promptsBeforeReopen + 1)

    // Sign out again so B is also tested cleanly against an empty SSO session on device 2.
    await reopenedA.auth.logoutAll()
    const promptsBeforeBReopen = env.passwordPromptsFor(USER_TRIAL)
    const reopenedB = secondDevice.openApp(env.appServerB)
    views.push(reopenedB)
    assert.equal(await reopenedB.page.open(), null)
    assert.equal(reopenedB.adapter.inits[0].onLoad, 'check-sso')
    assert.equal(env.passwordPromptsFor(USER_TRIAL), promptsBeforeBReopen + 1)

    // 4. Another user's sessions on both applications remain open and unaffected.
    assert.equal(env.activeSessionCount(USER_OTHER), 1)
    assert.equal((await otherA.auth.authorize()).authenticated, true)
    assert.equal((await otherB.auth.authorize()).authenticated, true)
    assert.equal((await env.appServerA.requestProtected(otherA.adapter.token)).status, 200)
    assert.equal((await env.appServerB.requestProtected(otherB.adapter.token)).status, 200)
  } finally {
    for (const view of views) view.close()
    env.close()
  }
})

// Optional live check against a local loopback trial Keycloak 26 server.
// Without IDPASS_P233_KEYCLOAK this test is skipped and never counted as passed.
const liveUrl = process.env.IDPASS_P233_KEYCLOAK
const isLoopbackLive = (() => {
  if (!liveUrl) return false
  try {
    return ['127.0.0.1', 'localhost', '[::1]'].includes(new URL(liveUrl).hostname)
  } catch {
    return false
  }
})()

test(
  'ID-P233-CANLI yerel deneme Keycloak sunucusunda iki uygulama oturumu tüm cihazlardan çıkışla kapanır',
  {skip: isLoopbackLive ? false : 'IDPASS_P233_KEYCLOAK yerel deneme adresi verilmedi; canlı Keycloak doğrulaması yapılmadı'},
  async () => {
    const base = liveUrl.replace(/\/+$/, '')
    const ok = async response => {
      if (!response.ok) throw new Error(`Keycloak ${response.status}`)
      return response
    }
    const form = values => new URLSearchParams(values)
    const {access_token: adminToken} = await (await ok(await fetch(`${base}/realms/master/protocol/openid-connect/token`, {
      method: 'POST',
      body: form({
        grant_type: 'password',
        client_id: 'admin-cli',
        username: process.env.IDPASS_P233_ADMIN_USER ?? 'admin',
        password: process.env.IDPASS_P233_ADMIN_PASSWORD ?? '',
      }),
    }))).json()
    const api = (path, method = 'GET', body) => fetch(`${base}/admin/realms${path}`, {
      method,
      headers: {authorization: `Bearer ${adminToken}`, 'content-type': 'application/json'},
      body: body && JSON.stringify(body),
    })
    const trialRealm = `p233-${randomBytes(4).toString('hex')}`
    await ok(await api('', 'POST', {realm: trialRealm, enabled: true}))
    try {
      const password = randomBytes(18).toString('base64url')
      await ok(await api(`/${trialRealm}/users`, 'POST', {
        username: 'deneme-p233',
        email: 'deneme-p233@deneme.test',
        emailVerified: true,
        firstName: 'Deneme',
        lastName: 'Kullanici',
        enabled: true,
        credentials: [{type: 'password', value: password, temporary: false}],
      }))
      for (const client of [clientA, clientB]) {
        await ok(await api(`/${trialRealm}/clients`, 'POST', {
          ...client,
          directAccessGrantsEnabled: true,
        }))
      }
      const tokenEndpoint = `${base}/realms/${trialRealm}/protocol/openid-connect/token`
      const firstTokens = await (await ok(await fetch(tokenEndpoint, {
        method: 'POST',
        body: form({grant_type: 'password', client_id: clientA.clientId, username: 'deneme-p233', password, scope: 'openid'}),
      }))).json()
      const secondTokens = await (await ok(await fetch(tokenEndpoint, {
        method: 'POST',
        body: form({grant_type: 'password', client_id: clientB.clientId, username: 'deneme-p233', password, scope: 'openid'}),
      }))).json()

      await ok(await fetch(`${base}/realms/${trialRealm}/account/sessions?current=true`, {
        method: 'DELETE',
        headers: {accept: "application/json", authorization: `Bearer ${secondTokens.access_token}`},
      }))

      for (const [client, tokens] of [[clientA, firstTokens], [clientB, secondTokens]]) {
        const refreshed = await fetch(tokenEndpoint, {
          method: 'POST',
          body: form({grant_type: 'refresh_token', client_id: client.clientId, refresh_token: tokens.refresh_token}),
        })
        assert.equal(refreshed.ok, false)
      }
    } finally {
      await api(`/${trialRealm}`, 'DELETE')
    }
  }
)
