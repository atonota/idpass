import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, LogoutReceiver, ProtectedPage} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const authServerUrl = 'http://localhost:8080'
const issuer = `${authServerUrl}/realms/${realm.realm}`
const BACKCHANNEL_EVENT = 'http://schemas.openid.net/event/backchannel-logout'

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
  const evilPair = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  )
  return {
    privateKey: pair.privateKey,
    evilPrivateKey: evilPair.privateKey,
    jwks: {
      keys: [{
        kty: 'RSA',
        kid: 'realm-sig-1',
        use: 'sig',
        alg: 'RS256',
        n: publicJwk.n,
        e: publicJwk.e,
      }],
    },
  }
})()

function encodeBase64Url(bytes) {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function encodeJsonPart(value) {
  return encodeBase64Url(new TextEncoder().encode(JSON.stringify(value)))
}

async function signJwt(privateKey, header, payload) {
  const signingInput = `${encodeJsonPart(header)}.${encodeJsonPart(payload)}`
  const signature = await globalThis.crypto.subtle.sign(
    {name: 'RSASSA-PKCS1-v1_5'},
    privateKey,
    new TextEncoder().encode(signingInput)
  )
  return `${signingInput}.${encodeBase64Url(new Uint8Array(signature))}`
}

// In-memory Keycloak 26 OIDC SSO & Back-Channel Logout 1.0 stand-in driven by keycloak.json.
class LocalKeycloak {
  #keys
  #clients = new Map()
  #endpoints = new Map()
  #ssoSessions = new Map()
  #seq = 0
  nowMs = Date.now()
  deliveries = []

  constructor(keys, extraClients = []) {
    this.#keys = keys
    for (const client of [...realm.clients, ...extraClients]) {
      this.#clients.set(client.clientId, client)
    }
  }

  fetch = async url => {
    if (String(url) === `${issuer}/protocol/openid-connect/certs`) {
      return {
        ok: true,
        status: 200,
        json: async () => this.#keys.jwks,
      }
    }
    return {ok: false, status: 404, json: async () => ({})}
  }

  registerEndpoint(logoutUrl, receiver) {
    this.#endpoints.set(logoutUrl, receiver)
  }

  createSsoSession(subject) {
    const sid = `sso-${++this.#seq}`
    this.#ssoSessions.set(sid, {
      sid,
      subject,
      active: true,
      participatingClients: new Set(),
    })
    return sid
  }

  isSessionActive(sid) {
    return this.#ssoSessions.get(sid)?.active === true
  }

  async signLogoutToken(overrides = {}, headerOverrides = {}, key = this.#keys.privateKey) {
    const now = Math.floor(this.nowMs / 1000)
    const header = {alg: 'RS256', typ: 'logout+jwt', kid: 'realm-sig-1', ...headerOverrides}
    const payload = {
      iss: issuer,
      sub: 'user-13',
      aud: 'idpass-local',
      iat: now,
      exp: now + 120,
      jti: `logout-${++this.#seq}`,
      sid: 'sso-1',
      events: {[BACKCHANNEL_EVENT]: {}},
      ...overrides,
    }
    return signJwt(key, header, payload)
  }

  adapter(clientId, ssoSessionId) {
    const clientConfig = this.#clients.get(clientId)
    assert.ok(clientConfig, `unknown client: ${clientId}`)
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
        const session = server.#ssoSessions.get(ssoSessionId)
        assert.ok(session && session.active, 'active SSO session is required')
        session.participatingClients.add(clientId)
        const exp = Math.floor(server.nowMs / 1000) + 300
        adapter.authenticated = true
        adapter.sessionId = session.sid
        adapter.token = `access-${clientId}-${session.sid}-secret`
        adapter.tokenParsed = {
          iss: issuer,
          sub: session.subject,
          azp: clientId,
          sid: session.sid,
          exp,
          email_verified: true,
        }
        adapter.idTokenParsed = {
          iss: issuer,
          sub: session.subject,
          aud: clientId,
          azp: clientId,
          sid: session.sid,
          exp,
        }
      },
      async updateToken() {
        const session = server.#ssoSessions.get(ssoSessionId)
        if (!adapter.authenticated || !session?.active || !session.participatingClients.has(clientId)) {
          adapter.onAuthRefreshError?.()
          throw new Error('session closed')
        }
        return true
      },
      async logout(options) {
        const allowedPostLogout = (clientConfig.attributes?.['post.logout.redirect.uris'] ?? '').split('##')
        assert.ok(allowedPostLogout.includes(options.redirectUri))
        const session = server.#ssoSessions.get(ssoSessionId)
        if (!session || !session.active) return
        session.active = false
        for (const joinedClientId of session.participatingClients) {
          const joined = server.#clients.get(joinedClientId)
          const logoutUrl = joined?.attributes?.['backchannel.logout.url']
          if (!joined || joined.enabled === false || joined.frontchannelLogout === true || !logoutUrl) continue
          const receiver = server.#endpoints.get(logoutUrl)
          if (!receiver) continue
          const sessionRequired = joined.attributes?.['backchannel.logout.session.required'] !== 'false'
          const logoutToken = await server.signLogoutToken({
            sub: session.subject,
            aud: joinedClientId,
            ...(sessionRequired ? {sid: session.sid} : {sid: undefined}),
          })
          const response = await receiver.handle({
            method: 'POST',
            url: logoutUrl,
            headers: {'content-type': 'application/x-www-form-urlencoded'},
            body: new URLSearchParams({logout_token: logoutToken}).toString(),
          })
          server.deliveries.push({clientId: joinedClientId, logoutUrl, status: response.status})
        }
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

async function setupThreeReceivers() {
  const keys = await signingKeysPromise
  // Third test application has a logout endpoint too, so ID-13-B tests session participation rather than missing config.
  const thirdClientConfig = {
    clientId: 'idpass-reports',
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
    },
  }
  const keycloak = new LocalKeycloak(keys, [thirdClientConfig])
  const extendedRealm = {...realm, clients: [...realm.clients, thirdClientConfig]}

  const createRecipient = clientConfig => {
    const receiver = LogoutReceiver.forClient(extendedRealm, clientConfig.clientId, {
      authServerUrl,
      fetch: (url, init) => keycloak.fetch(url, init),
      now: () => keycloak.nowMs,
    })
    const notifications = []
    receiver.subscribe(event => notifications.push(event))
    keycloak.registerEndpoint(receiver.logoutUrl, receiver)
    return {
      clientId: clientConfig.clientId,
      returnTo: clientConfig.redirectUris[0],
      receiver,
      notifications,
      bindSession(ssoSessionId, label = clientConfig.clientId) {
        const adapter = keycloak.adapter(clientConfig.clientId, ssoSessionId)
        const auth = new Idpass(adapter, {returnTo: clientConfig.redirectUris[0], logoutReceiver: receiver})
        const page = new ProtectedPage(auth, async () => {
          if (!keycloak.isSessionActive(ssoSessionId)) throw new Error('401')
          return `${label}:${ssoSessionId}`
        })
        return {adapter, auth, page}
      },
    }
  }

  const [firstClient, secondClient] = realm.clients
  const first = createRecipient(firstClient)
  const second = createRecipient(secondClient)
  const third = createRecipient(thirdClientConfig)
  return {keycloak, keys, first, second, third}
}

test('Keycloak yapılandırması iki uygulamanın ortak çıkış bildirim adresini kaydeder', () => {
  const registered = realm.clients.filter(client =>
    client.enabled === true &&
    client.protocol === 'openid-connect' &&
    client.frontchannelLogout === false &&
    typeof client.attributes?.['backchannel.logout.url'] === 'string' &&
    client.attributes['backchannel.logout.url'].length > 0
  )
  assert.equal(registered.length, 2)
  const urls = new Set(registered.map(client => client.attributes['backchannel.logout.url']))
  assert.equal(urls.size, 2)
  for (const client of registered) {
    assert.equal(client.directAccessGrantsEnabled, false)
    assert.equal(client.implicitFlowEnabled, false)
    assert.equal(client.attributes['pkce.code.challenge.method'], 'S256')
    assert.equal(client.attributes['backchannel.logout.session.required'], 'true')
  }
})

test('ID-13-A iki deneme alıcısıyla ortak çıkışta iki uygulama da kendi oturumu için bildirim alır', async () => {
  const {keycloak, first, second, third} = await setupThreeReceivers()
  const sharedSso = keycloak.createSsoSession('user-ayse')

  // Connect only the first two receivers to the user's SSO session.
  const firstApp = first.bindSession(sharedSso, 'uygulama-1')
  const secondApp = second.bindSession(sharedSso, 'uygulama-2')
  const thirdApp = third.bindSession(keycloak.createSsoSession('unused-guest'), 'uygulama-3')
  await thirdApp.auth.start()

  await firstApp.auth.login()
  await secondApp.auth.login()
  assert.equal(await firstApp.page.open(), `uygulama-1:${sharedSso}`)
  assert.equal(await secondApp.page.open(), `uygulama-2:${sharedSso}`)
  assert.deepEqual(firstApp.auth.identity, {issuer, subject: 'user-ayse'})
  assert.deepEqual(secondApp.auth.identity, {issuer, subject: 'user-ayse'})

  await firstApp.auth.logout()

  assert.equal(first.receiver.received, 1)
  assert.equal(second.receiver.received, 1)
  assert.deepEqual(first.notifications, [{
    issuer,
    clientId: first.clientId,
    subject: 'user-ayse',
    sessionId: sharedSso,
    closed: 1,
  }])
  assert.deepEqual(second.notifications, [{
    issuer,
    clientId: second.clientId,
    subject: 'user-ayse',
    sessionId: sharedSso,
    closed: 1,
  }])

  for (const joined of [firstApp, secondApp]) {
    assert.deepEqual(joined.auth.state, {status: 'guest', authenticated: false})
    assert.equal(joined.auth.identity, null)
    assert.equal(joined.adapter.token, undefined)
    assert.equal(joined.page.content, null)
    await assert.rejects(joined.auth.authorize(), {message: 'Giriş gerekli'})
  }

  // Notifications must not carry raw tokens or secrets.
  const serialized = JSON.stringify([first.notifications, second.notifications])
  assert.equal(serialized.includes('secret') || serialized.includes('logout_token'), false)
})

test('ID-13-B oturuma katılmayan üçüncü uygulamaya ortak çıkış bildirimi gitmez', async () => {
  const {keycloak, first, second, third} = await setupThreeReceivers()
  const sharedSso = keycloak.createSsoSession('user-ayse')

  const firstApp = first.bindSession(sharedSso)
  const secondApp = second.bindSession(sharedSso)
  const thirdApp = third.bindSession(keycloak.createSsoSession('idle-slot'))
  await thirdApp.auth.start()

  await firstApp.auth.login()
  await secondApp.auth.login()

  // Initiate shared logout from the second participating application this time.
  await secondApp.auth.logout()

  assert.equal(first.receiver.received, 1)
  assert.equal(second.receiver.received, 1)
  assert.equal(third.receiver.received, 0)
  assert.deepEqual(third.notifications, [])
  assert.equal(keycloak.deliveries.some(delivery => delivery.clientId === third.clientId), false)
  assert.deepEqual(thirdApp.auth.state, {status: 'guest', authenticated: false})
})

test('Kapsam dışı: ortak çıkış bildirimi başka kullanıcının oturumunu kapatmaz', async () => {
  const {keycloak, first, second, third} = await setupThreeReceivers()
  const ayseSso = keycloak.createSsoSession('user-ayse')
  const mehmetSso = keycloak.createSsoSession('user-mehmet')

  const ayseFirst = first.bindSession(ayseSso, 'ayse-1')
  const ayseSecond = second.bindSession(ayseSso, 'ayse-2')
  const mehmetFirst = first.bindSession(mehmetSso, 'mehmet-1')
  const mehmetSecond = second.bindSession(mehmetSso, 'mehmet-2')
  const mehmetThird = third.bindSession(mehmetSso, 'mehmet-3')

  for (const instance of [ayseFirst, ayseSecond, mehmetFirst, mehmetSecond, mehmetThird]) {
    await instance.auth.login()
    assert.ok(await instance.page.open())
  }

  await ayseFirst.auth.logout()

  assert.equal(ayseFirst.auth.state.authenticated, false)
  assert.equal(ayseSecond.auth.state.authenticated, false)
  assert.equal(ayseFirst.page.content, null)
  assert.equal(ayseSecond.page.content, null)

  // Mehmet's sessions on all three applications stay open and authorized.
  for (const [instance, prefix] of [
    [mehmetFirst, 'mehmet-1'],
    [mehmetSecond, 'mehmet-2'],
    [mehmetThird, 'mehmet-3'],
  ]) {
    assert.deepEqual(instance.auth.state, {status: 'authenticated', authenticated: true})
    assert.deepEqual(instance.auth.identity, {issuer, subject: 'user-mehmet'})
    assert.equal(instance.page.content, `${prefix}:${mehmetSso}`)
    assert.equal((await instance.auth.authorize()).authenticated, true)
  }
  assert.equal(third.receiver.received, 0)
})

test('Geçersiz imza, yanlış hedef, nonce içeren veya tekrarlanan çıkış belirteçleri reddedilir ve sır sızdırmaz', async () => {
  const {keycloak, keys, first, second} = await setupThreeReceivers()
  const activeSso = keycloak.createSsoSession('user-42')
  const activeApp = second.bindSession(activeSso, 'portal')
  await activeApp.auth.login()
  await activeApp.page.open()

  const wrongAudienceToken = await keycloak.signLogoutToken({
    aud: first.clientId,
    sub: 'user-42',
    sid: activeSso,
  })
  const nonceToken = await keycloak.signLogoutToken({
    aud: second.clientId,
    sub: 'user-42',
    sid: activeSso,
    nonce: 'id-token-replay',
  })
  const missingSessionToken = await keycloak.signLogoutToken({
    aud: second.clientId,
    sub: 'user-42',
    sid: undefined,
  })
  const evilSignatureToken = await keycloak.signLogoutToken(
    {aud: second.clientId, sub: 'user-42', sid: activeSso},
    {},
    keys.evilPrivateKey
  )
  const expiredToken = await keycloak.signLogoutToken({
    aud: second.clientId,
    sub: 'user-42',
    sid: activeSso,
    iat: Math.floor(keycloak.nowMs / 1000) - 600,
    exp: Math.floor(keycloak.nowMs / 1000) - 1,
  })

  for (const badToken of [wrongAudienceToken, nonceToken, missingSessionToken, evilSignatureToken, expiredToken]) {
    await assert.rejects(second.receiver.notify(badToken), err => {
      assert.equal(err.message.includes(badToken), false)
      assert.equal(err.message, 'Geçersiz çıkış bildirimi')
      return true
    })
    const res = await second.receiver.handle({
      method: 'POST',
      url: second.receiver.logoutUrl,
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({logout_token: badToken}).toString(),
    })
    assert.equal(res.status, 400)
    assert.equal(res.headers['cache-control'], 'no-store')
  }

  const getRes = await second.receiver.handle({method: 'GET', url: second.receiver.logoutUrl})
  assert.equal(getRes.status, 405)
  assert.equal(getRes.headers['cache-control'], 'no-store')

  // Active session was untouched by every rejected attempt.
  assert.equal(activeApp.auth.state.authenticated, true)
  assert.equal(activeApp.page.content, `portal:${activeSso}`)

  // Valid token works once and its jti cannot be replayed.
  const validToken = await keycloak.signLogoutToken({
    aud: second.clientId,
    sub: 'user-42',
    sid: activeSso,
    jti: 'jti-unique-1',
  })
  const firstDelivery = await second.receiver.handle(new Request(second.receiver.logoutUrl, {
    method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({logout_token: validToken}),
  }))
  assert.equal(firstDelivery.status, 200)
  assert.equal(firstDelivery.headers['cache-control'], 'no-store')
  assert.equal(activeApp.auth.state.authenticated, false)
  assert.equal(activeApp.page.content, null)

  const replayDelivery = await second.receiver.handle({
    method: 'POST',
    url: second.receiver.logoutUrl,
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({logout_token: validToken}).toString(),
  })
  assert.equal(replayDelivery.status, 400)
})

test('Frappe bağdaştırıcısı ortak çıkış alıcısını bağlar ve istemci kapanınca kaydı çözer', async () => {
  const {keycloak, first} = await setupThreeReceivers()
  const sso = keycloak.createSsoSession('user-frappe')
  const adapter = keycloak.adapter(first.clientId, sso)
  const view = fromFrappe(adapter, {lang: 'en_GB'}, {
    returnTo: first.returnTo,
    logoutReceiver: first.receiver,
  })
  await view.login()
  assert.equal(view.state.authenticated, true)

  const logoutToken = await keycloak.signLogoutToken({
    aud: first.clientId,
    sub: 'user-frappe',
    sid: sso,
  })
  const event = await first.receiver.notify(logoutToken)
  assert.equal(event.closed, 1)
  assert.deepEqual(view.state, {status: 'guest', authenticated: false})
  view.close()
  first.receiver.close()
  assert.equal((await first.receiver.handle({method: 'POST'})).status, 503)
})

test('Ortak çıkış bildirimi süren yenilemeyi iptal eder ve anahtar dönüşümünde yeni imzayı doğrular', async () => {
  const {keycloak, second} = await setupThreeReceivers()
  const sso = keycloak.createSsoSession('user-renew')
  const joined = second.bindSession(sso, 'portal')
  await joined.auth.login()

  const gate = Promise.withResolvers()
  joined.adapter.updateToken = () => gate.promise
  const pendingAuthorize = joined.auth.authorize()
  await new Promise(resolve => setImmediate(resolve))

  const rotatedPair = await globalThis.crypto.subtle.generateKey(
    {name: 'ECDSA', namedCurve: 'P-256'},
    true,
    ['sign', 'verify']
  )
  const rotatedPublic = await globalThis.crypto.subtle.exportKey('jwk', rotatedPair.publicKey)
  const baseFetch = keycloak.fetch
  keycloak.fetch = async url => {
    const res = await baseFetch(url)
    const body = await res.json()
    return {
      ok: true,
      status: 200,
      json: async () => ({
        keys: [
          ...body.keys,
          {kty: 'EC', crv: 'P-256', kid: 'ec-rotated-2', use: 'sig', alg: 'ES256', x: rotatedPublic.x, y: rotatedPublic.y},
        ],
      }),
    }
  }

  const now = Math.floor(keycloak.nowMs / 1000)
  const headerPart = encodeJsonPart({alg: 'ES256', typ: 'logout+jwt', kid: 'ec-rotated-2'})
  const payloadPart = encodeJsonPart({
    iss: issuer,
    sub: 'user-renew',
    aud: second.clientId,
    iat: now,
    exp: now + 120,
    jti: 'rotated-jti-1',
    sid: sso,
    events: {[BACKCHANNEL_EVENT]: {}},
  })
  const esSig = await globalThis.crypto.subtle.sign(
    {name: 'ECDSA', hash: 'SHA-256'},
    rotatedPair.privateKey,
    new TextEncoder().encode(`${headerPart}.${payloadPart}`)
  )
  const rotatedToken = `${headerPart}.${payloadPart}.${encodeBase64Url(new Uint8Array(esSig))}`

  // Prime cache with initial RSA key, then deliver ES256 token signed with newly rotated kid.
  const unusedToken = await keycloak.signLogoutToken({aud: second.clientId, sub: 'nobody', sid: 'sso-none'})
  await second.receiver.verify(unusedToken)

  const delivered = await second.receiver.notify(rotatedToken)
  assert.equal(delivered.closed, 1)
  joined.adapter.authenticated = true
  joined.adapter.token = 'late-stale-token'
  gate.resolve(true)

  await assert.rejects(pendingAuthorize, {message: 'Oturum değişti'})
  assert.equal(joined.adapter.token, undefined)
  assert.deepEqual(joined.auth.state, {status: 'guest', authenticated: false})
})
