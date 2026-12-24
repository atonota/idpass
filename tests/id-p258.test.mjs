import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {Idpass, ProtectedPage} from '../headless.mjs'
import {KeycloakAdmin} from '../alerts.mjs'
import {LoginHistory, loginHistoryHandler} from '../history.mjs'
import {AccountEntry, KeycloakTokenEndpoint, MemoryBrowserSessions, MemoryEntryTransactions} from '../account/entry.mjs'
import {ConnectedApplications, KeycloakAccountApplications} from '../account/grants.mjs'
import {KeycloakAccountDevices, KeycloakSignInAlerts, SecurityCenter} from '../account/security-center.mjs'

const ORIGIN = 'https://id.p258.example'
const REALM = 'idpass-p258'
const ISSUER = `${ORIGIN}/realms/${REALM}`
const APP_CLIENT = 'idpass-local'
const ACCOUNT_CLIENT = 'idpass-account'
const APP_RETURN = 'https://app.p258.example/'
const ACCOUNT_CALLBACK = 'https://account.p258.example/callback'
const START_MS = Date.UTC(2026, 11, 24, 9, 0, 0)

const MAC_CHROME = {
  id: 'dev-mac',
  os: 'Mac OS X',
  osVersion: '15.2',
  browser: 'Chrome/131.0',
  device: 'Mac',
  mobile: false,
  ip: '198.51.100.10',
  userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
}

const IPHONE_SAFARI = {
  id: 'dev-iphone',
  os: 'iOS',
  osVersion: '18.1',
  browser: 'Mobile Safari/18.1',
  device: 'iPhone',
  mobile: true,
  ip: '198.51.100.25',
  userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
}

const LINUX_FIREFOX = {
  id: 'dev-linux',
  os: 'Linux',
  osVersion: 'Unknown',
  browser: 'Firefox/133.0',
  device: 'Other',
  mobile: false,
  ip: '198.51.100.40',
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
}

const makeJwt = payload =>
  [{alg: 'RS256', typ: 'JWT'}, payload].map(part => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.') + '.sig'

const parseJwt = token => {
  if (typeof token !== 'string') return null
  const parts = token.split('.')
  if (parts.length !== 3) return null
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
  } catch {
    return null
  }
}

// Isolated Keycloak 26 stand-in covering OIDC code/refresh flows, Account REST API, userinfo and Admin Events API.
// Simulation only verifies product wiring; it does not substitute for two physical devices on a live service.
class IsolatedKeycloak26 {
  nowMs = START_MS
  requests = []
  #seq = 0
  #sessions = new Map()
  #codes = new Map()
  #events = []
  #consents = new Map()

  grantConsent(subject, clientId, clientName, scopes) {
    if (!this.#consents.has(subject)) this.#consents.set(subject, [])
    this.#consents.get(subject).push({
      clientId,
      clientName,
      consent: {grantedScopes: scopes.map(name => ({name}))},
    })
  }

  #issueTokens(session, clientId, nonce) {
    const nowSec = Math.floor(this.nowMs / 1000)
    const exp = nowSec + 300
    const jti = `tok-${++this.#seq}`
    const accessClaims = {
      iss: ISSUER,
      sub: session.subject,
      aud: clientId,
      azp: clientId,
      sid: session.id,
      jti,
      iat: nowSec,
      auth_time: session.startedSec,
      exp,
      email_verified: true,
    }
    const idClaims = {
      ...accessClaims,
      ...(nonce ? {nonce} : {}),
    }
    const access_token = makeJwt(accessClaims)
    const refresh_token = makeJwt({iss: ISSUER, sub: session.subject, azp: clientId, sid: session.id, typ: 'Refresh', jti: `rt-${this.#seq}`, exp: nowSec + 1800})
    const id_token = makeJwt(idClaims)
    session.clients.add(clientId)
    session.lastAccessSec = nowSec
    return {access_token, refresh_token, id_token, claims: accessClaims}
  }

  signInSession(subject, agent, clientId = APP_CLIENT) {
    const nowSec = Math.floor(this.nowMs / 1000)
    const id = `sid-p258-${++this.#seq}`
    const session = {
      id,
      subject,
      deviceId: agent.id,
      os: agent.os,
      osVersion: agent.osVersion,
      browser: agent.browser,
      device: agent.device,
      mobile: agent.mobile,
      ip: agent.ip,
      userAgent: agent.userAgent,
      startedSec: nowSec,
      lastAccessSec: nowSec,
      clients: new Set([clientId]),
    }
    this.#sessions.set(id, session)
    this.#events.push({
      id: `ev-p258-${++this.#seq}`,
      type: 'LOGIN',
      realmId: REALM,
      clientId,
      userId: subject,
      sessionId: id,
      ipAddress: agent.ip,
      time: this.nowMs,
      details: {
        auth_method: 'openid-connect',
        code_id: `code-p258-${this.#seq}`,
        user_agent: agent.userAgent,
      },
    })
    return {session, ...this.#issueTokens(session, clientId)}
  }

  authorizeAccountEntry(authUrl, sessionId) {
    const session = this.#sessions.get(sessionId)
    if (!session) throw new Error('SSO oturumu kapalı')
    const parsed = new URL(authUrl)
    const code = `acode-p258-${++this.#seq}`
    this.#codes.set(code, {
      sessionId,
      clientId: parsed.searchParams.get('client_id'),
      redirectUri: parsed.searchParams.get('redirect_uri'),
      nonce: parsed.searchParams.get('nonce'),
      challenge: parsed.searchParams.get('code_challenge'),
    })
    const back = new URL(parsed.searchParams.get('redirect_uri'))
    back.searchParams.set('state', parsed.searchParams.get('state'))
    back.searchParams.set('code', code)
    back.searchParams.set('iss', ISSUER)
    return back.href
  }

  isAlive(sessionId) {
    return this.#sessions.has(sessionId)
  }

  verifyAccessToken = async token => {
    const claims = parseJwt(token)
    if (!claims || claims.iss !== ISSUER || claims.exp * 1000 <= this.nowMs) throw new Error('invalid token')
    const session = this.#sessions.get(claims.sid)
    if (!session || session.subject !== claims.sub) throw new Error('session ended')
    return claims
  }

  verifyIdToken = async (idToken, {nonce} = {}) => {
    const claims = parseJwt(idToken)
    if (!claims || claims.iss !== ISSUER || (nonce && claims.nonce !== nonce)) throw new Error('invalid id token')
    return {issuer: claims.iss, subject: claims.sub}
  }

  refreshSession(refreshToken, expectedClient = APP_CLIENT) {
    const claims = parseJwt(refreshToken)
    if (!claims || claims.typ !== 'Refresh' || claims.azp !== expectedClient || claims.exp * 1000 <= this.nowMs) {
      throw new Error('invalid_grant')
    }
    const session = this.#sessions.get(claims.sid)
    if (!session) throw new Error('Session not active')
    return this.#issueTokens(session, expectedClient)
  }

  endSession(sessionId) {
    this.#sessions.delete(sessionId)
  }

  #activeCaller(init) {
    const header = init?.headers?.Authorization ?? init?.headers?.authorization ?? ''
    const match = /^Bearer ([^\s]+)$/.exec(header)
    if (!match) return null
    const claims = parseJwt(match[1])
    if (!claims || claims.iss !== ISSUER || claims.exp * 1000 <= this.nowMs) return null
    const session = this.#sessions.get(claims.sid)
    if (!session || session.subject !== claims.sub) return null
    return {claims, session}
  }

  fetch = async (input, init = {}) => {
    const url = new URL(String(input))
    const method = (init.method ?? 'GET').toUpperCase()
    this.requests.push({method, pathname: url.pathname, search: url.search, credentials: init.credentials})

    if (method === 'POST' && url.pathname === `/realms/${REALM}/protocol/openid-connect/token`) {
      const form = new URLSearchParams(String(init.body ?? ''))
      const grantType = form.get('grant_type')
      if (grantType === 'authorization_code') {
        const record = this.#codes.get(form.get('code'))
        this.#codes.delete(form.get('code'))
        if (!record) return Response.json({error: 'invalid_grant'}, {status: 400})
        const challenge = createHash('sha256').update(String(form.get('code_verifier') ?? '')).digest('base64url')
        if (record.clientId !== form.get('client_id') || record.redirectUri !== form.get('redirect_uri') || record.challenge !== challenge) {
          return Response.json({error: 'invalid_grant'}, {status: 400})
        }
        const session = this.#sessions.get(record.sessionId)
        if (!session) return Response.json({error: 'invalid_grant'}, {status: 400})
        const issued = this.#issueTokens(session, record.clientId, record.nonce)
        return Response.json({access_token: issued.access_token, refresh_token: issued.refresh_token, id_token: issued.id_token, token_type: 'Bearer'})
      }
      if (grantType === 'refresh_token') {
        try {
          const issued = this.refreshSession(form.get('refresh_token'), form.get('client_id'))
          return Response.json({access_token: issued.access_token, refresh_token: issued.refresh_token, id_token: issued.id_token, token_type: 'Bearer'})
        } catch {
          return Response.json({error: 'invalid_grant', error_description: 'Session not active'}, {status: 400})
        }
      }
      return Response.json({error: 'unsupported_grant_type'}, {status: 400})
    }

    if (method === 'GET' && url.pathname === `/realms/${REALM}/protocol/openid-connect/userinfo`) {
      const caller = this.#activeCaller(init)
      return caller ? Response.json({sub: caller.session.subject}) : new Response(null, {status: 401})
    }

    if (method === 'GET' && url.pathname === `/admin/realms/${REALM}/events`) {
      const header = init?.headers?.Authorization ?? init?.headers?.authorization ?? ''
      if (header !== 'Bearer service-events-token') return new Response(null, {status: 403})
      const user = url.searchParams.get('user')
      const types = url.searchParams.getAll('type')
      const list = this.#events
        .filter(ev => !user || ev.userId === user)
        .filter(ev => types.length === 0 || types.includes(ev.type))
        .sort((a, b) => b.time - a.time)
      return Response.json(list)
    }

    if (method === 'GET' && url.pathname === `/realms/${REALM}/account/applications`) {
      const caller = this.#activeCaller(init)
      if (!caller) return new Response(null, {status: 401})
      return Response.json(this.#consents.get(caller.session.subject) ?? [])
    }

    if (method === 'GET' && url.pathname === `/realms/${REALM}/account/sessions/devices`) {
      const caller = this.#activeCaller(init)
      if (!caller) return new Response(null, {status: 401})
      const own = [...this.#sessions.values()].filter(s => s.subject === caller.session.subject)
      const grouped = new Map()
      for (const s of own) {
        const entry = grouped.get(s.deviceId) ?? {
          id: s.deviceId,
          os: s.os,
          osVersion: s.osVersion,
          device: s.device,
          browser: s.browser,
          mobile: s.mobile,
          current: false,
          lastAccess: 0,
          sessions: [],
        }
        const current = s.id === caller.session.id
        entry.sessions.push({
          id: s.id,
          ipAddress: s.ip,
          started: s.startedSec,
          lastAccess: s.lastAccessSec,
          expires: s.startedSec + 36000,
          browser: s.browser,
          current,
          clients: [...s.clients].map(cid => ({clientId: cid, clientName: cid})),
        })
        entry.current ||= current
        entry.lastAccess = Math.max(entry.lastAccess, s.lastAccessSec)
        grouped.set(s.deviceId, entry)
      }
      return Response.json([...grouped.values()])
    }

    const deleteMatch = url.pathname.match(new RegExp(`^/realms/${REALM}/account/sessions/([^/]+)$`))
    if (method === 'DELETE' && deleteMatch) {
      const caller = this.#activeCaller(init)
      if (!caller) return new Response(null, {status: 401})
      const targetId = decodeURIComponent(deleteMatch[1])
      const target = this.#sessions.get(targetId)
      if (!target || target.subject !== caller.session.subject) return new Response(null, {status: 404})
      this.#sessions.delete(targetId)
      return new Response(null, {status: 204})
    }

    return new Response(null, {status: 404})
  }
}

function appDevice(server, subject, agent) {
  let sid = null
  let refreshToken = null
  const adapter = {
    authServerUrl: ORIGIN,
    realm: REALM,
    clientId: APP_CLIENT,
    authenticated: false,
    init: async () => false,
    login: async () => {
      const signed = server.signInSession(subject, agent, APP_CLIENT)
      sid = signed.session.id
      refreshToken = signed.refresh_token
      adapter.token = signed.access_token
      adapter.idToken = signed.id_token
      adapter.authenticated = true
      adapter.tokenParsed = signed.claims
      adapter.idTokenParsed = parseJwt(signed.id_token)
    },
    updateToken: async () => {
      const refreshed = server.refreshSession(refreshToken, APP_CLIENT)
      refreshToken = refreshed.refresh_token
      adapter.token = refreshed.access_token
      adapter.idToken = refreshed.id_token
      adapter.tokenParsed = refreshed.claims
      adapter.idTokenParsed = parseJwt(refreshed.id_token)
      return true
    },
    logout: async () => {
      if (sid) server.endSession(sid)
    },
    clearToken: () => {
      adapter.authenticated = false
      adapter.token = undefined
      adapter.idToken = undefined
      adapter.tokenParsed = undefined
      adapter.idTokenParsed = undefined
    },
  }
  const auth = new Idpass(adapter, {returnTo: APP_RETURN, fetch: server.fetch, now: () => server.nowMs, tabs: false})
  return {
    auth,
    adapter,
    get sid() { return sid },
    get refreshToken() { return refreshToken },
  }
}

function openAccountCenter(server) {
  const browserSessions = new MemoryBrowserSessions({now: () => server.nowMs})
  const entry = new AccountEntry({
    issuer: ISSUER,
    clientId: ACCOUNT_CLIENT,
    redirectUri: ACCOUNT_CALLBACK,
    tokens: new KeycloakTokenEndpoint({issuer: ISSUER, fetch: server.fetch}),
    verifyIdToken: server.verifyIdToken,
    verifyAccessToken: server.verifyAccessToken,
    sessions: browserSessions,
    transactions: new MemoryEntryTransactions({now: () => server.nowMs}),
    now: () => server.nowMs,
  })
  const center = new SecurityCenter({
    verifyAccessToken: server.verifyAccessToken,
    devices: new KeycloakAccountDevices({baseUrl: ORIGIN, realm: REALM, fetch: server.fetch}),
    alerts: new KeycloakSignInAlerts({
      baseUrl: ORIGIN,
      realm: REALM,
      accessToken: async () => 'service-events-token',
      fetch: server.fetch,
    }),
    audience: ACCOUNT_CLIENT,
  })
  const grants = new ConnectedApplications({
    verifyAccessToken: server.verifyAccessToken,
    provider: new KeycloakAccountApplications({baseUrl: ORIGIN, realm: REALM, fetch: server.fetch}),
    audience: ACCOUNT_CLIENT,
  })
  const admin = new KeycloakAdmin({
    url: ORIGIN,
    realm: REALM,
    token: async () => 'service-events-token',
    fetch: server.fetch,
  })
  const historyHandler = loginHistoryHandler(new LoginHistory({keycloak: admin, timeZone: 'UTC'}))

  async function enterFromDevice(deviceSessionId) {
    const {cookie} = browserSessions.issue()
    const handle = () => browserSessions.resolve(cookie)
    const started = await entry.start(handle())
    const callbackUrl = server.authorizeAccountEntry(started.url, deviceSessionId)
    const screen = await entry.complete({url: callbackUrl, session: handle()})
    const grant = browserSessions.access(handle())
    return {screen, token: grant.token}
  }

  return {center, grants, historyHandler, enterFromDevice}
}

test('id-p258.test.mjs#bir: ID-P258-A hesap merkezinden kayıp telefonun oturumu kapatılır, diğer cihaz açık kalır ve giriş geçmişi doğru görünür', async () => {
  const server = new IsolatedKeycloak26()
  server.grantConsent('u-p258-ayse', 'notlar', 'Notlar', ['email'])
  const computer = appDevice(server, 'u-p258-ayse', MAC_CHROME)
  const lostPhone = appDevice(server, 'u-p258-ayse', IPHONE_SAFARI)
  const accountCenter = openAccountCenter(server)

  await computer.auth.login()
  server.nowMs += 60_000
  await lostPhone.auth.login()
  server.nowMs += 60_000

  // Computer opens the Account Center Security screen and sees both active devices.
  const {screen, token: deskAccountToken} = await accountCenter.enterFromDevice(computer.sid)
  assert.deepEqual(screen, {screen: 'security', issuer: ISSUER, subject: 'u-p258-ayse'})

  const before = await accountCenter.center.load({token: deskAccountToken})
  assert.equal(before.devices.length, 2)
  const currentRow = before.devices.find(item => item.current)
  const phoneRow = before.devices.find(item => item.mobile)
  assert.equal(currentRow.id, 'dev-mac')
  assert.equal(phoneRow.id, 'dev-iphone')
  assert.equal(phoneRow.current, false)
  assert.equal(phoneRow.alerts.length, 1)

  // Close the lost phone's session from the Account Center.
  const after = await accountCenter.center.closeDevice({token: deskAccountToken, deviceId: phoneRow.id})

  assert.equal(server.isAlive(lostPhone.sid), false)
  assert.equal(server.isAlive(computer.sid), true)
  const deletes = server.requests.filter(req => req.method === 'DELETE')
  assert.deepEqual(deletes.map(req => req.pathname), [`/realms/${REALM}/account/sessions/${lostPhone.sid}`])
  assert.equal(deletes[0].credentials, 'omit')

  // The closed phone is removed from active devices; the other device stays open.
  const activeDevices = after.devices.filter(item => item.id !== null)
  assert.equal(activeDevices.length, 1)
  assert.equal(activeDevices[0].id, 'dev-mac')
  assert.equal(activeDevices[0].current, true)

  await computer.auth.authorize()
  assert.equal(computer.auth.state.authenticated, true)
  const computerPage = new ProtectedPage(computer.auth, () => computer.auth.sessions())
  const remainingSessions = await computerPage.open()
  assert.equal(remainingSessions.length, 1)
  assert.equal(remainingSessions[0].current, true)
  assert.equal((await accountCenter.grants.list({token: deskAccountToken})).applications.length, 1)

  // Sign-in history accurately shows both past sign-in events without leaking secrets.
  const historyRes = await accountCenter.historyHandler(new Request('https://account.p258.example/account/login-history', {
    headers: {authorization: `Bearer ${computer.adapter.token}`},
  }))
  assert.equal(historyRes.status, 200)
  const historyBody = await historyRes.json()
  assert.deepEqual(historyBody.entries, [
    {time: '2026-12-24T09:01:00.000Z', when: '24 Aralık 2026 Perşembe 09:01', device: 'Safari, iPhone'},
    {time: '2026-12-24T09:00:00.000Z', when: '24 Aralık 2026 Perşembe 09:00', device: 'Chrome, Mac'},
  ])

  const serialized = JSON.stringify({before, after, remainingSessions, historyBody})
  for (const secret of [computer.sid, lostPhone.sid, deskAccountToken, computer.adapter.token, '198.51.100', 'code-p258']) {
    if (secret === '198.51.100') {
      assert.equal(JSON.stringify({before, after, historyBody}).includes(secret), false)
    } else {
      assert.equal(serialized.includes(secret), false)
    }
  }
})

test('id-p258.test.mjs#iki: ID-P258-B kapatılan telefon yeni oturum bilgisi alamaz; mevcut cihaz, yabancı hesap ve geçersiz kimlik kapatılamaz', async () => {
  const server = new IsolatedKeycloak26()
  const computer = appDevice(server, 'u-p258-ayse', MAC_CHROME)
  const lostPhone = appDevice(server, 'u-p258-ayse', IPHONE_SAFARI)
  const otherPerson = appDevice(server, 'u-p258-bora', LINUX_FIREFOX)
  const accountCenter = openAccountCenter(server)

  await computer.auth.login()
  await lostPhone.auth.login()
  await otherPerson.auth.login()

  const {token: phoneAccountToken} = await accountCenter.enterFromDevice(lostPhone.sid)
  const {token: deskAccountToken} = await accountCenter.enterFromDevice(computer.sid)
  const {token: otherAccountToken} = await accountCenter.enterFromDevice(otherPerson.sid)
  const savedPhoneRefresh = lostPhone.refreshToken
  const savedPhoneAccess = lostPhone.adapter.token

  await accountCenter.center.closeDevice({token: deskAccountToken, deviceId: 'dev-iphone'})

  // 1. Closed phone cannot obtain new session tokens or protected application content.
  const phoneProtected = new ProtectedPage(lostPhone.auth, async () => 'gizli-icerik')
  await assert.rejects(phoneProtected.open(), {message: 'Yeniden giriş gerekli'})
  assert.equal(phoneProtected.content, null)
  assert.equal(lostPhone.auth.state.status, 'expired')
  assert.equal(lostPhone.auth.state.authenticated, false)
  await assert.rejects(lostPhone.auth.refresh(), {message: 'Yeniden giriş gerekli'})
  await assert.rejects(lostPhone.auth.sessions(), {message: 'Yeniden giriş gerekli'})

  const directRefresh = await server.fetch(`${ISSUER}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: APP_CLIENT,
      refresh_token: savedPhoneRefresh,
    }).toString(),
  })
  assert.equal(directRefresh.status, 400)

  // Closed phone also cannot enter Account Center again, read Security Center, or read login history.
  assert.throws(() => server.authorizeAccountEntry(`https://id.p258.example/auth?client_id=${ACCOUNT_CLIENT}`, lostPhone.sid))
  await assert.rejects(accountCenter.center.load({token: phoneAccountToken}), /Oturum doğrulanamadı/)
  await assert.rejects(accountCenter.center.closeDevice({token: phoneAccountToken, deviceId: 'dev-mac'}), /Oturum doğrulanamadı/)
  await assert.rejects(accountCenter.grants.list({token: phoneAccountToken}), /Oturum doğrulanamadı/)

  const eventsBefore = server.requests.filter(req => req.pathname.endsWith('/events')).length
  const closedHistoryRes = await accountCenter.historyHandler(new Request('https://account.p258.example/account/login-history', {
    headers: {authorization: `Bearer ${savedPhoneAccess}`},
  }))
  assert.equal(closedHistoryRes.status, 401)
  assert.equal(server.requests.filter(req => req.pathname.endsWith('/events')).length, eventsBefore)

  // 2. Boundary checks: current device, already-closed device, foreign account, app token and bad session ids.
  const deletesBefore = server.requests.filter(req => req.method === 'DELETE').length
  await assert.rejects(
    accountCenter.center.closeDevice({token: deskAccountToken, deviceId: 'dev-mac'}),
    error => error.code === 'CURRENT_DEVICE' && /Kullandığınız cihaz için çıkış yapın/.test(error.message),
  )
  await assert.rejects(
    accountCenter.center.closeDevice({token: deskAccountToken, deviceId: 'dev-iphone'}),
    error => error.code === 'DEVICE_NOT_FOUND' && /Cihaz bulunamadı/.test(error.message),
  )
  await assert.rejects(
    accountCenter.center.closeDevice({token: deskAccountToken, subject: 'u-p258-bora', deviceId: 'dev-linux'}),
    /Başka hesap için işlem yapılamaz/,
  )
  await assert.rejects(
    accountCenter.center.closeDevice({token: otherAccountToken, deviceId: 'dev-mac'}),
    error => error.code === 'DEVICE_NOT_FOUND',
  )
  await assert.rejects(
    accountCenter.center.closeDevice({token: computer.adapter.token, deviceId: 'dev-mac'}),
    /Oturum doğrulanamadı/,
  )
  for (const invalidDevice of ['', '.', '..', 'bad\u0000id', null, undefined, 42]) {
    await assert.rejects(accountCenter.center.closeDevice({token: deskAccountToken, deviceId: invalidDevice}), /Geçersiz cihaz/)
  }

  const rawDevices = new KeycloakAccountDevices({baseUrl: ORIGIN, realm: REALM, fetch: server.fetch})
  for (const badSession of ['', '.', '..', 'a/b', 'a?b', 'a#b', 'a\\b', {}, []]) {
    await assert.rejects(rawDevices.endSession({token: deskAccountToken, sessionId: badSession}), /Geçersiz oturum/)
  }

  assert.equal(server.requests.filter(req => req.method === 'DELETE').length, deletesBefore)
  assert.equal(server.isAlive(computer.sid), true)
  assert.equal(server.isAlive(otherPerson.sid), true)

  // Mutating caller input while token verification awaits cannot target a different device or token.
  const secondPhone = appDevice(server, 'u-p258-ayse', IPHONE_SAFARI)
  await secondPhone.auth.login()
  const mutableInput = {token: deskAccountToken, deviceId: 'dev-iphone'}
  const closing = accountCenter.center.closeDevice(mutableInput)
  mutableInput.token = otherAccountToken
  mutableInput.deviceId = 'dev-mac'
  await closing
  assert.equal(server.isAlive(secondPhone.sid), false)
  assert.equal(server.isAlive(computer.sid), true)
})
