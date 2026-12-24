import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {createHash, generateKeyPairSync, randomBytes, sign as cryptoSign} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {IdentityTokenVerifier} from '../keys.mjs'
import {SecurityCenter, KeycloakAccountDevices} from '../account/security-center.mjs'
import * as entryModule from '../account/entry.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const ACCOUNT_CLIENT = 'idpass-account'
const OTHER_CLIENT = 'idpass-local'
const AYSE = '11111111-2222-4333-8444-555555555555'
const PASSWORD = 'Deneme-Parolasi-268!'

function listen(handler) {
  const server = createServer(handler)
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const {port} = server.address()
      resolve({
        port,
        origin: `http://localhost:${port}`,
        close: () => new Promise(done => { server.closeAllConnections(); server.close(() => done()) }),
      })
    })
  })
}

async function readBody(req) {
  let text = ''
  for await (const chunk of req) text += chunk
  return text
}

function parseCookies(header = '') {
  const map = new Map()
  for (const part of header.split(';')) {
    const idx = part.indexOf('=')
    if (idx > 0) map.set(part.slice(0, idx).trim(), part.slice(idx + 1).trim())
  }
  return map
}

// Isolated cookie-aware HTTP browser with an initially empty cookie jar.
class CleanBrowser {
  #jars = new Map()

  setCookie(origin, name, value) {
    const host = new URL(origin).host
    if (!this.#jars.has(host)) this.#jars.set(host, new Map())
    this.#jars.get(host).set(name, value)
  }

  cookiesFor(url) {
    const jar = this.#jars.get(new URL(url).host)
    if (!jar || jar.size === 0) return ''
    return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ')
  }

  #storeCookies(url, response) {
    const host = new URL(url).host
    const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : []
    for (const line of setCookies) {
      const [pair, ...attrs] = line.split(';')
      const at = pair.indexOf('=')
      if (at < 1) continue
      const name = pair.slice(0, at).trim()
      const value = pair.slice(at + 1).trim()
      if (name.startsWith('__Host-') && !attrs.some(a => /^\s*secure\s*$/i.test(a))) continue
      if (new URL(url).protocol === 'http:' && !['localhost', '127.0.0.1'].includes(new URL(url).hostname) &&
          attrs.some(a => /^\s*secure\s*$/i.test(a))) continue
      if (!this.#jars.has(host)) this.#jars.set(host, new Map())
      if (!value || attrs.some(a => /^\s*max-age=0\s*$/i.test(a))) this.#jars.get(host).delete(name)
      else this.#jars.get(host).set(name, value)
    }
  }

  async request(url, {method = 'GET', headers = {}, body} = {}) {
    const merged = new Headers(headers)
    const cookie = this.cookiesFor(url)
    if (cookie && !merged.has('cookie')) merged.set('cookie', cookie)
    const response = await fetch(url, {method, headers: merged, body, redirect: 'manual'})
    this.#storeCookies(url, response)
    return response
  }
}

// Local RS256 OIDC server driven by keycloak.json client definitions and protocol mappers.
async function startRealmServer({accountRedirectUri, otherRedirectUri}) {
  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const publicJwk = {...publicKey.export({format: 'jwk'}), kid: 'kc-key-268', alg: 'RS256', use: 'sig'}
  const activeRealm = entryModule.withAccountClient(realm, {
    clientId: ACCOUNT_CLIENT,
    redirectUri: accountRedirectUri,
  })
  const clients = new Map(activeRealm.clients.filter(c => c.enabled !== false).map(c => {
    const copy = structuredClone(c)
    if (copy.clientId === OTHER_CLIENT) copy.redirectUris = [otherRedirectUri]
    return [copy.clientId, copy]
  }))
  const flows = new Map()
  const codes = new Map()
  const ssoSessions = new Map()
  const log = []

  const signJwt = payload => {
    const encode = obj => Buffer.from(JSON.stringify(obj)).toString('base64url')
    const signingInput = `${encode({alg: 'RS256', typ: 'JWT', kid: publicJwk.kid})}.${encode(payload)}`
    const sig = cryptoSign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), privateKey).toString('base64url')
    return `${signingInput}.${sig}`
  }

  const audiencesForAccessToken = client => {
    const mapped = (client.protocolMappers ?? [])
      .filter(m => m.protocolMapper === 'oidc-audience-mapper' && m.config?.['access.token.claim'] === 'true')
      .map(m => m.config?.['included.client.audience'])
      .filter(Boolean)
    const list = [...new Set([...mapped, 'account'])]
    return list.length === 1 ? list[0] : list
  }

  let serverInfo
  serverInfo = await listen(async (req, res) => {
    const issuer = `${serverInfo.origin}/realms/${realm.realm}`
    const url = new URL(req.url, serverInfo.origin)
    log.push({method: req.method, path: url.pathname})

    if (req.method === 'GET' && url.pathname === `/realms/${realm.realm}/protocol/openid-connect/certs`) {
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({keys: [publicJwk]}))
      return
    }

    if (req.method === 'GET' && url.pathname === `/realms/${realm.realm}/protocol/openid-connect/auth`) {
      const clientId = url.searchParams.get('client_id')
      const redirectUri = url.searchParams.get('redirect_uri')
      const client = clients.get(clientId)
      if (!client || !client.standardFlowEnabled || !client.redirectUris?.includes(redirectUri)) {
        res.writeHead(400, {'content-type': 'text/html; charset=utf-8'}).end('<h1>İstemci bulunamadı</h1>')
        return
      }
      if (client.attributes?.['pkce.code.challenge.method'] === 'S256' &&
          (url.searchParams.get('code_challenge_method') !== 'S256' || !url.searchParams.get('code_challenge'))) {
        res.writeHead(400).end('PKCE required')
        return
      }
      const pending = {
        clientId,
        redirectUri,
        state: url.searchParams.get('state'),
        nonce: url.searchParams.get('nonce'),
        challenge: url.searchParams.get('code_challenge'),
      }
      const flowId = randomBytes(12).toString('base64url')
      flows.set(flowId, pending)
      res.writeHead(200, {'content-type': 'text/html; charset=utf-8'}).end(
        `<!doctype html><html lang="tr"><form id="kc-form-login" method="post" action="${issuer}/login-actions/authenticate?tab_id=${flowId}">` +
        '<input name="username"><input type="password" name="password"></form></html>',
      )
      return
    }

    if (req.method === 'POST' && url.pathname === `/realms/${realm.realm}/login-actions/authenticate`) {
      const form = new URLSearchParams(await readBody(req))
      const pending = flows.get(url.searchParams.get('tab_id'))
      flows.delete(url.searchParams.get('tab_id'))
      if (!pending || form.get('username') !== 'ayse@example.test' || form.get('password') !== PASSWORD) {
        res.writeHead(401).end('invalid credentials')
        return
      }
      const sso = randomBytes(16).toString('base64url')
      const sessionId = 'kc-sess-268'
      ssoSessions.set(sso, {sub: AYSE, sessionId})
      const code = randomBytes(24).toString('base64url')
      codes.set(code, {...pending, sub: AYSE, sessionId, authTime: Math.floor(Date.now() / 1000)})
      const back = new URL(pending.redirectUri)
      back.searchParams.set('state', pending.state)
      back.searchParams.set('session_state', sessionId)
      back.searchParams.set('iss', issuer)
      back.searchParams.set('code', code)
      res.writeHead(302, {
        location: back.href,
        'set-cookie': `KEYCLOAK_IDENTITY=${sso}; Path=/realms/${realm.realm}/; HttpOnly`,
      }).end()
      return
    }

    if (req.method === 'POST' && url.pathname === `/realms/${realm.realm}/protocol/openid-connect/token`) {
      const form = new URLSearchParams(await readBody(req))
      const record = codes.get(form.get('code'))
      codes.delete(form.get('code'))
      const client = clients.get(form.get('client_id'))
      const verifier = form.get('code_verifier') ?? ''
      const challenge = createHash('sha256').update(verifier).digest('base64url')
      if (!record || !client || form.get('grant_type') !== 'authorization_code' ||
          record.clientId !== client.clientId || form.get('redirect_uri') !== record.redirectUri ||
          record.challenge !== challenge) {
        res.writeHead(400, {'content-type': 'application/json'}).end(JSON.stringify({error: 'invalid_grant'}))
        return
      }
      const now = Math.floor(Date.now() / 1000)
      const idToken = signJwt({
        typ: 'ID',
        iss: issuer,
        aud: client.clientId,
        azp: client.clientId,
        sub: record.sub,
        nonce: record.nonce,
        auth_time: record.authTime,
        iat: now,
        exp: now + 300,
      })
      const accessToken = signJwt({
        typ: 'Bearer',
        iss: issuer,
        aud: audiencesForAccessToken(client),
        azp: client.clientId,
        sub: record.sub,
        auth_time: record.authTime,
        sid: record.sessionId,
        iat: now,
        exp: now + 300,
      })
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
        access_token: accessToken,
        id_token: idToken,
        token_type: 'Bearer',
        expires_in: 300,
      }))
      return
    }

    if (req.method === 'GET' && url.pathname === `/realms/${realm.realm}/account/sessions/devices`) {
      const auth = req.headers.authorization ?? ''
      if (!auth.startsWith('Bearer ')) {
        res.writeHead(401).end()
        return
      }
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify([
        {
          id: 'dev-chrome',
          browser: 'Chrome/136',
          os: 'macOS',
          mobile: false,
          current: true,
          lastAccess: Math.floor(Date.now() / 1000),
          sessions: [{id: 'kc-sess-268', current: true}],
        },
      ]))
      return
    }

    res.writeHead(404).end()
  })

  return {
    ...serverInfo,
    issuer: `${serverInfo.origin}/realms/${realm.realm}`,
    signJwt,
    log,
  }
}

test('ID-P268-A temiz tarayıcı doğrudan hesap merkezini açtığında gerçek Keycloak dönüşüyle kendi güvenlik ekranına döner', async t => {
  const {AccountCenter, KeycloakEntryVerifier, accountClientConfig, withAccountClient} = entryModule
  assert.equal(typeof AccountCenter, 'function', 'AccountCenter dışa aktarılmalı')
  assert.equal(typeof KeycloakEntryVerifier, 'function', 'KeycloakEntryVerifier dışa aktarılmalı')
  assert.equal(typeof accountClientConfig, 'function', 'accountClientConfig dışa aktarılmalı')
  assert.equal(typeof withAccountClient, 'function', 'withAccountClient dışa aktarılmalı')

  const configuredRealm = withAccountClient(realm)
  const accountClient = configuredRealm.clients.find(c => c.clientId === ACCOUNT_CLIENT)
  assert.ok(accountClient, 'idpass-account istemcisi kimlik alanına kaydedilmeli')
  assert.equal(accountClient.enabled, true)
  assert.equal(accountClient.publicClient, true)
  assert.equal(accountClient.standardFlowEnabled, true)
  assert.equal(accountClient.implicitFlowEnabled, false)
  assert.equal(accountClient.directAccessGrantsEnabled, false)
  assert.equal(accountClient.attributes?.['pkce.code.challenge.method'], 'S256')
  assert.ok(accountClient.redirectUris?.includes('http://localhost:5175/callback'))
  assert.doesNotThrow(() => IdentityTokenVerifier.forClient(configuredRealm, ACCOUNT_CLIENT, {
    library: {jwtVerify: async () => ({}), createLocalJWKSet: () => async () => ({})},
  }))

  let center
  const accountHttp = await listen(async (req, res) => {
    const response = await center.respond(new Request(`http://localhost:${accountHttp.port}${req.url}`, {
      method: req.method,
      headers: req.headers,
    }))
    for (const [name, value] of response.headers) {
      if (name.toLowerCase() !== 'set-cookie') res.setHeader(name, value)
    }
    const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : []
    if (setCookies.length) res.setHeader('set-cookie', setCookies)
    res.writeHead(response.status)
    res.end(Buffer.from(await response.arrayBuffer()))
  })
  t.after(() => accountHttp.close())

  const kc = await startRealmServer({
    accountRedirectUri: `${accountHttp.origin}/callback`,
    otherRedirectUri: 'http://localhost:5173/',
  })
  t.after(() => kc.close())

  const verifier = new KeycloakEntryVerifier({issuer: kc.issuer, clientId: ACCOUNT_CLIENT})
  const securityCenter = new SecurityCenter({
    verifyAccessToken: token => verifier.verifyAccessToken(token),
    devices: new KeycloakAccountDevices({baseUrl: kc.origin, realm: realm.realm}),
    alerts: {issuer: kc.issuer, alerts: async () => []},
    audience: ACCOUNT_CLIENT,
  })
  center = new AccountCenter({
    issuer: kc.issuer,
    clientId: ACCOUNT_CLIENT,
    redirectUri: `${accountHttp.origin}/callback`,
    verifier,
    securityCenter,
  })

  const browser = new CleanBrowser()
  assert.equal(browser.cookiesFor(accountHttp.origin), '')

  // 1. Clean browser opens account center directly.
  const entryResp = await browser.request(`${accountHttp.origin}/`)
  assert.equal(entryResp.status, 303)
  const authUrl = new URL(entryResp.headers.get('location'))
  assert.equal(authUrl.origin + authUrl.pathname, `${kc.issuer}/protocol/openid-connect/auth`)
  assert.equal(authUrl.searchParams.get('client_id'), ACCOUNT_CLIENT)
  assert.equal(authUrl.searchParams.get('redirect_uri'), `${accountHttp.origin}/callback`)
  assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256')
  const accountCookie = parseCookies(browser.cookiesFor(accountHttp.origin)).get('idpass-account')
  assert.ok(accountCookie, 'sunucu tarayıcıya kendi HttpOnly oturum çerezini vermeli')

  // 2. Clean browser loads Keycloak sign-in form and authenticates.
  const loginPage = await browser.request(authUrl.href)
  assert.equal(loginPage.status, 200)
  const html = await loginPage.text()
  const action = html.match(/action="([^"]+)"/)?.[1]
  assert.ok(action)

  const loginSubmit = await browser.request(action, {
    method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({username: 'ayse@example.test', password: PASSWORD}).toString(),
  })
  assert.equal(loginSubmit.status, 302)
  const callbackUrl = loginSubmit.headers.get('location')
  assert.ok(callbackUrl.startsWith(`${accountHttp.origin}/callback?`))
  const oneTimeCode = new URL(callbackUrl).searchParams.get('code')
  assert.ok(oneTimeCode)

  // 3. Browser follows real Keycloak callback to account center; code/state are cleared via 303 to /security.
  const cbResp = await browser.request(callbackUrl)
  assert.equal(cbResp.status, 303)
  assert.equal(cbResp.headers.get('location'), `${accountHttp.origin}/security`)

  // 4. Account owner arrives at their own security screen (HTML and JSON).
  const htmlScreen = await browser.request(`${accountHttp.origin}/security`, {headers: {accept: 'text/html'}})
  assert.equal(htmlScreen.status, 200)
  const rendered = await htmlScreen.text()
  assert.match(rendered, /data-screen="security"/)
  assert.match(rendered, new RegExp(`data-subject="${AYSE}"`))
  assert.match(rendered, /Güvenlik ekranı/)
  assert.equal(rendered.includes(oneTimeCode), false)
  assert.equal(rendered.includes(accountCookie), false)
  assert.equal(rendered.includes('kc-sess-268'), false)

  const jsonScreen = await browser.request(`${accountHttp.origin}/security`, {headers: {accept: 'application/json'}})
  assert.equal(jsonScreen.status, 200)
  const body = await jsonScreen.json()
  assert.equal(body.screen, 'security')
  assert.equal(body.issuer, kc.issuer)
  assert.equal(body.subject, AYSE)
  assert.equal(body.devices.length, 1)
  assert.equal(body.devices[0].label, 'Chrome/136, macOS')
  assert.equal(JSON.stringify(body).includes(oneTimeCode), false)
  assert.equal(JSON.stringify(body).includes('kc-sess-268'), false)
})

test('ID-P268-B başka uygulamanın oturumu, belirteci veya dönüş kodu hesap güvenlik ekranında kabul edilmez', async t => {
  const {AccountCenter, KeycloakEntryVerifier, KeycloakTokenEndpoint} = entryModule
  assert.equal(typeof AccountCenter, 'function')
  assert.equal(typeof KeycloakEntryVerifier, 'function')

  let center
  const accountHttp = await listen(async (req, res) => {
    const response = await center.respond(new Request(`http://localhost:${accountHttp.port}${req.url}`, {
      method: req.method,
      headers: req.headers,
    }))
    for (const [name, value] of response.headers) {
      if (name.toLowerCase() !== 'set-cookie') res.setHeader(name, value)
    }
    const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : []
    if (setCookies.length) res.setHeader('set-cookie', setCookies)
    res.writeHead(response.status)
    res.end(Buffer.from(await response.arrayBuffer()))
  })
  t.after(() => accountHttp.close())

  const otherRedirect = 'http://localhost:5173/'
  const kc = await startRealmServer({
    accountRedirectUri: `${accountHttp.origin}/callback`,
    otherRedirectUri: otherRedirect,
  })
  t.after(() => kc.close())

  const verifier = new KeycloakEntryVerifier({issuer: kc.issuer, clientId: ACCOUNT_CLIENT})
  center = new AccountCenter({
    issuer: kc.issuer,
    clientId: ACCOUNT_CLIENT,
    redirectUri: `${accountHttp.origin}/callback`,
    verifier,
  })

  // Obtain a real signed session & tokens from the same Keycloak realm for OTHER_CLIENT (idpass-local).
  const otherVerifier = randomBytes(32).toString('base64url')
  const otherChallenge = createHash('sha256').update(otherVerifier).digest('base64url')
  const otherBrowser = new CleanBrowser()
  const otherAuthUrl = new URL(`${kc.issuer}/protocol/openid-connect/auth`)
  otherAuthUrl.searchParams.set('client_id', OTHER_CLIENT)
  otherAuthUrl.searchParams.set('redirect_uri', otherRedirect)
  otherAuthUrl.searchParams.set('response_type', 'code')
  otherAuthUrl.searchParams.set('scope', 'openid')
  otherAuthUrl.searchParams.set('state', randomBytes(32).toString('base64url'))
  otherAuthUrl.searchParams.set('nonce', randomBytes(32).toString('base64url'))
  otherAuthUrl.searchParams.set('code_challenge', otherChallenge)
  otherAuthUrl.searchParams.set('code_challenge_method', 'S256')

  const loginPage = await otherBrowser.request(otherAuthUrl.href)
  const action = (await loginPage.text()).match(/action="([^"]+)"/)?.[1]
  const otherLogin = await otherBrowser.request(action, {
    method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({username: 'ayse@example.test', password: PASSWORD}).toString(),
  })
  const otherCallback = new URL(otherLogin.headers.get('location'))
  const otherCode = otherCallback.searchParams.get('code')

  // Obtain a second fresh authorization code for idpass-local to test code substitution on /callback.
  const loginPage2 = await otherBrowser.request(otherAuthUrl.href)
  const action2 = (await loginPage2.text()).match(/action="([^"]+)"/)?.[1]
  const otherLogin2 = await otherBrowser.request(action2, {
    method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({username: 'ayse@example.test', password: PASSWORD}).toString(),
  })
  const unusedOtherCode = new URL(otherLogin2.headers.get('location')).searchParams.get('code')

  const otherTokens = await new KeycloakTokenEndpoint({issuer: kc.issuer}).exchange({
    code: otherCode,
    codeVerifier: otherVerifier,
    clientId: OTHER_CLIENT,
    redirectUri: otherRedirect,
  })
  assert.ok(otherTokens.access_token && otherTokens.id_token)

  // 1. Verifier rejects the other application's real realm-signed ID token and access token, and swapped token types.
  await assert.rejects(verifier.verifyIdToken(otherTokens.id_token))
  await assert.rejects(verifier.verifyAccessToken(otherTokens.access_token))

  // 2. Browser carrying other application's cookies cannot open /security.
  otherBrowser.setCookie(accountHttp.origin, 'idpass-local', otherTokens.access_token)
  otherBrowser.setCookie(accountHttp.origin, 'KEYCLOAK_IDENTITY', 'foreign-sso')
  const directSecurity = await otherBrowser.request(`${accountHttp.origin}/security`, {headers: {accept: 'application/json'}})
  assert.equal(directSecurity.status, 403)

  // 3. Presenting other application's Bearer token in Authorization header or URL query is refused.
  for (const path of ['/', '/security']) {
    const bearerResp = await otherBrowser.request(`${accountHttp.origin}${path}`, {
      headers: {authorization: `Bearer ${otherTokens.access_token}`, accept: 'application/json'},
    })
    assert.equal(bearerResp.status, 403)
    const queryResp = await otherBrowser.request(`${accountHttp.origin}${path}?access_token=${encodeURIComponent(otherTokens.access_token)}`)
    assert.equal(queryResp.status, 403)
  }

  // 4. Substituting other application's authorization code into an active account center callback fails with 403.
  const entryStart = await otherBrowser.request(`${accountHttp.origin}/`)
  assert.equal(entryStart.status, 303)
  const validState = new URL(entryStart.headers.get('location')).searchParams.get('state')
  const forgedCallback = `${accountHttp.origin}/callback?` + new URLSearchParams({
    state: validState,
    code: unusedOtherCode,
    iss: kc.issuer,
  })
  const forgedResp = await otherBrowser.request(forgedCallback)
  assert.equal(forgedResp.status, 403)
  assert.equal((await otherBrowser.request(`${accountHttp.origin}/security`)).status, 403)

  // 5. HTTPS deployments issue __Host-idpass-account with Secure, HttpOnly and SameSite=Lax.
  const httpsCenter = new AccountCenter({
    issuer: 'https://id.idpass.example/realms/idpass',
    clientId: ACCOUNT_CLIENT,
    redirectUri: 'https://account.idpass.example/callback',
  })
  const httpsStart = await httpsCenter.respond(new Request('https://account.idpass.example/'))
  assert.equal(httpsStart.status, 303)
  assert.match(httpsStart.headers.get('set-cookie') ?? '', /^__Host-idpass-account=[A-Za-z0-9_-]{43}; Path=\/; Secure; HttpOnly; SameSite=Lax$/)
})
