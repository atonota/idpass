// ID-P268: the examples/account-center server signs the owner in with its own Keycloak client
// and returns them to their security screen. Another application's return is refused.
// Keycloak is simulated here with a local RS256 OIDC server. This is not a live acceptance.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {createHash, generateKeyPairSync, randomBytes, sign as cryptoSign} from 'node:crypto'
import {createAccountCenterServer, settingsFromEnv} from '../examples/account-center/server.mjs'

const REALM = 'idpass-deneme'
const ACCOUNT_CLIENT = 'idpass-account'
const OTHER_CLIENT = 'idpass-local'
const OWNER = '11111111-2222-4333-8444-555555555555'
const PASSWORD = 'Deneme-Parolasi-268!'

function listen(server) {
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

// A cookie-aware browser that starts with an empty cookie jar.
class CleanBrowser {
  #jars = new Map()

  cookiesFor(url) {
    const jar = this.#jars.get(new URL(url).host)
    return jar ? [...jar].map(([k, v]) => `${k}=${v}`).join('; ') : ''
  }

  async request(url, {method = 'GET', headers = {}, body} = {}) {
    const merged = new Headers(headers)
    const cookie = this.cookiesFor(url)
    if (cookie && !merged.has('cookie')) merged.set('cookie', cookie)
    const response = await fetch(url, {method, headers: merged, body, redirect: 'manual'})
    const host = new URL(url).host
    for (const line of response.headers.getSetCookie()) {
      const pair = line.split(';')[0]
      const at = pair.indexOf('=')
      if (at < 1) continue
      if (!this.#jars.has(host)) this.#jars.set(host, new Map())
      this.#jars.get(host).set(pair.slice(0, at).trim(), pair.slice(at + 1).trim())
    }
    return response
  }
}

// Simulated Keycloak realm with two public PKCE clients and RS256 tokens.
async function startKeycloak(redirects) {
  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const jwk = {...publicKey.export({format: 'jwk'}), kid: 'kc-268', alg: 'RS256', use: 'sig'}
  const flows = new Map()
  const codes = new Map()
  const issued = []
  const sign = payload => {
    const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
    const input = `${part({alg: 'RS256', typ: 'JWT', kid: jwk.kid})}.${part(payload)}`
    return `${input}.${cryptoSign('RSA-SHA256', Buffer.from(input), privateKey).toString('base64url')}`
  }
  let info
  const base = `/realms/${REALM}`
  info = await listen(createServer(async (req, res) => {
    const issuer = `${info.origin}${base}`
    const url = new URL(req.url, info.origin)
    if (req.method === 'GET' && url.pathname === `${base}/protocol/openid-connect/certs`) {
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({keys: [jwk]}))
      return
    }
    if (req.method === 'GET' && url.pathname === `${base}/protocol/openid-connect/auth`) {
      const clientId = url.searchParams.get('client_id')
      const redirectUri = url.searchParams.get('redirect_uri')
      if (redirects[clientId] !== redirectUri || url.searchParams.get('code_challenge_method') !== 'S256') {
        res.writeHead(400).end('invalid request')
        return
      }
      const flow = randomBytes(12).toString('base64url')
      flows.set(flow, {
        clientId, redirectUri, state: url.searchParams.get('state'), nonce: url.searchParams.get('nonce'),
        challenge: url.searchParams.get('code_challenge'),
      })
      res.writeHead(200, {'content-type': 'text/html; charset=utf-8'}).end(
        `<form method="post" action="${issuer}/login-actions/authenticate?tab_id=${flow}">` +
        '<input name="username"><input type="password" name="password"></form>')
      return
    }
    if (req.method === 'POST' && url.pathname === `${base}/login-actions/authenticate`) {
      const form = new URLSearchParams(await readBody(req))
      const pending = flows.get(url.searchParams.get('tab_id'))
      flows.delete(url.searchParams.get('tab_id'))
      if (!pending || form.get('username') !== 'ayse@example.test' || form.get('password') !== PASSWORD) {
        res.writeHead(401).end()
        return
      }
      const code = randomBytes(24).toString('base64url')
      codes.set(code, pending)
      issued.push(code)
      const back = new URL(pending.redirectUri)
      back.searchParams.set('state', pending.state)
      back.searchParams.set('session_state', 'kc-sess-268')
      back.searchParams.set('iss', issuer)
      back.searchParams.set('code', code)
      res.writeHead(302, {location: back.href}).end()
      return
    }
    if (req.method === 'POST' && url.pathname === `${base}/protocol/openid-connect/token`) {
      const form = new URLSearchParams(await readBody(req))
      const record = codes.get(form.get('code'))
      codes.delete(form.get('code'))
      const challenge = createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url')
      if (!record || record.clientId !== form.get('client_id') || record.redirectUri !== form.get('redirect_uri') ||
          record.challenge !== challenge) {
        res.writeHead(400, {'content-type': 'application/json'}).end(JSON.stringify({error: 'invalid_grant'}))
        return
      }
      const now = Math.floor(Date.now() / 1000)
      const common = {iss: issuer, azp: record.clientId, sub: OWNER, iat: now, exp: now + 300}
      const accessToken = sign({...common, typ: 'Bearer', aud: [record.clientId, 'account'], sid: 'kc-sess-268'})
      const idToken = sign({...common, typ: 'ID', aud: record.clientId, nonce: record.nonce})
      issued.push(accessToken, idToken)
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
        access_token: accessToken, id_token: idToken, token_type: 'Bearer', expires_in: 300,
      }))
      return
    }
    res.writeHead(404).end()
  }))
  return {...info, issuer: `${info.origin}${base}`, issued}
}

// Starts the example server on a free port, then the simulated Keycloak that knows its callback.
async function startExample(otherRedirect = 'http://localhost:5173/') {
  const lines = []
  let handler
  const holder = createServer((req, res) => handler(req, res))
  const account = await listen(holder)
  const kc = await startKeycloak({[ACCOUNT_CLIENT]: `${account.origin}/callback`, [OTHER_CLIENT]: otherRedirect})
  const example = createAccountCenterServer(
    {issuer: kc.issuer, clientId: ACCOUNT_CLIENT, origin: account.origin},
    {log: line => lines.push(line)},
  )
  handler = example.listeners('request')[0]
  return {account, kc, lines, close: async () => { await account.close(); await kc.close() }}
}

async function signIn(browser, authUrl) {
  const page = await browser.request(authUrl)
  assert.equal(page.status, 200)
  const action = (await page.text()).match(/action="([^"]+)"/)[1]
  const done = await browser.request(action, {
    method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({username: 'ayse@example.test', password: PASSWORD}).toString(),
  })
  assert.equal(done.status, 302)
  return done.headers.get('location')
}

function assertNoSecrets(text, secrets) {
  for (const secret of secrets) assert.equal(text.includes(secret), false, 'gizli değer metne yazılmamalı')
}

test('ID-P268-C örnek hesap merkezi kendi istemcisiyle girişten sonra güvenlik ekranını açar', async t => {
  const {account, kc, lines, close} = await startExample()
  t.after(close)
  const browser = new CleanBrowser()

  const entry = await browser.request(`${account.origin}/`)
  assert.equal(entry.status, 303)
  const auth = new URL(entry.headers.get('location'))
  assert.equal(auth.origin + auth.pathname, `${kc.issuer}/protocol/openid-connect/auth`)
  assert.equal(auth.searchParams.get('client_id'), ACCOUNT_CLIENT)
  assert.equal(auth.searchParams.get('redirect_uri'), `${account.origin}/callback`)
  assert.match(entry.headers.get('set-cookie'), /^idpass-account=[^;]+; Path=\/; HttpOnly; SameSite=Lax$/)

  const callback = await signIn(browser, auth.href)
  assert.ok(callback.startsWith(`${account.origin}/callback?`))
  const back = await browser.request(callback)
  assert.equal(back.status, 303)
  assert.equal(back.headers.get('location'), `${account.origin}/security`)

  const screen = await browser.request(`${account.origin}/security`, {headers: {accept: 'text/html'}})
  assert.equal(screen.status, 200)
  const html = await screen.text()
  assert.match(html, /data-screen="security"/)
  assert.match(html, new RegExp(`data-subject="${OWNER}"`))

  const cookie = browser.cookiesFor(account.origin).split('=')[1]
  const logText = lines.join('\n')
  assertNoSecrets(html, [...kc.issued, cookie])
  assertNoSecrets(logText, [...kc.issued, cookie, 'state=', 'code='])
  assert.ok(lines.some(line => line === 'GET /security 200'), 'kayıt yalnız yöntem, yol ve durum taşımalı')
})

test('ID-P268-D örnek hesap merkezi başka istemcinin dönüşünü ve belirtecini reddeder', async t => {
  const {account, kc, lines, close} = await startExample(`http://localhost:0/other`)
  t.after(close)

  // The other application starts its own sign-in, but its return is sent to the account center callback.
  const victim = new CleanBrowser()
  const entry = await victim.request(`${account.origin}/`)
  const own = new URL(entry.headers.get('location'))
  const other = new URL(own)
  other.searchParams.set('client_id', OTHER_CLIENT)
  other.searchParams.set('redirect_uri', 'http://localhost:0/other')
  const otherReturn = new URL(await signIn(victim, other.href))
  assert.equal(otherReturn.searchParams.get('state'), own.searchParams.get('state'))
  const forwarded = new URL(`${account.origin}/callback`)
  forwarded.search = otherReturn.search

  const refused = await victim.request(forwarded.href)
  assert.equal(refused.status, 403)
  assert.equal(refused.headers.get('location'), null)
  const screen = await victim.request(`${account.origin}/security`, {headers: {accept: 'application/json'}})
  assert.equal(screen.status, 403)

  // The other application finishes its own sign-in and gets a signed access token from the same realm.
  const app = new CleanBrowser()
  const codeVerifier = randomBytes(32).toString('base64url')
  const appAuth = new URL(`${kc.issuer}/protocol/openid-connect/auth`)
  appAuth.search = new URLSearchParams({
    client_id: OTHER_CLIENT, redirect_uri: 'http://localhost:0/other', response_type: 'code', scope: 'openid',
    state: 'app-state', nonce: 'app-nonce', code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(codeVerifier).digest('base64url'),
  }).toString()
  const appCode = new URL(await signIn(app, appAuth.href)).searchParams.get('code')
  const tokens = await fetch(`${kc.issuer}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({
      grant_type: 'authorization_code', code: appCode, client_id: OTHER_CLIENT,
      redirect_uri: 'http://localhost:0/other', code_verifier: codeVerifier,
    }).toString(),
  })
  assert.equal(tokens.status, 200)
  const {access_token: otherToken} = await tokens.json()
  const bearer = await victim.request(`${account.origin}/security`, {
    headers: {accept: 'application/json', authorization: `Bearer ${otherToken}`},
  })
  assert.equal(bearer.status, 403)
  const body = await bearer.text()

  assertNoSecrets(body, kc.issued)
  assertNoSecrets(lines.join('\n'), [...kc.issued, 'state=', 'code='])
  assert.ok(lines.includes('GET /callback 403'))

  // An unknown path is logged without its text, so a value put into the address never reaches the log.
  const odd = await victim.request(`${account.origin}/${otherToken}`)
  assert.equal(odd.status, 404)
  assert.equal(lines.at(-1), 'GET (başka yol) 404')
})

test('ID-P268-E örnek ayarları ortamdan okur ve eksik adresi reddeder', () => {
  const settings = settingsFromEnv({IDPASS_ISSUER: 'http://localhost:8080/realms/idpass-deneme'})
  assert.deepEqual(settings, {
    issuer: 'http://localhost:8080/realms/idpass-deneme',
    clientId: ACCOUNT_CLIENT,
    origin: 'http://localhost:5175',
    port: 5175,
  })
  assert.throws(() => settingsFromEnv({}), /IDPASS_ISSUER/)
  assert.throws(() => settingsFromEnv({IDPASS_ISSUER: 'http://localhost:8080/realms/x', IDPASS_ACCOUNT_ORIGIN: 'http://localhost:5175/yol'}),
    /IDPASS_ACCOUNT_ORIGIN/)
})
