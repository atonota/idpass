// ID-P263 (IP-B51): Facebook sign-in through a real Keycloak 26 container.
// The test starts its own Keycloak with a trial realm. Only trial users and trial secrets are used.
// The Facebook record comes from providers/facebook.mjs. The first broker login flow comes from keycloak.json.
// The Facebook side is a local stand-in. Keycloak reaches it over HTTPS through an outgoing proxy mapping
// for graph.facebook.com. A real Facebook app and a real Facebook test user are NOT verified by this test.
// Without Docker both tests are skipped. A skipped test does not count as passed.
import assert from 'node:assert/strict'
import {after, before, test} from 'node:test'
import {execFileSync, spawnSync} from 'node:child_process'
import {createServer} from 'node:http'
import {createServer as createTlsServer} from 'node:https'
import {connect} from 'node:net'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {Idpass} from '@atonota/idpass'
import {KeycloakAccount} from '@atonota/idpass/account'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'
import {facebookProvider, facebookRecords, loginWithFacebook} from '../providers/facebook.mjs'

const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const REALM = 'idpass-p263'
const CLIENT = 'idpass-local'
const returnTo = 'http://localhost:5173/'
const shipped = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const dockerReady = spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0
const skip = !dockerReady && 'Docker yok. Gerçek Keycloak denemesi atlandı.'

// Trial data only. The approved trial account owns a verified address.
const owner = {username: 'ayse.deneme@example.test', password: randomBytes(18).toString('base64url')}
const facebookSecret = randomBytes(24).toString('base64url')
// Two trial identities at the Facebook stand-in. Both claim the same address.
// fb-owner is the approved test account. fb-intruder never proved it owns the address.
const facebookUsers = {
  'fb-owner': {id: '100000000000263', email: owner.username, first_name: 'Ayşe', last_name: 'Deneme', name: 'Ayşe Deneme'},
  'fb-intruder': {id: '100000000000999', email: owner.username, first_name: 'Başka', last_name: 'Kişi', name: 'Başka Kişi'},
}

const env = {}
const cleanup = []

function docker(args) {
  return execFileSync('docker', args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']}).trim()
}

function realmFile() {
  const client = shipped.clients.find(item => item.clientId === CLIENT)
  const flow = shipped.authenticationFlows.find(item => item.alias === facebookProvider().firstBrokerLoginFlowAlias)
  return {
    realm: REALM, enabled: true,
    loginWithEmailAllowed: shipped.loginWithEmailAllowed,
    registrationEmailAsUsername: shipped.registrationEmailAsUsername,
    duplicateEmailsAllowed: shipped.duplicateEmailsAllowed,
    verifyEmail: shipped.verifyEmail,
    clients: [{
      clientId: CLIENT, publicClient: true, standardFlowEnabled: true, directAccessGrantsEnabled: false,
      redirectUris: client.redirectUris, webOrigins: client.webOrigins,
      attributes: {'pkce.code.challenge.method': client.attributes['pkce.code.challenge.method']},
      protocolMappers: client.protocolMappers.filter(mapper => mapper.name === 'identity provider'),
    }],
    authenticationFlows: [flow],
    identityProviders: [facebookProvider({clientId: 'deneme-facebook'})],
    users: [{
      username: owner.username, email: owner.username, emailVerified: true, enabled: true,
      firstName: 'Ayşe', lastName: 'Deneme', realmRoles: [`default-roles-${REALM}`],
      credentials: [{type: 'password', value: owner.password, temporary: false}],
    }],
  }
}

// The Facebook stand-in. It answers only the two back-channel calls Keycloak's facebook provider makes.
function startFacebook(dir) {
  const codes = new Map()
  const tokens = new Map()
  const calls = []
  const server = createTlsServer({key: readFileSync(join(dir, 'fb.key')), cert: readFileSync(join(dir, 'fb.crt'))}, async (req, res) => {
    const url = new URL(req.url, 'https://graph.facebook.com')
    let body = ''
    for await (const chunk of req) body += chunk
    calls.push({method: req.method, path: url.pathname})
    if (url.pathname.endsWith('/oauth/access_token') && req.method === 'POST') {
      const fields = new URLSearchParams(body)
      const user = codes.get(fields.get('code'))
      codes.delete(fields.get('code'))
      if (!user || fields.get('client_id') !== 'deneme-facebook' || fields.get('client_secret') !== facebookSecret) {
        res.writeHead(400, {'content-type': 'application/json'}).end('{"error":{"message":"invalid"}}')
        return
      }
      const token = randomBytes(16).toString('hex')
      tokens.set(token, user)
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({access_token: token, token_type: 'bearer', expires_in: 300}))
      return
    }
    if (url.pathname.endsWith('/me') && req.method === 'GET') {
      const user = tokens.get(String(req.headers.authorization ?? '').replace(/^Bearer /i, ''))
      if (!user) { res.writeHead(401).end(); return }
      res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(facebookUsers[user]))
      return
    }
    res.writeHead(404).end()
  })
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({server, codes, calls, port: server.address().port})))
}

// Keycloak's outgoing proxy. It opens a tunnel only to graph.facebook.com and sends it to the stand-in.
function startProxy(facebookPort) {
  const server = createServer((req, res) => res.writeHead(403).end())
  server.on('connect', (req, socket) => {
    if (req.url !== 'graph.facebook.com:443') { socket.end('HTTP/1.1 403 Forbidden\r\n\r\n'); return }
    const upstream = connect(facebookPort, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      upstream.pipe(socket)
      socket.pipe(upstream)
    })
    upstream.on('error', () => socket.destroy())
    socket.on('error', () => upstream.destroy())
  })
  return new Promise(resolve => server.listen(0, '0.0.0.0', () => resolve({server, port: server.address().port})))
}

async function waitFor(url, timeoutMs) {
  const end = Date.now() + timeoutMs
  while (Date.now() < end) {
    try { if ((await fetch(url)).ok) return } catch {}
    await new Promise(resolve => setTimeout(resolve, 1000))
  }
  throw new Error('Keycloak açılmadı: ' + url + '\n' + (({stdout, stderr}) => stdout + stderr)(spawnSync('docker', ['logs', '--tail', '40', env.kc], {encoding: 'utf8'})))
}

async function adminToken() {
  const response = await fetch(`${env.base}/realms/master/protocol/openid-connect/token`, {
    method: 'POST',
    body: new URLSearchParams({grant_type: 'password', client_id: 'admin-cli', username: 'admin', password: env.adminPassword}),
  })
  if (!response.ok) throw new Error('admin token ' + response.status)
  return (await response.json()).access_token
}

async function admin(path) {
  const response = await fetch(`${env.base}/admin/realms/${REALM}${path}`, {headers: {authorization: `Bearer ${await adminToken()}`}})
  if (!response.ok) throw new Error(`admin ${path} ${response.status}`)
  return response.json()
}

const decode = jwt => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url'))
const html = text => text.replaceAll('&amp;', '&')

// A browser for one person: it keeps Keycloak cookies and follows redirects by hand.
// It stands in for the user at the Facebook dialog: the dialog approves the chosen trial identity.
class Browser {
  cookies = new Map()
  pages = []
  facebookUser = null

  #keep(response) {
    for (const line of response.headers.getSetCookie()) {
      const [pair] = line.split(';')
      const at = pair.indexOf('=')
      const value = pair.slice(at + 1)
      if (value === '' || /max-age=0/i.test(line)) this.cookies.delete(pair.slice(0, at))
      else this.cookies.set(pair.slice(0, at), value)
    }
  }

  async request(url, init = {}) {
    const headers = {...init.headers, cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ')}
    const response = await fetch(url, {...init, headers, redirect: 'manual'})
    this.#keep(response)
    return response
  }

  // Follows redirects until the app return address. Returns the callback URL or null with the last page.
  async follow(start, init) {
    let response = await this.request(start, init)
    for (let hop = 0; hop < 20; hop++) {
      const location = response.headers.get('location')
      if (!location) {
        const text = await response.text()
        this.pages.push(text)
        const form = text.match(/<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/)
        if (form && init?.password !== false) {
          response = await this.request(html(form[1]), {method: 'POST', body: new URLSearchParams({username: owner.username, password: owner.password})})
          init = {password: false}
          continue
        }
        // Keycloak asks the signed-in owner to confirm the link. The owner presses "Continue".
        const confirm = text.includes('id="kc-link-text"') && text.match(/<form[^>]*action="([^"]+)"[^>]*method="POST"/)
        if (confirm && !this.confirmed) {
          this.confirmed = true
          response = await this.request(html(confirm[1]), {method: 'POST', body: new URLSearchParams({continue: ''})})
          continue
        }
        return null
      }
      const next = new URL(location, start)
      if (next.href.startsWith(returnTo)) return next
      if (next.hostname.endsWith('facebook.com')) {
        // The Facebook dialog. The person approves; Facebook returns a code to the Keycloak broker endpoint.
        assert.equal(next.searchParams.get('client_id'), 'deneme-facebook')
        const code = randomBytes(12).toString('hex')
        env.facebook.codes.set(code, this.facebookUser)
        const back = new URL(next.searchParams.get('redirect_uri'))
        back.searchParams.set('code', code)
        back.searchParams.set('state', next.searchParams.get('state'))
        response = await this.request(back.href)
        start = back.href
        continue
      }
      response = await this.request(next.href)
      start = next.href
    }
    throw new Error('Çok fazla yönlendirme')
  }
}

// A keycloak-js shaped adapter that drives the real Keycloak with the Browser above.
function adapter(browser) {
  const client = {
    authServerUrl: env.base, realm: REALM, clientId: CLIENT, authenticated: false,
    init: async () => false,
    async login(options = {}) {
      const verifier = randomBytes(32).toString('base64url')
      const auth = new URL(`${env.base}/realms/${REALM}/protocol/openid-connect/auth`)
      auth.search = new URLSearchParams({
        client_id: CLIENT, redirect_uri: options.redirectUri ?? returnTo, response_type: 'code', scope: 'openid',
        state: randomUUID(), nonce: randomUUID(),
        code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
        ...(options.idpHint ? {kc_idp_hint: options.idpHint} : {}),
        ...(options.action ? {kc_action: options.action} : {}),
      })
      const callback = await browser.follow(auth.href)
      client.callback = callback
      if (!callback?.searchParams.get('code')) return
      const response = await fetch(`${env.base}/realms/${REALM}/protocol/openid-connect/token`, {
        method: 'POST',
        body: new URLSearchParams({grant_type: 'authorization_code', client_id: CLIENT, code: callback.searchParams.get('code'),
          redirect_uri: options.redirectUri ?? returnTo, code_verifier: verifier}),
      })
      if (!response.ok) return
      const tokens = await response.json()
      client.authenticated = true
      client.token = tokens.access_token
      client.idToken = tokens.id_token
      client.tokenParsed = decode(tokens.access_token)
      client.idTokenParsed = decode(tokens.id_token)
    },
    clearToken() { client.authenticated = false; client.token = client.tokenParsed = client.idTokenParsed = client.idToken = undefined },
  }
  return client
}

function readerFor() {
  return new KeycloakAdmin({url: env.base, realm: REALM, token: adminToken})
}

before(async () => {
  if (!dockerReady) return
  const dir = mkdtempSync(join(tmpdir(), 'idpass-p263-'))
  cleanup.push(() => rmSync(dir, {recursive: true, force: true}))
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=graph.facebook.com',
    '-addext', 'subjectAltName=DNS:graph.facebook.com', '-keyout', join(dir, 'fb.key'), '-out', join(dir, 'fb.crt')], {stdio: 'ignore'})
  const importDir = join(dir, 'import')
  mkdirSync(importDir, {mode: 0o755})
  chmodSync(importDir, 0o755)
  writeFileSync(join(importDir, 'id-p263.json'), JSON.stringify(realmFile()))
  // The vault file named by ${vault.idpass_facebook_client_secret}. Keycloak runs as uid 1000.
  const vault = join(dir, 'vault')
  mkdirSync(vault, {mode: 0o755})
  chmodSync(vault, 0o755)
  writeFileSync(join(vault, `${REALM}_idpass__facebook__client__secret`), facebookSecret)
  for (const file of ['fb.crt', 'import/id-p263.json', `vault/${REALM}_idpass__facebook__client__secret`]) chmodSync(join(dir, file), 0o644)

  env.facebook = await startFacebook(dir)
  env.proxy = await startProxy(env.facebook.port)
  cleanup.push(() => env.facebook.server.close(), () => env.proxy.server.close())

  env.kc = `idpass-p263-kc-${randomBytes(4).toString('hex')}`
  env.adminPassword = randomBytes(18).toString('base64url')
  docker(['create', '--name', env.kc, '-p', '127.0.0.1::8080', '--add-host', 'host.docker.internal:host-gateway',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=admin', '-e', `KC_BOOTSTRAP_ADMIN_PASSWORD=${env.adminPassword}`,
    IMAGE, 'start-dev', '--import-realm',
    '--vault=file', '--vault-dir=/opt/keycloak/vault',
    '--truststore-paths=/opt/keycloak/conf/fb.crt',
    `--spi-connections-http-client--default--proxy-mappings=graph\\.facebook\\.com;http://host.docker.internal:${env.proxy.port}`])
  cleanup.push(() => spawnSync('docker', ['rm', '-f', env.kc], {stdio: 'ignore'}))
  docker(['cp', join(dir, 'fb.crt'), `${env.kc}:/opt/keycloak/conf/fb.crt`])
  docker(['cp', `${importDir}/.`, `${env.kc}:/opt/keycloak/data/import`])
  docker(['cp', vault, `${env.kc}:/opt/keycloak/vault`])
  docker(['start', env.kc])
  const port = docker(['port', env.kc, '8080/tcp']).split(':').pop()
  env.base = `http://127.0.0.1:${port}`
  await waitFor(`${env.base}/realms/${REALM}/.well-known/openid-configuration`, 600000)
  const [user] = await admin(`/users?email=${encodeURIComponent(owner.username)}&exact=true`)
  env.ownerId = user.id
}, {timeout: 660000})

after(() => { for (const step of cleanup.reverse()) step() })

test('ID-P263-A onaylı deneme hesabı Facebook kimliğini bağlar ve Facebook girişi aynı hesaba onaylı döner', {skip, timeout: 120000}, async () => {
  // The owner signs in with a password and links the approved Facebook identity through Keycloak.
  const linking = new Browser()
  linking.facebookUser = 'fb-owner'
  const session = adapter(linking)
  await session.login({redirectUri: returnTo})
  assert.equal(session.tokenParsed?.sub, env.ownerId, 'the owner is signed in with the password')
  const account = new KeycloakAccount(session)
  assert.ok((await account.linkableProviders()).includes('facebook'))
  await account.link('facebook', {redirectUri: returnTo})
  assert.equal(session.callback?.searchParams.get('kc_action_status'), 'success')
  const links = await admin(`/users/${env.ownerId}/federated-identity`)
  assert.deepEqual(links.map(item => [item.identityProvider, item.userId]), [['facebook', facebookUsers['fb-owner'].id]])

  // A fresh browser signs in with Facebook only. Idpass reads the record from the real Keycloak.
  const browser = new Browser()
  browser.facebookUser = 'fb-owner'
  const auth = new Idpass(adapter(browser), {returnTo, identityProviders: () => facebookRecords(readerFor())})
  assert.deepEqual(await auth.identityProviders(), [{label: 'Facebook', action: 'idp:facebook'}])
  const state = await loginWithFacebook(auth)
  assert.equal(state.status, 'authenticated')
  assert.deepEqual(auth.identity, {issuer: `${env.base}/realms/${REALM}`, subject: env.ownerId, provider: 'facebook'})
  assert.ok(env.facebook.calls.some(call => call.path.endsWith('/oauth/access_token')), 'Keycloak called the token endpoint')
  auth.close()
})

test('ID-P263-B doğrulanmamış adresle gelen başka Facebook kimliği mevcut hesabı devralmaz', {skip, timeout: 120000}, async () => {
  const before = (await admin('/users?max=100')).map(user => user.id).sort()
  const browser = new Browser()
  browser.facebookUser = 'fb-intruder'
  const client = adapter(browser)
  const auth = new Idpass(client, {returnTo, identityProviders: () => facebookRecords(readerFor())})
  const state = await loginWithFacebook(auth)
  assert.equal(state.authenticated, false)
  assert.equal(auth.identity, null)
  assert.equal(client.token, undefined)
  assert.equal(client.callback?.searchParams.get('code') ?? null, null, 'Keycloak returned no code to the app')
  assert.match(browser.pages.at(-1) ?? '', /already exists/i)
  const links = await admin(`/users/${env.ownerId}/federated-identity`)
  assert.ok(!links.some(item => item.userId === facebookUsers['fb-intruder'].id), 'the intruder is not linked to the owner')
  assert.deepEqual((await admin('/users?max=100')).map(user => user.id).sort(), before, 'no account was created or merged')
  auth.close()
})
