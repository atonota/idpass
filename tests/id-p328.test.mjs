import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {createHash, randomBytes} from 'node:crypto'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'
import {Idpass, SessionStoreUnavailable} from '../headless.mjs'

// ID-P328 (IP-S05): the session store goes down and comes back.
// Keycloak 26 keeps user sessions in its database. In this trial the database is the session store.
// A throwaway Postgres and a throwaway Keycloak run on the local Colima engine.
// bir: the store stops. No access is given while it is down.
//      The store comes back. The valid sign-in works again without a new password.
// iki: the store stops. The session is removed when the store comes back.
//      That session cannot be verified, so no access is given.
// Every realm, person and password is made for this run. No production service or real data is used.
//
// IDPASS_P328_CANLI=1     runs the live trial. Without it both tests are skipped, never passed.
// IDPASS_KEYCLOAK_IMAGE   optional Keycloak image

const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const DB_IMAGE = 'postgres:16-alpine'
const PORT = 18328
const ORIGIN = `http://127.0.0.1:${PORT}`
const REALM = 'id-p328'
const CLIENT = 'id-p328-app'
const REDIRECT = 'http://localhost:5328/'
const ISSUER = `${ORIGIN}/realms/${REALM}`
const RUN = randomBytes(4).toString('hex')
const DATABASE = `idpass-p328-db-${RUN}`
const KEYCLOAK = `idpass-p328-kc-${RUN}`

const live = process.env.IDPASS_P328_CANLI === '1'
const dockerReady = live && spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0
const skip = !live ? 'IDPASS_P328_CANLI=1 verilmedi. Gerçek Keycloak ve oturum deposu denemesi yapılmadı.'
  : !dockerReady ? 'Docker çalışmıyor. Gerçek oturum deposu denemesi yapılmadı.' : false

const secrets = {db: randomBytes(24).toString('hex'), admin: randomBytes(24).toString('hex')}
const wait = ms => new Promise(done => setTimeout(done, ms))
// Secrets travel in the child environment, never in arguments.
const docker = args => execFileSync('docker', args, {
  encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
  env: {...process.env, POSTGRES_PASSWORD: secrets.db, KC_DB_PASSWORD: secrets.db, KC_BOOTSTRAP_ADMIN_PASSWORD: secrets.admin},
}).trim()
const b64 = bytes => Buffer.from(bytes).toString('base64url')
const payload = jwt => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'))
const form = body => ({method: 'POST', headers: {'content-type': 'application/x-www-form-urlencoded'}, body: new URLSearchParams(body).toString()})

async function until(check, what, tries = 1800) {
  let last
  for (let i = 0; i < tries; i++) {
    try {
      const value = await check()
      if (value) return value
    } catch (error) { last = error }
    await wait(500)
  }
  throw new Error(`${what} olmadı${last ? `: ${last.message}` : ''}`)
}

async function adminToken() {
  const response = await fetch(`${ORIGIN}/realms/master/protocol/openid-connect/token`,
    form({grant_type: 'password', client_id: 'admin-cli', username: 'trial-admin', password: secrets.admin}))
  if (response.status !== 200) throw new Error(`yönetici girişi olmadı, kod ${response.status}`)
  return (await response.json()).access_token
}

async function admin(path, {method = 'GET', body} = {}) {
  const response = await fetch(`${ORIGIN}/admin/realms${path}`, {
    method,
    headers: {authorization: `Bearer ${await adminToken()}`, ...(body ? {'content-type': 'application/json'} : {})},
    body: body ? JSON.stringify(body) : undefined,
  })
  return response
}

async function createUser(label) {
  const username = `${label}-${randomBytes(4).toString('hex')}@id-p328.example.test`
  const password = `${randomBytes(18).toString('base64url')}aA1!`
  const created = await admin(`/${REALM}/users`, {method: 'POST', body: {
    username, email: username, emailVerified: true, enabled: true, firstName: 'Deneme', lastName: 'Kisi',
    requiredActions: [], credentials: [{type: 'password', value: password, temporary: false}],
  }})
  assert.equal(created.status, 201, 'deneme kullanıcısı açılmadı')
  return {username, password}
}

// Signs in through the Keycloak login form with PKCE. The password goes only into Keycloak's form.
async function signIn({username, password}) {
  const cookies = new Map()
  const send = async (url, init = {}) => {
    const headers = {...init.headers}
    if (cookies.size) headers.cookie = [...cookies].map(([name, value]) => `${name}=${value}`).join('; ')
    const response = await fetch(url, {...init, headers, redirect: 'manual'})
    for (const line of response.headers.getSetCookie()) {
      const [pair] = line.split(';')
      const at = pair.indexOf('=')
      if (at > 0) cookies.set(pair.slice(0, at).trim(), pair.slice(at + 1).trim())
    }
    return response
  }
  const verifier = b64(randomBytes(32))
  const state = b64(randomBytes(16))
  const query = new URLSearchParams({
    client_id: CLIENT, redirect_uri: REDIRECT, response_type: 'code', scope: 'openid', state,
    code_challenge_method: 'S256', code_challenge: b64(createHash('sha256').update(verifier).digest()),
  })
  const page = await send(`${ISSUER}/protocol/openid-connect/auth?${query}`)
  const html = await page.text()
  const action = html.match(/<form[^>]*action="([^"]+)"/i)?.[1]?.replace(/&amp;/g, '&')
  assert.ok(action, 'giriş formu gelmedi')
  const posted = await send(action, form({username, password, credentialId: ''}))
  await posted.body?.cancel?.()
  const location = new URL(posted.headers.get('location'))
  assert.equal(location.searchParams.get('state'), state)
  const exchanged = await fetch(`${ISSUER}/protocol/openid-connect/token`, form({
    grant_type: 'authorization_code', code: location.searchParams.get('code'),
    redirect_uri: REDIRECT, client_id: CLIENT, code_verifier: verifier,
  }))
  assert.equal(exchanged.status, 200, 'kod belirtece dönüşmedi')
  return exchanged.json()
}

// A Node stand-in for keycloak-js 26. Every refresh is a real request to the trial Keycloak.
// Like keycloak-js, a failed refresh rejects and keeps the stored tokens.
function keycloakClient(tokens) {
  const client = {
    authServerUrl: ORIGIN,
    realm: REALM,
    clientId: CLIENT,
    authenticated: false,
    refreshRequests: [],
    async init() { return true },
    async login() { throw new Error('Bu denemede yeniden parola istenmemeli') },
    async updateToken(minValidity = 5) {
      const now = Math.floor(Date.now() / 1000)
      if (!client.refreshToken) throw Object.assign(new Error('Failed to refresh token'), {status: 400, error: 'invalid_grant'})
      if (minValidity >= 0 && client.tokenParsed.exp - now > minValidity) return false
      let response
      try {
        response = await fetch(`${ISSUER}/protocol/openid-connect/token`, form({
          grant_type: 'refresh_token', refresh_token: client.refreshToken, client_id: CLIENT,
        }))
      } catch (error) {
        client.refreshRequests.push('network')
        throw Object.assign(new Error('Failed to refresh token'), {cause: error})
      }
      client.refreshRequests.push(response.status)
      if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        client.onAuthRefreshError?.()
        throw Object.assign(new Error('Failed to refresh token'), {status: response.status, error: body.error})
      }
      set(await response.json())
      return true
    },
    clearToken() {
      const had = Boolean(client.token)
      for (const key of ['token', 'refreshToken', 'idToken', 'tokenParsed', 'refreshTokenParsed', 'idTokenParsed']) client[key] = undefined
      client.authenticated = false
      if (had) client.onAuthLogout?.()
    },
    async logout() { client.clearToken() },
  }
  function set(next) {
    client.token = next.access_token
    client.refreshToken = next.refresh_token
    client.idToken = next.id_token
    client.tokenParsed = payload(next.access_token)
    client.refreshTokenParsed = payload(next.refresh_token)
    client.idTokenParsed = payload(next.id_token)
    client.authenticated = true
  }
  set(tokens)
  return client
}

// Keycloak can answer from its memory for a short time after the store stops.
// A failure in the admin realm does not prove the user refresh failed. Check both.
async function storeDown() {
  // Separate sign-in and refresh by two whole seconds. A same-second refresh can
  // reuse the cached session without persisting a new last-refresh timestamp.
  await wait(2100)
  docker(['stop', '-t', '5', DATABASE])
  assert.equal(docker(['inspect', '-f', '{{.State.Running}}', DATABASE]), 'false')
  await until(async () => {
    const response = await fetch(`${ORIGIN}/realms/master/protocol/openid-connect/token`,
      form({grant_type: 'password', client_id: 'admin-cli', username: 'trial-admin', password: secrets.admin}))
    await response.body?.cancel?.()
    return response.status >= 500
  }, 'Keycloak depo kesintisini bildirmesi')
}

async function storeUp() {
  docker(['start', DATABASE])
  await until(() => spawnSync('docker', ['exec', DATABASE, 'pg_isready', '-U', 'keycloak', '-d', 'keycloak'], {stdio: 'ignore'}).status === 0,
    'oturum deposunun açılması')
  // Keycloak reconnects to the store on its own. The trial does not restart Keycloak.
  await until(adminToken, 'Keycloak depo bağlantısının dönmesi')
}

// Reports only versions, steps and states. Tokens, passwords and cookies never enter the record.
function record(name, steps) {
  const keycloak = docker(['inspect', '-f', '{{.Config.Image}}', KEYCLOAK])
  const db = docker(['exec', DATABASE, 'postgres', '--version'])
  console.log(JSON.stringify({test: name, node: process.version, keycloak, store: db, steps}))
}

test.before(async () => {
  if (skip) return
  // Both containers use the default local bridge. Keycloak reaches the store by its address there.
  docker(['run', '-d', '--name', DATABASE,
    '-e', 'POSTGRES_DB=keycloak', '-e', 'POSTGRES_USER=keycloak', '-e', 'POSTGRES_PASSWORD', DB_IMAGE])
  const storeAddress = await until(() => docker(['inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', DATABASE]), 'depo adresi')
  docker(['run', '-d', '--name', KEYCLOAK, '-p', `127.0.0.1:${PORT}:8080`,
    '-e', 'KC_DB=postgres', '-e', `KC_DB_URL=jdbc:postgresql://${storeAddress}:5432/keycloak`,
    '-e', 'KC_DB_USERNAME=keycloak', '-e', 'KC_DB_PASSWORD',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
    '-e', `KC_HOSTNAME=${ORIGIN}`, IMAGE, 'start-dev'])
  await until(async () => (await fetch(`${ORIGIN}/realms/master`)).ok, 'Keycloak açılışı')
  await until(adminToken, 'yönetici girişi')
  const realm = await admin('', {method: 'POST', body: {
    realm: REALM, enabled: true, accessTokenLifespan: 60, ssoSessionIdleTimeout: 1800, ssoSessionMaxLifespan: 36000,
  }})
  assert.equal(realm.status, 201, 'deneme alanı açılmadı')
  const client = await admin(`/${REALM}/clients`, {method: 'POST', body: {
    clientId: CLIENT, publicClient: true, standardFlowEnabled: true, directAccessGrantsEnabled: false,
    implicitFlowEnabled: false, redirectUris: [REDIRECT], webOrigins: ['+'],
    attributes: {'pkce.code.challenge.method': 'S256'},
  }})
  assert.equal(client.status, 201, 'deneme istemcisi açılmadı')
}, {timeout: 1_500_000})

// A failed step must not leave the store stopped for the next test.
test.afterEach(async () => {
  if (skip) return
  if (docker(['inspect', '-f', '{{.State.Running}}', DATABASE]) !== 'true') await storeUp()
})

test.after(() => {
  if (skip) return
  for (const name of [KEYCLOAK, DATABASE]) spawnSync('docker', ['rm', '-f', '-v', name], {stdio: 'ignore'})
})

async function openSession(label) {
  const user = await createUser(label)
  const client = keycloakClient(await signIn(user))
  const auth = new Idpass(client, {returnTo: REDIRECT, tabs: false})
  await auth.start()
  assert.equal(auth.state.status, 'authenticated')
  return {client, auth, subject: client.tokenParsed.sub}
}

test('id-p328.test.mjs#bir: oturum deposu dönünce geçerli giriş parolasız sürer', {skip, timeout: 1_200_000}, async () => {
  const {client, auth, subject} = await openSession('bir')
  const steps = []
  assert.deepEqual(auth.identity, {issuer: ISSUER, subject})
  steps.push({step: 'giriş', state: auth.state.status})

  // 1. The store stops. The access token is still unexpired, yet no access is given.
  await storeDown()
  assert.ok(client.tokenParsed.exp > Math.floor(Date.now() / 1000))
  await assert.rejects(auth.authorize(), SessionStoreUnavailable)
  assert.match(String(client.refreshRequests.at(-1)), /^5[0-9]{2}$/, 'Keycloak oturum yenilemede sunucu hatası vermeli')
  assert.equal(auth.state.status, 'unavailable')
  assert.equal(auth.state.authenticated, false)
  assert.equal(auth.identity, null)
  assert.equal(auth.ticket(), undefined)
  assert.ok(client.refreshToken, 'kesinti oturum anahtarını silmemeli')
  steps.push({step: 'depo durdu', state: auth.state.status, keycloak: client.refreshRequests.at(-1)})

  // 2. The store comes back. The same sign-in is verified by Keycloak again.
  await storeUp()
  const state = await until(() => auth.recheckSession().catch(error => {
    if (error instanceof SessionStoreUnavailable) return null
    throw error
  }), 'depo dönünce yeniden denetim')
  assert.equal(state.status, 'authenticated')
  assert.equal(auth.state.authenticated, true)
  assert.deepEqual(auth.identity, {issuer: ISSUER, subject})
  assert.notEqual(auth.ticket(), undefined)
  assert.equal(client.refreshRequests.at(-1), 200)
  steps.push({step: 'depo döndü', state: auth.state.status, keycloak: client.refreshRequests.at(-1)})
  record('bir', steps)
  auth.close()
})

test('id-p328.test.mjs#iki: depo dönüşünde doğrulanamayan oturum erişim almaz', {skip, timeout: 1_200_000}, async () => {
  const {client, auth, subject} = await openSession('iki')
  const steps = [{step: 'giriş', state: auth.state.status}]
  const sessions = await (await admin(`/${REALM}/users/${subject}/sessions`)).json()
  assert.equal(sessions.length, 1)

  await storeDown()
  await assert.rejects(auth.authorize(), SessionStoreUnavailable)
  assert.match(String(client.refreshRequests.at(-1)), /^5[0-9]{2}$/, 'Keycloak oturum yenilemede sunucu hatası vermeli')
  await assert.rejects(auth.recheckSession(), SessionStoreUnavailable)
  assert.equal(auth.state.authenticated, false)
  assert.equal(auth.identity, null)
  steps.push({step: 'depo durdu', state: auth.state.status, keycloak: client.refreshRequests.at(-1)})

  // The store comes back without this session. Keycloak can no longer verify it.
  await storeUp()
  await until(async () => (await admin(`/${REALM}/sessions/${sessions[0].id}`, {method: 'DELETE'})).status === 204,
    'oturumun depodan silinmesi')
  await assert.rejects(auth.recheckSession(), error => !(error instanceof SessionStoreUnavailable))
  assert.equal(auth.state.authenticated, false)
  assert.notEqual(auth.state.status, 'unavailable')
  assert.equal(auth.state.relogin, true)
  assert.equal(auth.identity, null)
  assert.equal(auth.ticket(), undefined)
  assert.equal(client.refreshToken, undefined, 'doğrulanamayan oturumun anahtarı silinmeli')
  assert.equal(client.refreshRequests.at(-1), 400)
  await assert.rejects(auth.authorize())
  assert.equal(auth.state.authenticated, false)
  steps.push({step: 'depo döndü, oturum yok', state: auth.state.status, keycloak: client.refreshRequests.at(-1)})
  record('iki', steps)
  auth.close()
})
