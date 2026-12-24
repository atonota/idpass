import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'
import {withPairwiseSubject} from '../oidc/subjects.mjs'

// IP-B24: one person signs in to two independent applications.
// The same application recognizes the person again. The two applications get no shared identifier.
// Only made-up trial data is used. Every salt is new for each run.

const origin = 'http://localhost:8080'
const realm = 'p236-deneme'
const issuer = `${origin}/realms/${realm}`
const apps = [['ada-uygulama', 'ada.example'], ['bora-uygulama', 'bora.example']].map(([clientId, host]) => {
  const salt = randomBytes(32).toString('base64url')
  const client = withPairwiseSubject({clientId, protocol: 'openid-connect', redirectUris: [`https://${host}/cb`]}, host, salt)
  return {clientId, host, salt, client}
})

// Keycloak 26 oidc-sha256-pairwise-sub-mapper: name UUID of sha256(sector + user id + salt).
// The live test below checks this copy against a real Keycloak when one is given.
function pairwise(sector, userId, salt) {
  const digest = createHash('sha256').update(sector).update(userId).update(salt).digest()
  const id = createHash('md5').update(digest).digest()
  id[6] = (id[6] & 0x0f) | 0x30
  id[8] = (id[8] & 0x3f) | 0x80
  const hex = id.toString('hex')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

const saltOf = client => client.protocolMappers.find(item => item.protocolMapper === 'oidc-sha256-pairwise-sub-mapper').config.pairwiseSubAlgorithmSalt

// Local stand-in for the keycloak-js adapter after the redirect back. No request leaves this process.
function signedIn(app, userId, sessionId = randomUUID()) {
  const sub = pairwise(app.host, userId, saltOf(app.client))
  const exp = Math.floor(Date.now() / 1000) + 300
  const tokenParsed = {iss: issuer, sub, azp: app.clientId, sid: sessionId, exp, email_verified: true}
  const idTokenParsed = {iss: issuer, sub, aud: app.clientId, azp: app.clientId, sid: sessionId, exp}
  return {authServerUrl: origin, realm, clientId: app.clientId, authenticated: true, init: async () => true, tokenParsed, idTokenParsed}
}

// Each sign-in is a fresh page with its own browser storage, as after a new visit.
async function visit(app, adapter) {
  const data = new Map()
  const storage = {getItem: k => data.get(k) ?? null, setItem: (k, v) => { data.set(k, String(v)) }, removeItem: k => { data.delete(k) }}
  const page = new Idpass(adapter, {returnTo: app.client.redirectUris[0], storage})
  await page.start()
  const result = {state: page.state.status, identity: page.identity}
  page.close()
  return result
}

test('id-p236.test.mjs#bir: aynı kişi aynı uygulamada yeniden tanınır', async () => {
  const [ada] = apps
  const person = randomUUID()
  const first = await visit(ada, signedIn(ada, person))
  const again = await visit(ada, signedIn(ada, person))
  assert.equal(first.state, 'authenticated')
  assert.equal(again.state, 'authenticated')
  assert.deepEqual(again.identity, first.identity)
  assert.equal(first.identity.issuer, issuer)

  // Another person in the same application gets another subject.
  const other = await visit(ada, signedIn(ada, randomUUID()))
  assert.notEqual(other.identity.subject, first.identity.subject)
})

test('id-p236.test.mjs#iki: iki bağımsız uygulamaya ortak tanımlayıcı verilmez', async () => {
  const [ada, bora] = apps
  const person = randomUUID()
  const inAda = await visit(ada, signedIn(ada, person))
  const inBora = await visit(bora, signedIn(bora, person))
  assert.equal(inBora.state, 'authenticated')
  assert.notEqual(inAda.identity.subject, inBora.identity.subject)
  for (const subject of [inAda.identity.subject, inBora.identity.subject]) assert.notEqual(subject, person)

  // A token issued to one application does not sign the person in to the other application.
  const borrowed = {...signedIn(bora, person), clientId: ada.clientId}
  const refused = await visit(ada, borrowed)
  assert.notEqual(refused.state, 'authenticated')
  assert.equal(refused.identity, null)
})

// Live check against a local trial Keycloak. Set IDPASS_P236_KEYCLOAK to a loopback address,
// with IDPASS_P236_ADMIN_USER and IDPASS_P236_ADMIN_PASSWORD for that trial server only.
const live = process.env.IDPASS_P236_KEYCLOAK
const loopback = live && ['127.0.0.1', 'localhost', '[::1]'].includes(new URL(live).hostname)
test('id-p236.test.mjs#canli: yerel Keycloak aynı uygulamada aynı, iki uygulamada ayrı kimlik verir',
  {skip: loopback ? false : 'IDPASS_P236_KEYCLOAK yerel deneme adresi verilmedi'}, async () => {
    const base = live.replace(/\/+$/, '')
    const form = values => new URLSearchParams(values)
    const ok = async response => { if (!response.ok) throw new Error(`Keycloak ${response.status}`); return response }
    const {access_token: admin} = await (await ok(await fetch(`${base}/realms/master/protocol/openid-connect/token`, {method: 'POST',
      body: form({grant_type: 'password', client_id: 'admin-cli', username: process.env.IDPASS_P236_ADMIN_USER, password: process.env.IDPASS_P236_ADMIN_PASSWORD})}))).json()
    const api = (path, method = 'GET', body) => fetch(`${base}/admin/realms${path}`, {method,
      headers: {authorization: `Bearer ${admin}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
    const name = `p236-${randomBytes(4).toString('hex')}`
    await ok(await api('', 'POST', {realm: name, enabled: true}))
    try {
      const password = randomBytes(18).toString('base64url')
      const created = await ok(await api(`/${name}/users`, 'POST', {username: 'deneme-kisi', email: 'deneme-kisi@deneme.test',
        emailVerified: true, firstName: 'Deneme', lastName: 'Kisi', enabled: true, credentials: [{type: 'password', value: password, temporary: false}]}))
      const userId = created.headers.get('location').split('/').pop()
      const secret = randomBytes(18).toString('base64url')
      for (const app of apps) {
        await ok(await api(`/${name}/clients`, 'POST', {...app.client, publicClient: false, secret, directAccessGrantsEnabled: true}))
      }
      const decode = jwt => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url'))
      const login = async app => {
        const body = await (await ok(await fetch(`${base}/realms/${name}/protocol/openid-connect/token`, {method: 'POST',
          body: form({grant_type: 'password', client_id: app.clientId, client_secret: secret, username: 'deneme-kisi', password, scope: 'openid'})}))).json()
        const access = decode(body.access_token), id = decode(body.id_token)
        assert.equal(access.sub, id.sub)
        return access.sub
      }
      const [ada, bora] = apps
      const first = await login(ada), again = await login(ada), other = await login(bora)
      assert.equal(again, first)
      assert.notEqual(other, first)
      assert.notEqual(first, userId)
      assert.notEqual(other, userId)
      assert.equal(first, pairwise(ada.host, userId, ada.salt))
      assert.equal(other, pairwise(bora.host, userId, bora.salt))
    } finally {
      await api(`/${name}`, 'DELETE')
    }
  })
