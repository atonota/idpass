// ID-P343: priority support with a real Keycloak and a real HTTP receiver.
// The test starts its own Keycloak container with a trial realm and two trial organizations.
// Each organization signs in as its own Keycloak client and gets a signed access token.
// The support endpoint runs on a real HTTP server. Tickets go over HTTP to a separate team receiver.
// The team receiver is a local stand-in. A real support desk is not part of this test.
// Without Docker both tests are skipped. A skipped test does not count as passed.
import assert from 'node:assert/strict'
import {after, before, test} from 'node:test'
import {execFile} from 'node:child_process'
import {createServer} from 'node:http'
import {createPublicKey, randomBytes, verify as verifySignature} from 'node:crypto'
import {promisify} from 'node:util'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'
import {PRIORITY_SUPPORT, SupportTickets, supportTicketHandler} from '../cloud/support.mjs'

const run = promisify(execFile)
const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const REALM = 'idpass-p343'
const AUDIENCE = 'idpass-support'
// Trial organizations only. No real customer data.
const ORGS = {
  'p343-portal-a': {tenant: 'deneme-kurum-a'},
  'p343-portal-b': {tenant: 'deneme-kurum-b'},
}
const NAME = `idpass-p343-kc-${randomBytes(4).toString('hex')}`

async function dockerReady() {
  try {
    await run('docker', ['info', '--format', '{{.ServerVersion}}'], {timeout: 15_000})
    return true
  } catch {
    return false
  }
}
const hasDocker = await dockerReady()
const skip = hasDocker ? false : 'Docker yok. Gerçek Keycloak denemesi atlandı.'

const env = {}
const delivered = []
const servers = []

async function waitFor(url, timeoutMs) {
  const end = Date.now() + timeoutMs
  while (Date.now() < end) {
    try {
      if ((await fetch(url)).ok) return
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 1000))
  }
  throw new Error(`Keycloak açılmadı: ${url}`)
}

async function form(url, fields) {
  const response = await fetch(url, {method: 'POST', body: new URLSearchParams(fields)})
  const body = await response.json()
  if (!response.ok) throw new Error(`${url} ${response.status}`)
  return body
}

async function admin(path, init = {}) {
  const response = await fetch(`${env.base}/admin/realms${path}`, {
    ...init,
    headers: {authorization: `Bearer ${env.adminToken}`, 'content-type': 'application/json', ...init.headers},
  })
  if (!response.ok) throw new Error(`admin ${path} ${response.status}`)
  return response
}

// The server's trusted check: RS256 signature against the realm keys, expiry and token type.
function accessTokenVerifier(jwks) {
  return async token => {
    const parts = token.split('.')
    if (parts.length !== 3) throw new Error('format')
    const header = JSON.parse(Buffer.from(parts[0], 'base64url'))
    const jwk = jwks.keys.find(key => key.kid === header.kid && key.use === 'sig')
    if (header.alg !== 'RS256' || !jwk) throw new Error('key')
    const ok = verifySignature('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`),
      createPublicKey({key: jwk, format: 'jwk'}), Buffer.from(parts[2], 'base64url'))
    if (!ok) throw new Error('signature')
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url'))
    if (claims.typ !== 'Bearer' || !(claims.exp * 1000 > Date.now())) throw new Error('claims')
    return claims
  }
}

function listen(handler) {
  return new Promise(resolve => {
    const server = createServer(handler).listen(0, '127.0.0.1', () => {
      servers.push(server)
      resolve(`http://127.0.0.1:${server.address().port}`)
    })
  })
}

// Real HTTP server for the support endpoint. Node request goes to the web standard handler.
async function supportServer(handle) {
  return listen(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const response = await handle(new Request(`http://127.0.0.1${req.url}`, {
      method: req.method,
      headers: Object.entries(req.headers).filter(([, v]) => typeof v === 'string'),
      body: ['GET', 'HEAD'].includes(req.method) ? undefined : Buffer.concat(chunks),
    }))
    res.writeHead(response.status, Object.fromEntries(response.headers))
    res.end(Buffer.from(await response.arrayBuffer()))
  })
}

before(async () => {
  if (!hasDocker) return
  const password = randomBytes(18).toString('base64url')
  await run('docker', ['run', '-d', '--rm', '--name', NAME, '-p', '127.0.0.1::8080',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=admin', '-e', `KC_BOOTSTRAP_ADMIN_PASSWORD=${password}`,
    IMAGE, 'start-dev'], {timeout: 300_000})
  const {stdout} = await run('docker', ['port', NAME, '8080/tcp'])
  env.base = `http://${stdout.trim().split('\n')[0]}`
  await waitFor(`${env.base}/realms/master`, 180_000)
  env.adminToken = (await form(`${env.base}/realms/master/protocol/openid-connect/token`, {
    grant_type: 'password', client_id: 'admin-cli', username: 'admin', password,
  })).access_token

  const clients = Object.entries(ORGS).map(([clientId, org]) => {
    org.secret = randomBytes(24).toString('base64url')
    return {
      clientId, enabled: true, publicClient: false, secret: org.secret,
      serviceAccountsEnabled: true, standardFlowEnabled: false, directAccessGrantsEnabled: false,
      protocolMappers: [
        {name: 'tenant', protocol: 'openid-connect', protocolMapper: 'oidc-hardcoded-claim-mapper',
          config: {'claim.name': 'idp_tenant', 'claim.value': org.tenant, 'jsonType.label': 'String',
            'access.token.claim': 'true', 'id.token.claim': 'false', 'userinfo.token.claim': 'false'}},
        {name: 'support-audience', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
          config: {'included.custom.audience': AUDIENCE, 'access.token.claim': 'true', 'id.token.claim': 'false'}},
      ],
    }
  })
  await admin('', {method: 'POST', body: JSON.stringify({realm: REALM, enabled: true, clients})})
  env.issuer = `${env.base}/realms/${REALM}`
  env.jwks = await (await fetch(`${env.issuer}/protocol/openid-connect/certs`)).json()

  // Local stand-in for the support team's inbox. It records what arrives over HTTP.
  const receiver = await listen(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    delivered.push({lane: req.headers['x-support-lane'], ticket: JSON.parse(Buffer.concat(chunks))})
    res.writeHead(202).end()
  })
  const queue = {
    enqueue: async ticket => {
      const response = await fetch(`${receiver}/team/inbox`, {
        method: 'POST', headers: {'content-type': 'application/json', 'x-support-lane': ticket.lane},
        body: JSON.stringify(ticket),
      })
      if (response.status !== 202) throw new Error('receiver')
    },
  }
  // Trial billing records. Organization A holds a live right. Organization B's right ended yesterday.
  const now = Date.now()
  const records = {
    'deneme-kurum-a': {organization: 'deneme-kurum-a', status: 'active', entitlements: [PRIORITY_SUPPORT],
      expiresAt: new Date(now + 86_400_000).toISOString()},
    'deneme-kurum-b': {organization: 'deneme-kurum-b', status: 'active', entitlements: [PRIORITY_SUPPORT],
      expiresAt: new Date(now - 86_400_000).toISOString()},
  }
  const tickets = new SupportTickets({
    verifyAccessToken: accessTokenVerifier(env.jwks),
    subscriptions: {find: async ({organization}) => records[organization] ?? null},
    queue, issuer: env.issuer, audience: AUDIENCE, clients: Object.keys(ORGS),
  })
  env.support = await supportServer(supportTicketHandler(tickets))
})

after(async () => {
  for (const server of servers) server.close()
  if (hasDocker) await run('docker', ['rm', '-f', NAME]).catch(() => {})
})

async function tokenFor(clientId) {
  return (await form(`${env.issuer}/protocol/openid-connect/token`, {
    grant_type: 'client_credentials', client_id: clientId, client_secret: ORGS[clientId].secret,
  })).access_token
}

function send(token, body, headers = {}) {
  return fetch(`${env.support}/support/tickets`, {
    method: 'POST',
    headers: {authorization: `Bearer ${token}`, 'content-type': 'application/json', ...headers},
    body: JSON.stringify(body),
  })
}

const ask = {title: 'Deneme kurumu giriş sorunu', body: 'Doğrulama kodu gelmiyor. Bu bir deneme kaydıdır.'}

test('ID-P343-A: etkin öncelik hakkı olan deneme kurumu öncelikli ekip sırasına teslim edilir', {skip, timeout: 600_000}, async () => {
  const token = await tokenFor('p343-portal-a')
  const start = delivered.length
  const response = await send(token, ask)
  assert.equal(response.status, 201)
  const result = await response.json()
  assert.equal(result.lane, 'priority')
  assert.equal(result.organization, 'deneme-kurum-a')

  // The team receiver got exactly this ticket in the priority lane.
  const arrived = delivered.slice(start)
  assert.equal(arrived.length, 1)
  assert.equal(arrived[0].lane, 'priority')
  assert.equal(arrived[0].ticket.id, result.id)
  assert.equal(arrived[0].ticket.organization, 'deneme-kurum-a')
  assert.equal(arrived[0].ticket.client, 'p343-portal-a')
  assert.equal(arrived[0].ticket.title, ask.title)
  // The subject is the Keycloak service account of the trial organization.
  const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url'))
  assert.equal(arrived[0].ticket.subject, claims.sub)
  assert.ok(!JSON.stringify(arrived[0]).includes(token))
})

test('ID-P343-B: süresi biten hak öncelik vermez, sahte imza ve başka kurum adı reddedilir', {skip, timeout: 600_000}, async () => {
  const token = await tokenFor('p343-portal-b')
  const start = delivered.length

  // The right ended yesterday. A priority header and body field from the caller change nothing.
  const response = await send(token, {...ask, priority: 'high', lane: 'priority'}, {'x-priority': 'high'})
  assert.equal(response.status, 201)
  const result = await response.json()
  assert.equal(result.lane, 'normal')
  assert.equal(result.organization, 'deneme-kurum-b')

  // Organization B cannot borrow organization A's right.
  assert.equal((await send(token, {...ask, organization: 'deneme-kurum-a'})).status, 403)

  // A token with a broken signature is refused before anything reaches the team.
  const [h, p, s] = token.split('.')
  const claims = JSON.parse(Buffer.from(p, 'base64url'))
  const forged = `${h}.${Buffer.from(JSON.stringify({...claims, idp_tenant: 'deneme-kurum-a'})).toString('base64url')}.${s}`
  assert.equal((await send(forged, ask)).status, 401)

  const arrived = delivered.slice(start)
  assert.equal(arrived.length, 1)
  assert.equal(arrived[0].lane, 'normal')
  assert.equal(arrived[0].ticket.id, result.id)
  assert.equal(arrived[0].ticket.organization, 'deneme-kurum-b')
})
