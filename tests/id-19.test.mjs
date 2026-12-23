// ID-19: a sign-in survives the loss of the Keycloak node that created it.
// Docker is not available in CI, so two small HTTP servers stand in for two Keycloak nodes.
// They speak the same redirect, form and token steps as Keycloak. `shared` decides whether
// they hold sessions in one cluster store or each in its own store.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {createHash, randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {ClusterNode, LocalSessionCluster, SessionFailoverTrial, TrialBrowser, localClient} from '../failover.mjs'

const ORIGIN = 'http://localhost:18190'
const client = localClient()
const USER = {username: 'deneme@example.test', password: 'Gizli-Parola-19!', sub: 'f1d0c1e9-0000-4000-8000-000000000019'}

function jwt(claims) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${part({alg: 'none'})}.${part(claims)}.`
}

function cookies(req) {
  return Object.fromEntries((req.headers.cookie ?? '').split(';').map(item => item.trim().split('=')).filter(([k]) => k))
}

async function body(req) {
  let text = ''
  for await (const chunk of req) text += chunk
  return new URLSearchParams(text)
}

// One fake Keycloak node. `store` is its session store: one Map for a cluster, separate Maps otherwise.
function fakeNode(name, store, log) {
  const issuer = `${ORIGIN}/realms/${client.realm}`
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, ORIGIN)
    const jar = cookies(req)
    log.push({node: name, path: url.pathname, method: req.method})
    const toApp = (pending) => {
      const code = randomBytes(8).toString('hex')
      store.codes.set(code, pending)
      res.writeHead(302, {location: `${pending.redirectUri}?state=${pending.state}&code=${code}`}).end()
    }
    if (url.pathname === `/realms/${client.realm}/protocol/openid-connect/auth`) {
      const pending = {
        redirectUri: url.searchParams.get('redirect_uri'), state: url.searchParams.get('state'),
        nonce: url.searchParams.get('nonce'), challenge: url.searchParams.get('code_challenge'),
      }
      if (pending.redirectUri !== client.redirectUri) return res.writeHead(400).end()
      const session = store.sessions.get(jar.KEYCLOAK_IDENTITY)
      if (session) return toApp({...pending, sub: session.sub})
      const flow = randomBytes(8).toString('hex')
      store.flows.set(flow, pending)
      res.writeHead(200, {'content-type': 'text/html', 'set-cookie': `AUTH_SESSION_ID=${flow}.${name}; Path=/realms/${client.realm}/; HttpOnly`})
      return res.end(`<html><form id="at-form-login" action="${issuer}/login-actions/authenticate?session_code=x&amp;tab_id=${flow}" method="post">` +
        '<input name="username"><input type="password" name="password"></form></html>')
    }
    if (url.pathname === `/realms/${client.realm}/login-actions/authenticate` && req.method === 'POST') {
      const form = await body(req)
      const pending = store.flows.get(url.searchParams.get('tab_id'))
      if (!pending || form.get('username') !== USER.username || form.get('password') !== USER.password) {
        return res.writeHead(200, {'content-type': 'text/html'}).end('<form action="/x"><input name="password"></form>')
      }
      const identity = randomBytes(16).toString('hex')
      store.sessions.set(identity, {sub: USER.sub, node: name})
      res.setHeader('set-cookie', `KEYCLOAK_IDENTITY=${identity}; Path=/realms/${client.realm}/; HttpOnly`)
      return toApp({...pending, sub: USER.sub})
    }
    if (url.pathname === `/realms/${client.realm}/protocol/openid-connect/token` && req.method === 'POST') {
      const form = await body(req)
      const pending = store.codes.get(form.get('code'))
      store.codes.delete(form.get('code'))
      const challenge = createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url')
      if (!pending || pending.challenge !== challenge || form.get('client_id') !== client.clientId) {
        return res.writeHead(400, {'content-type': 'application/json'}).end('{"error":"invalid_grant"}')
      }
      return res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
        access_token: 'erisim', id_token: jwt({iss: issuer, aud: client.clientId, sub: pending.sub, nonce: pending.nonce}),
      }))
    }
    res.writeHead(404).end()
  })
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({
    node: new ClusterNode({name, url: `http://127.0.0.1:${server.address().port}`}),
    close: () => new Promise(done => { server.closeAllConnections(); server.close(() => done()) }),
  })))
}

function newStore() { return {sessions: new Map(), flows: new Map(), codes: new Map()} }

async function fakeCluster({shared = true} = {}) {
  const log = []
  const one = newStore()
  const servers = [await fakeNode('kc-a', shared ? one : newStore(), log), await fakeNode('kc-b', shared ? one : newStore(), log)]
  const stopped = []
  return {
    log, stopped, sessions: one.sessions,
    nodes: servers.map(server => server.node),
    async stop(name) { stopped.push(name); await servers.find(server => server.node.name === name).close() },
    async closeAll() { for (const server of servers) await server.close().catch(() => {}) },
  }
}

const browser = () => new TrialBrowser({origin: ORIGIN, ...client})

test('ID-19-A Açık oturumla korunan sayfa diğer sunucuda parolasız açılır', async () => {
  const cluster = await fakeCluster()
  try {
    const trial = new SessionFailoverTrial(cluster, browser)
    const result = await trial.run({username: USER.username, password: USER.password})
    // The session was opened on kc-a, and only kc-a was taken down.
    assert.equal(result.home, 'kc-a')
    assert.deepEqual(cluster.stopped, ['kc-a'])
    assert.equal([...cluster.sessions.values()][0].node, 'kc-a')
    // The same browser opened the protected page on kc-b as the same user.
    assert.equal(result.survivor, 'kc-b')
    assert.deepEqual(result.returning, {status: 'page', sameUser: true})
    assert.equal(result.ok, true)
    // Only one password was ever sent, and only to kc-a before it stopped.
    const posts = cluster.log.filter(entry => entry.path.endsWith('/login-actions/authenticate'))
    assert.deepEqual(posts.map(entry => entry.node), ['kc-a'])
    // The result carries no password, cookie or token.
    const text = JSON.stringify(result)
    for (const secret of [USER.password, USER.sub, 'KEYCLOAK_IDENTITY', 'erisim']) assert.ok(!text.includes(secret))
  } finally {
    await cluster.closeAll()
  }
})

test('ID-19-B Oturum bilgisi taşımayan yeni tarayıcı önce giriş yapmak zorundadır', async () => {
  const cluster = await fakeCluster()
  try {
    const result = await new SessionFailoverTrial(cluster, browser).run({username: USER.username, password: USER.password})
    assert.deepEqual(result.fresh, {status: 'login'})
    assert.equal(result.ok, true)
    // The same check directly: a new browser on the surviving node gets the sign-in form, not the page.
    const fresh = browser()
    const opened = await fresh.openProtected(cluster.nodes[1])
    assert.deepEqual(opened, {status: 'login', node: 'kc-b'})
    assert.equal(fresh.signedIn, false)
    const codes = cluster.log.filter(entry => entry.path.endsWith('/token'))
    assert.equal(codes.length, 2, 'only the two signed-in page loads traded a code')
  } finally {
    await cluster.closeAll()
  }
})

test('Sunucular oturumu paylaşmazsa deneme oturum kaybını bildirir', async () => {
  const cluster = await fakeCluster({shared: false})
  try {
    const result = await new SessionFailoverTrial(cluster, browser).run({username: USER.username, password: USER.password})
    assert.equal(result.ok, false)
    assert.equal(result.reason, 'session-lost')
    assert.deepEqual(result.returning, {status: 'login', sameUser: false})
  } finally {
    await cluster.closeAll()
  }
})

test('Yanlış parola ile deneme başlamaz ve hiçbir sunucu kapatılmaz', async () => {
  const cluster = await fakeCluster()
  try {
    const result = await new SessionFailoverTrial(cluster, browser).run({username: USER.username, password: 'yanlis'})
    assert.deepEqual(result, {ok: false, reason: 'sign-in', home: 'kc-a', signIn: 'rejected'})
    assert.deepEqual(cluster.stopped, [])
  } finally {
    await cluster.closeAll()
  }
})

test('Kapatılan sunucu hâlâ yanıt veriyorsa deneme başarılı sayılmaz', async () => {
  const cluster = await fakeCluster()
  try {
    const keep = {...cluster, stop: async name => { cluster.stopped.push(name) }}
    const result = await new SessionFailoverTrial(keep, browser).run({username: USER.username, password: USER.password})
    assert.deepEqual(result, {ok: false, reason: 'home-still-up', home: 'kc-a'})
  } finally {
    await cluster.closeAll()
  }
})

test('Canlı yerel küme iki sunucuyu tek veritabanı, tek küme ve tek genel adresle açar', () => {
  const calls = []
  const runtime = {exec: async (args, options) => { calls.push({args, options}); return {stdout: '', stderr: ''} }}
  const cluster = new LocalSessionCluster(runtime)
  const [network, db, a, b] = cluster.plan()
  assert.deepEqual(network, ['network', 'create', 'idpass-failover-trial'])
  assert.ok(db.includes('POSTGRES_PASSWORD'))
  for (const node of [a, b]) {
    for (const setting of ['KC_CACHE=ispn', 'KC_CACHE_STACK=jdbc-ping', 'KC_CACHE_EMBEDDED_CLUSTER_NAME=idpass-failover',
      'KC_DB=postgres', 'KC_DB_URL=jdbc:postgresql://idpass-failover-db:5432/keycloak', `KC_HOSTNAME=${ORIGIN}`, '--import-realm']) {
      assert.ok(node.includes(setting), setting)
    }
    // Secrets are passed by name only. Their values stay in the child environment.
    assert.ok(node.includes('KC_DB_PASSWORD') && node.includes('KC_BOOTSTRAP_ADMIN_PASSWORD'))
    assert.ok(!node.some(arg => /PASSWORD=/.test(arg)))
  }
  assert.deepEqual(cluster.nodes.map(node => node.url), ['http://127.0.0.1:18191', 'http://127.0.0.1:18192'])
  // The trial image is built from this repository's Dockerfile, which imports keycloak.json.
  assert.match(readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8'), /COPY .*keycloak\.json \/opt\/keycloak\/data\/import\//)
  assert.deepEqual(client, {realm: 'idpass-local', clientId: 'idpass-local', redirectUri: 'http://localhost:5173/'})
  assert.throws(() => new LocalSessionCluster(runtime, {network: 'bridge'}), /kendi ağını/)
  return assert.rejects(cluster.stop('baska'), /Bilinmeyen sunucu/)
})
