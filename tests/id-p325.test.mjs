// ID-P325 (IP-S02): one node of a two-node trial cluster stops.
// The ready node keeps the valid session, and the trial measures how long the session was unreachable.
// A session that was closed before the loss must not come back on the ready node.
// CI has no Docker, so two small HTTP servers stand in for two Keycloak 26 nodes.
// They speak the same redirect, form, token and logout steps as Keycloak.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {createHash, randomBytes} from 'node:crypto'
import {ClusterNode, SessionFailoverTrial, TrialBrowser, localClient} from '@atonota/idpass/failover'

const ORIGIN = 'http://localhost:18190'
const client = localClient()
const USER = {username: 'deneme-p325@example.test', password: 'Deneme-Parola-325!', sub: 'f1d0c1e9-0000-4000-8000-000000000325'}
const issuer = `${ORIGIN}/realms/${client.realm}`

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

// `store.sessions` is the cluster session store. `staleOn` lists nodes that keep their own
// copy of a session after logout, as a broken cluster would.
function fakeNode(name, store, log, {staleOn = []} = {}) {
  const local = new Map()
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, ORIGIN)
    const jar = cookies(req)
    log.push({node: name, path: url.pathname, method: req.method})
    const toApp = pending => {
      const code = randomBytes(8).toString('hex')
      store.codes.set(code, pending)
      res.writeHead(302, {location: `${pending.redirectUri}?state=${pending.state}&code=${code}`}).end()
    }
    const base = `/realms/${client.realm}/protocol/openid-connect`
    if (url.pathname === `${base}/auth`) {
      const pending = {
        redirectUri: url.searchParams.get('redirect_uri'), state: url.searchParams.get('state'),
        nonce: url.searchParams.get('nonce'), challenge: url.searchParams.get('code_challenge'),
      }
      if (pending.redirectUri !== client.redirectUri) return res.writeHead(400).end()
      const session = store.sessions.get(jar.KEYCLOAK_IDENTITY) ?? local.get(jar.KEYCLOAK_IDENTITY)
      if (session) return toApp({...pending, sub: session.sub, sid: jar.KEYCLOAK_IDENTITY})
      const flow = randomBytes(8).toString('hex')
      store.flows.set(flow, pending)
      res.writeHead(200, {'content-type': 'text/html'})
      return res.end(`<html><form action="${issuer}/login-actions/authenticate?tab_id=${flow}" method="post">` +
        '<input name="username"><input type="password" name="password"></form></html>')
    }
    if (url.pathname === `/realms/${client.realm}/login-actions/authenticate` && req.method === 'POST') {
      const form = await body(req)
      const pending = store.flows.get(url.searchParams.get('tab_id'))
      if (!pending || form.get('username') !== USER.username || form.get('password') !== USER.password) {
        return res.writeHead(200, {'content-type': 'text/html'}).end('<form action="/x"><input name="password"></form>')
      }
      const sid = randomBytes(16).toString('hex')
      store.sessions.set(sid, {sub: USER.sub, node: name})
      res.setHeader('set-cookie', `KEYCLOAK_IDENTITY=${sid}; Path=/realms/${client.realm}/; HttpOnly`)
      return toApp({...pending, sub: USER.sub, sid})
    }
    if (url.pathname === `${base}/token` && req.method === 'POST') {
      const form = await body(req)
      const pending = store.codes.get(form.get('code'))
      store.codes.delete(form.get('code'))
      const challenge = createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url')
      if (!pending || pending.challenge !== challenge || form.get('client_id') !== client.clientId) {
        return res.writeHead(400, {'content-type': 'application/json'}).end('{"error":"invalid_grant"}')
      }
      return res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({
        access_token: 'erisim-325', id_token: jwt({iss: issuer, aud: client.clientId, sub: pending.sub, nonce: pending.nonce, sid: pending.sid}),
      }))
    }
    if (url.pathname === `${base}/logout`) {
      const hint = url.searchParams.get('id_token_hint')
      const sid = hint ? JSON.parse(Buffer.from(hint.split('.')[1], 'base64url')).sid : null
      const back = url.searchParams.get('post_logout_redirect_uri')
      if (!sid || sid !== jar.KEYCLOAK_IDENTITY || back !== client.redirectUri) return res.writeHead(400).end()
      const session = store.sessions.get(sid)
      for (const node of staleOn) node.local.set(sid, session)
      store.sessions.delete(sid)
      res.setHeader('set-cookie', `KEYCLOAK_IDENTITY=; Max-Age=0; Path=/realms/${client.realm}/`)
      return res.writeHead(302, {location: back}).end()
    }
    res.writeHead(404).end()
  })
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({
    local,
    node: new ClusterNode({name, url: `http://127.0.0.1:${server.address().port}`}),
    close: () => new Promise(done => { server.closeAllConnections(); server.close(() => done()) }),
  })))
}

async function fakeCluster({stale = false} = {}) {
  const log = []
  const store = {sessions: new Map(), flows: new Map(), codes: new Map()}
  const staleOn = []
  const servers = [await fakeNode('kc-a', store, log, {staleOn}), await fakeNode('kc-b', store, log, {staleOn})]
  if (stale) staleOn.push(servers[1])
  const stopped = []
  return {
    log, stopped, store,
    nodes: servers.map(server => server.node),
    async stop(name) { stopped.push(name); await servers.find(server => server.node.name === name).close() },
    async closeAll() { for (const server of servers) await server.close().catch(() => {}) },
  }
}

// A test clock. Every sleep moves it forward, so the measured loss is exact.
function clock() {
  let at = 1_000
  return {now: () => at, sleep: async ms => { at += ms }, tick: ms => { at += ms }}
}

const credentials = {username: USER.username, password: USER.password}

test('ID-P325-A Hazır sunucu geçerli oturumu sürdürür ve kayıp süresi ölçülür', async () => {
  const cluster = await fakeCluster()
  const time = clock()
  // The ready node fails its first two answers, as a node does while the load balancer moves traffic.
  let misses = 2
  const browser = () => new TrialBrowser({origin: ORIGIN, ...client, fetch: async (url, init) => {
    if (cluster.stopped.length && url.startsWith(cluster.nodes[1].url) && misses > 0) { misses--; throw new TypeError('fetch failed') }
    return fetch(url, init)
  }})
  try {
    const trial = new SessionFailoverTrial(cluster, browser, {now: time.now, sleep: time.sleep, retryMs: 500})
    const result = await trial.run(credentials, {checkClosed: true})
    assert.equal(result.ok, true, JSON.stringify(result))
    assert.deepEqual(cluster.stopped, ['kc-a'])
    assert.deepEqual(result.returning, {status: 'page', sameUser: true})
    // Two failed tries, 500 ms apart: the session was unreachable for 1000 ms.
    assert.equal(result.lossMs, 1000)
    assert.equal(result.attempts, 3)
    // The closed session stays closed on the ready node.
    assert.deepEqual(result.closed, {status: 'login'})
    // Passwords went only to kc-a, before it stopped.
    const posts = cluster.log.filter(entry => entry.path.endsWith('/login-actions/authenticate'))
    assert.deepEqual(posts.map(entry => entry.node), ['kc-a', 'kc-a'])
    const text = JSON.stringify(result)
    for (const secret of [USER.password, USER.sub, 'KEYCLOAK_IDENTITY', 'erisim-325']) assert.ok(!text.includes(secret))
  } finally {
    await cluster.closeAll()
  }
})

test('ID-P325-B Kapatılan oturum hazır sunucuda geri dönerse deneme başarısız olur', async () => {
  const cluster = await fakeCluster({stale: true})
  const time = clock()
  try {
    const browser = () => new TrialBrowser({origin: ORIGIN, ...client})
    const result = await new SessionFailoverTrial(cluster, browser, {now: time.now, sleep: time.sleep}).run(credentials, {checkClosed: true})
    assert.equal(result.ok, false)
    assert.equal(result.reason, 'closed-returned')
    assert.deepEqual(result.closed, {status: 'page'})
    // The valid session itself survived. Only the closed one broke the rule.
    assert.deepEqual(result.returning, {status: 'page', sameUser: true})
  } finally {
    await cluster.closeAll()
  }
})

test('ID-P325 Hazır sunucu süre içinde yanıt vermezse kayıp süresi sınırla bildirilir', async () => {
  const cluster = await fakeCluster()
  const time = clock()
  const browser = () => new TrialBrowser({origin: ORIGIN, ...client, fetch: async (url, init) => {
    if (cluster.stopped.length && url.startsWith(cluster.nodes[1].url)) throw new TypeError('fetch failed')
    return fetch(url, init)
  }})
  try {
    const trial = new SessionFailoverTrial(cluster, browser, {now: time.now, sleep: time.sleep, retryMs: 1000, maxLossMs: 3000})
    const result = await trial.run(credentials)
    assert.equal(result.ok, false)
    assert.equal(result.reason, 'survivor-unreachable')
    assert.equal(result.lossMs, 3000)
  } finally {
    await cluster.closeAll()
  }
})

test('ID-P325 Çıkış tarayıcıdaki oturum çerezini siler', async () => {
  const cluster = await fakeCluster()
  try {
    const browser = new TrialBrowser({origin: ORIGIN, ...client})
    assert.equal((await browser.signIn(cluster.nodes[0], credentials)).status, 'page')
    assert.equal(browser.signedIn, true)
    assert.deepEqual(await browser.signOut(cluster.nodes[0]), {status: 'signed-out', node: 'kc-a'})
    assert.equal(browser.signedIn, false)
    assert.equal(cluster.store.sessions.size, 0)
    // A browser that never signed in has nothing to close.
    assert.deepEqual(await new TrialBrowser({origin: ORIGIN, ...client}).signOut(cluster.nodes[0]), {status: 'error', node: 'kc-a', code: 'no-session'})
  } finally {
    await cluster.closeAll()
  }
})
