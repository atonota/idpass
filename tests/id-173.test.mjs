// ID-173: a sign-in outlives a restart of its Keycloak server. A closed session stays closed.
// Docker is not available in CI. A small HTTP server stands in for Keycloak.
// It speaks the same sign-in, token and admin steps that the trial uses.
// A fake runtime starts and stops that server when the trial runs Docker commands.
// The `db` object stands for the trial database. It outlives every restart.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {createServer as createNetServer} from 'node:net'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {LocalRestartServer, SessionRestartTrial} from '../cloud/session-restart.mjs'
import {ClusterNode, TrialBrowser, localClient} from '../failover.mjs'

const client = localClient()
const KC = 'idpass-restart-kc'

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = createNetServer()
    probe.once('error', reject)
    probe.listen(0, '127.0.0.1', () => {
      const {port} = probe.address()
      probe.close(() => resolve(port))
    })
  })
}

// The fake id token is read only by the trial browser. The trial trusts the admin answers instead.
function jwt(claims) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${part({alg: 'none'})}.${part(claims)}.`
}

function cookies(req) {
  return Object.fromEntries((req.headers.cookie ?? '').split(';').map(item => item.trim().split('=')).filter(([key]) => key))
}

async function form(req) {
  let text = ''
  for await (const chunk of req) text += chunk
  return text
}

// One fake Keycloak server process. `memory` is lost on every stop. `db` is kept.
// persist: sessions are written to the database.
// revokeKeepsDb: a faulty logout that clears memory but leaves the session in the database.
// foreignSession: the session list also holds a session of another user.
function fakeKeycloak({port, db, admin, persist = true, revokeKeepsDb = false, foreignSession = false}) {
  const origin = `http://127.0.0.1:${port}`
  const issuer = `${origin}/realms/${client.realm}`
  const adminToken = randomBytes(16).toString('hex')
  let memory
  let server

  const handler = async (req, res) => {
    const url = new URL(req.url, origin)
    const jar = cookies(req)
    const json = (status, value) => res.writeHead(status, {'content-type': 'application/json'}).end(JSON.stringify(value))
    const toApp = pending => {
      const code = randomBytes(8).toString('hex')
      memory.codes.set(code, pending)
      res.writeHead(302, {location: `${pending.redirectUri}?state=${pending.state}&code=${code}`}).end()
    }

    if (url.pathname === `/realms/${client.realm}/.well-known/openid-configuration`) return json(200, {issuer})

    if (url.pathname === '/realms/master/protocol/openid-connect/token' && req.method === 'POST') {
      const body = new URLSearchParams(await form(req))
      if (body.get('client_id') !== 'admin-cli' || body.get('username') !== 'trial-admin' || body.get('password') !== admin()) {
        return json(401, {error: 'invalid_grant'})
      }
      return json(200, {access_token: adminToken})
    }

    if (url.pathname.startsWith(`/admin/realms/${client.realm}/`)) {
      if (req.headers.authorization !== `Bearer ${adminToken}`) return res.writeHead(401).end()
      const rest = url.pathname.slice(`/admin/realms/${client.realm}`.length)
      if (rest === '/users' && req.method === 'POST') {
        const body = JSON.parse(await form(req))
        const id = randomUUID()
        db.users.set(id, {id, username: body.username, password: body.credentials[0].value})
        return res.writeHead(201, {location: `${origin}/admin/realms/${client.realm}/users/${id}`}).end()
      }
      const match = rest.match(/^\/users\/([^/]+)\/(logout|sessions)$/)
      if (!match || !db.users.has(match[1])) return res.writeHead(404).end()
      const userId = match[1]
      if (match[2] === 'logout' && req.method === 'POST') {
        for (const [identity, session] of memory.sessions) {
          if (session.userId === userId) memory.sessions.delete(identity)
        }
        if (!revokeKeepsDb) {
          for (const [identity, session] of db.sessions) {
            if (session.userId === userId) db.sessions.delete(identity)
          }
        }
        return res.writeHead(204).end()
      }
      if (match[2] === 'sessions' && req.method === 'GET') {
        const list = [...memory.sessions.values()].filter(session => session.userId === userId)
        if (foreignSession) list.push({id: randomUUID(), userId: randomUUID(), clients: {'c-1': client.clientId}})
        return json(200, list)
      }
      return res.writeHead(405).end()
    }

    if (url.pathname === `/realms/${client.realm}/protocol/openid-connect/auth`) {
      const pending = {
        redirectUri: url.searchParams.get('redirect_uri'), state: url.searchParams.get('state'),
        nonce: url.searchParams.get('nonce'), challenge: url.searchParams.get('code_challenge'),
      }
      if (pending.redirectUri !== client.redirectUri) return res.writeHead(400).end()
      const session = memory.sessions.get(jar.KEYCLOAK_IDENTITY)
      if (session) return toApp({...pending, sub: session.userId})
      const flow = randomBytes(8).toString('hex')
      memory.flows.set(flow, pending)
      res.writeHead(200, {'content-type': 'text/html'})
      return res.end(`<html><form action="${issuer}/login-actions/authenticate?tab_id=${flow}" method="post">` +
        '<input name="username"><input type="password" name="password"></form></html>')
    }

    if (url.pathname === `/realms/${client.realm}/login-actions/authenticate` && req.method === 'POST') {
      const body = new URLSearchParams(await form(req))
      const pending = memory.flows.get(url.searchParams.get('tab_id'))
      const user = [...db.users.values()].find(item => item.username === body.get('username'))
      if (!pending || !user || user.password !== body.get('password')) {
        return res.writeHead(200, {'content-type': 'text/html'}).end('<form action="/x"><input name="password"></form>')
      }
      const identity = randomBytes(16).toString('hex')
      const session = {id: randomUUID(), userId: user.id, clients: {'c-1': client.clientId}}
      memory.sessions.set(identity, session)
      if (persist) db.sessions.set(identity, session)
      res.setHeader('set-cookie', `KEYCLOAK_IDENTITY=${identity}; Path=/realms/${client.realm}/; HttpOnly`)
      return toApp({...pending, sub: user.id})
    }

    if (url.pathname === `/realms/${client.realm}/protocol/openid-connect/token` && req.method === 'POST') {
      const body = new URLSearchParams(await form(req))
      const pending = memory.codes.get(body.get('code'))
      memory.codes.delete(body.get('code'))
      const challenge = createHash('sha256').update(body.get('code_verifier') ?? '').digest('base64url')
      if (!pending || pending.challenge !== challenge || body.get('client_id') !== client.clientId) {
        return json(400, {error: 'invalid_grant'})
      }
      return json(200, {access_token: 'erisim', id_token: jwt({iss: issuer, aud: client.clientId, sub: pending.sub, nonce: pending.nonce})})
    }

    res.writeHead(404).end()
  }

  return {
    get running() { return Boolean(server) },
    // A start loads sessions from the database, as Keycloak does with persistent sessions.
    start() {
      memory = {sessions: new Map(persist ? db.sessions : []), flows: new Map(), codes: new Map()}
      server = createServer(handler)
      return new Promise(resolve => server.listen(port, '127.0.0.1', resolve))
    },
    stop() {
      const current = server
      server = undefined
      if (!current) return Promise.resolve()
      return new Promise(resolve => { current.closeAllConnections(); current.close(() => resolve()) })
    },
  }
}

// A fake Docker runtime. It records every command and runs the fake Keycloak for the Keycloak container.
function fakeRuntime(options = {}, {failOn} = {}) {
  const calls = []
  const ids = new Map()
  const db = {users: new Map(), sessions: new Map()}
  let adminPassword
  const keycloak = fakeKeycloak({...options, db, admin: () => adminPassword})
  const nameOf = id => [...ids].find(([, value]) => value === id)?.[0]
  const runtime = {
    calls, db, keycloak,
    forwarded: [],
    async forwardKeycloak(id, port) {
      runtime.forwarded.push({name: nameOf(id), port})
      return async () => { runtime.forwarded.push({closed: nameOf(id)}) }
    },
    async exec(args, {env = {}} = {}) {
      calls.push({args: [...args], env: Object.keys(env)})
      if (failOn && args[0] === failOn) throw new Error(`docker ${args[0]} çalışmadı, kod 1`)
      const id = randomBytes(32).toString('hex')
      if (args[0] === 'network' && args[1] === 'create') return {stdout: `${id}\n`, stderr: ''}
      if (args[0] === 'create') {
        const name = args[args.indexOf('--name') + 1]
        ids.set(name, id)
        if (name === KC) adminPassword = env.KC_BOOTSTRAP_ADMIN_PASSWORD
        return {stdout: `${id}\n`, stderr: ''}
      }
      const name = nameOf(args.at(-1))
      if (args[0] === 'start' && name === KC) await keycloak.start()
      if (args[0] === 'stop' && name === KC) await keycloak.stop()
      if (args[0] === 'rm' && name === KC) await keycloak.stop()
      return {stdout: '', stderr: ''}
    },
  }
  return runtime
}

async function setup(options = {}, runtimeOptions) {
  const port = await freePort()
  const runtime = fakeRuntime({port, ...options}, runtimeOptions)
  const server = new LocalRestartServer(runtime, {port, sleep: async () => {}, timeoutMs: 5000})
  const browser = node => new TrialBrowser({origin: node.url, ...client})
  return {runtime, server, browser, trial: new SessionRestartTrial(server, browser)}
}

const commands = runtime => runtime.calls.map(call => call.args[0])

test('ID-173-A Sunucu yeniden başlayınca aynı tarayıcı aynı kullanıcıyla parolasız girer', async () => {
  const {runtime, trial} = await setup()
  const result = await trial.run()
  assert.deepEqual(result, {
    ok: true,
    server: KC,
    returning: {status: 'page', sameUser: true, sameSession: true},
    revoked: {status: 'login', carriedCookie: true},
  })
  // The Keycloak container stopped once and started twice. The database never stopped.
  const kcId = runtime.calls.find(call => call.args[0] === 'create' && call.args.includes(KC))
  assert.ok(kcId)
  assert.equal(runtime.calls.filter(call => call.args[0] === 'stop').length, 1)
  assert.equal(runtime.calls.filter(call => call.args[0] === 'start').length, 3, 'database once, Keycloak twice')
  // The kept session was still in the database after the restart.
  assert.equal(runtime.db.sessions.size, 1)
  // Everything the trial made is gone, and the fake Keycloak is down.
  assert.equal(runtime.calls.filter(call => call.args[0] === 'rm').length, 2)
  assert.deepEqual(runtime.calls.at(-1).args.slice(0, 2), ['network', 'rm'])
  assert.equal(runtime.keycloak.running, false)
  // No password, cookie, token or user number appears in the result or in any command.
  const text = JSON.stringify(result) + JSON.stringify(runtime.calls)
  for (const user of runtime.db.users.values()) {
    for (const secret of [user.password, user.id]) assert.ok(!text.includes(secret))
  }
  for (const secret of ['KEYCLOAK_IDENTITY', 'erisim']) assert.ok(!text.includes(secret))
  assert.ok(!runtime.calls.some(call => call.args.some(arg => /PASSWORD=/.test(arg))))
})

test('ID-173-B Başlatmadan önce kapatılan oturum yeniden başlatmadan sonra geri gelmez', async () => {
  const {runtime, trial} = await setup()
  const result = await trial.run()
  // The closed browser still carried its old cookie. The server asked it for a password.
  assert.deepEqual(result.revoked, {status: 'login', carriedCookie: true})
  assert.equal(result.ok, true)
  // Only the kept user's session is left in the database.
  const kept = [...runtime.db.sessions.values()]
  assert.equal(kept.length, 1)
  assert.equal(runtime.db.users.size, 2)
})

test('ID-173-B Kapatılan oturum veritabanından geri gelirse deneme başarısız sayılır', async () => {
  const {trial} = await setup({revokeKeepsDb: true})
  const result = await trial.run()
  assert.equal(result.ok, false)
  assert.equal(result.reason, 'revoked-returned')
  assert.deepEqual(result.revoked, {status: 'page', carriedCookie: true})
})

test('Oturum veritabanına yazılmazsa deneme oturum kaybını bildirir', async () => {
  const {trial} = await setup({persist: false})
  const result = await trial.run()
  assert.equal(result.ok, false)
  assert.equal(result.reason, 'session-lost')
  assert.deepEqual(result.returning, {status: 'login', sameUser: false, sameSession: false})
})

test('Sunucu başka kullanıcının oturumunu verirse deneme durur ve kaynakları kaldırır', async () => {
  const {runtime, trial} = await setup({foreignSession: true})
  const result = await trial.run()
  assert.deepEqual(result, {ok: false, reason: 'session-mismatch'})
  assert.ok(commands(runtime).includes('rm'))
  assert.equal(runtime.keycloak.running, false)
})

test('Aynı sunucuda aynı anda ikinci deneme başlamaz', async () => {
  const {server, browser, trial} = await setup()
  const other = new SessionRestartTrial(server, browser)
  const [first, second] = await Promise.all([trial.run(), other.run()])
  assert.equal(first.ok, true)
  assert.deepEqual(second, {ok: false, reason: 'restart-busy'})
  // The guard is released after the first trial ends.
  assert.notEqual((await other.run()).reason, 'restart-busy')
})

test('Sunucu durdurulamazsa deneme gizli bilgi vermeden durur ve kaynakları kaldırır', async () => {
  const {runtime, trial} = await setup({}, {failOn: 'stop'})
  const result = await trial.run()
  assert.deepEqual(result, {ok: false, reason: 'server-error'})
  assert.ok(commands(runtime).includes('rm'))
  assert.equal(runtime.keycloak.running, false)
})

test('Yönetici parolası yanlışsa deneme kullanıcı açmaz', async () => {
  const port = await freePort()
  const runtime = fakeRuntime({port})
  // The admin password goes only into the child environment. A wrong one is refused.
  const wrong = {...runtime, exec: (args, options = {}) => runtime.exec(args, args[0] === 'create'
    ? {env: {...options.env, KC_BOOTSTRAP_ADMIN_PASSWORD: 'baska'}} : options)}
  const server = new LocalRestartServer(wrong, {port, sleep: async () => {}, timeoutMs: 5000})
  const trial = new SessionRestartTrial(server, node => new TrialBrowser({origin: node.url, ...client}))
  const result = await trial.run()
  assert.deepEqual(result, {ok: false, reason: 'server-error'})
  assert.equal(runtime.db.users.size, 0)
})

test('Yerel deneme kapalı ağda tek veritabanı ve tek sunucu açar', () => {
  const runtime = {exec: async () => ({stdout: '', stderr: ''}), forwardKeycloak: async () => async () => {}}
  const server = new LocalRestartServer(runtime)
  const [network, db, kc] = server.plan()
  assert.deepEqual(network, ['network', 'create', '--internal', 'idpass-restart-trial'])
  assert.ok(db.includes('POSTGRES_PASSWORD'))
  for (const setting of ['KC_DB=postgres', 'KC_DB_URL=jdbc:postgresql://idpass-restart-db:5432/keycloak', '--import-realm']) {
    assert.ok(kc.includes(setting), setting)
  }
  assert.ok(kc.some(arg => arg.includes('persistent-user-sessions')))
  assert.ok(!kc.includes('-p'), 'no published port')
  assert.ok(![...db, ...kc].some(arg => /PASSWORD=/.test(arg)))
  assert.ok(server.node instanceof ClusterNode)
  assert.equal(server.node.url, 'http://127.0.0.1:18390')
})

test('Deneme kapısı ve adları sınırda doğru denetlenir', async () => {
  const runtime = {exec: async () => ({stdout: '', stderr: ''}), forwardKeycloak: async () => async () => {}}
  assert.equal(new LocalRestartServer(runtime, {port: 1024}).node.url, 'http://127.0.0.1:1024')
  assert.equal(new LocalRestartServer(runtime, {port: 65535}).node.url, 'http://127.0.0.1:65535')
  assert.throws(() => new LocalRestartServer(runtime, {port: 1023}), /kapısı/)
  assert.throws(() => new LocalRestartServer(runtime, {port: 65536}), /kapısı/)
  assert.throws(() => new LocalRestartServer(runtime, {network: 'host'}), /kendi ağını/)
  assert.throws(() => new LocalRestartServer(runtime, {database: KC, name: KC}), /ayrı adla/)
  assert.throws(() => new SessionRestartTrial({}, () => {}), /deneme sunucusu/)
  // A user number with a path character is refused before any request.
  const server = new LocalRestartServer(runtime)
  await assert.rejects(server.revoke('../baska'), /kullanıcı numarası/)
  await assert.rejects(server.sessions(''), /kullanıcı numarası/)
})

test('ID-173 ikinci oturum zaten yoksa iptal başarılı sayılmaz', async () => {
  const {server, trial} = await setup()
  const sessions = server.sessions.bind(server)
  let first
  server.sessions = id => {
    first ??= id
    return id === first ? sessions(id) : Promise.resolve([])
  }
  assert.equal((await trial.run()).reason, 'session-missing')
})

test('ID-173 eski çerez yoksa iptal doğrulanamaz', async () => {
  const {server, browser} = await setup()
  const trial = new SessionRestartTrial(server, node => {
    const instance = browser(node)
    Object.defineProperty(instance, 'signedIn', {value: false})
    return instance
  })
  assert.equal((await trial.run()).reason, 'cookie-missing')
})
