// ID-P333 (IP-S10): recovery trial.
// A new two-node cluster is built from a sealed backup in its own trial space.
// A candidate release fails, and the cluster goes back to the previous version under sign-in load.
// The rollback time and the failed sign-ins must stay inside the approved limits.
// If a limit is exceeded, the growth release is not approved.
// CI has no Docker, so small local HTTP servers stand in for two Keycloak 26 nodes.
// A real Keycloak container restore and rollback are not verified by this test.
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {createServer} from 'node:http'
import test from 'node:test'
import {ReadyServers} from '@atonota/idpass/servers'
import {HeadlessUpgradeClient, RollingUpgradeTrial, UpgradeNode, imageVersion} from '@atonota/idpass/upgrade'
import {openBackup, sealBackup} from '@atonota/idpass/restore'
import {localClient} from '@atonota/idpass/failover'

const CLIENT = localClient()
const PREVIOUS = 'idpass-keycloak:26.8.1'
const CANDIDATE = 'idpass-keycloak:26.9.0-candidate'

const jwt = claims => {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${part({alg: 'RS256', typ: 'JWT'})}.${part(claims)}.sig`
}

const cookies = req => Object.fromEntries((req.headers.cookie ?? '').split(';').map(item => item.trim())
  .filter(Boolean).map(item => [item.slice(0, item.indexOf('=')), item.slice(item.indexOf('=') + 1)]))

async function form(req) {
  let raw = ''
  for await (const chunk of req) raw += chunk
  return new URLSearchParams(raw)
}

// Synthetic trial backup. No real account, password or customer data is used.
function trialBackup(space) {
  return {
    realm: CLIENT.realm,
    clients: [{clientId: CLIENT.clientId}],
    identityProviders: [],
    users: [1, 2, 3].map(n => ({id: randomUUID(), username: `kurtarma-${n}@${space}.example.test`, enabled: true})),
  }
}

// Builds a new cluster from the backup. The nodes share one account store, like a shared database.
// `restartMs` delays each node restart, to stand for a slow rollback.
async function clusterFromBackup(backup, {space, port, restartMs = 0}) {
  const origin = `http://localhost:${port}`
  const issuer = `${origin}/realms/${CLIENT.realm}`
  const users = new Map(backup.users.map(user => [user.username, {subject: user.id, digest: null}]))
  const sessions = new Map()
  const flows = new Map()
  const codes = new Map()
  const operations = []
  const digest = (subject, password) => createHash('sha256').update(`${space}:${subject}:${password}`).digest('hex')
  const broken = version => version.endsWith('-candidate')

  async function start(name, version, ports = {}) {
    const health = createServer((req, res) => res.writeHead(200, {'content-type': 'application/json'})
      .end(JSON.stringify({status: 'UP', checks: []})))
    const app = createServer(async (req, res) => {
      const url = new URL(req.url, origin)
      const json = (status, body) => res.writeHead(status, {'content-type': 'application/json'}).end(JSON.stringify(body))
      const redirect = (pending, sub, sid) => {
        const code = randomBytes(10).toString('hex')
        codes.set(code, {...pending, sub, sid})
        res.writeHead(302, {location: `${pending.redirectUri}?state=${encodeURIComponent(pending.state)}&code=${code}`}).end()
      }
      if (url.pathname === `/realms/${CLIENT.realm}/.well-known/openid-configuration`) {
        return json(200, {issuer, authorization_endpoint: `${issuer}/protocol/openid-connect/auth`, token_endpoint: `${issuer}/protocol/openid-connect/token`})
      }
      if (url.pathname === `/realms/${CLIENT.realm}/protocol/openid-connect/auth`) {
        const pending = {
          redirectUri: url.searchParams.get('redirect_uri'), state: url.searchParams.get('state'),
          nonce: url.searchParams.get('nonce'), challenge: url.searchParams.get('code_challenge'),
        }
        if (url.searchParams.get('client_id') !== CLIENT.clientId || pending.redirectUri !== CLIENT.redirectUri) return res.writeHead(400).end()
        const existing = url.searchParams.get('prompt') === 'login' ? null : sessions.get(cookies(req).KEYCLOAK_IDENTITY)
        if (existing) return redirect(pending, existing.sub, existing.sid)
        const flow = randomBytes(8).toString('hex')
        flows.set(flow, pending)
        return res.writeHead(200, {'content-type': 'text/html', 'set-cookie': `AUTH_SESSION_ID=${flow}.${name}; Path=/realms/${CLIENT.realm}/; HttpOnly`})
          .end(`<html><form action="${issuer}/login-actions/authenticate?tab_id=${flow}" method="post"><input name="username"><input type="password" name="password"></form></html>`)
      }
      if (url.pathname === `/realms/${CLIENT.realm}/login-actions/authenticate` && req.method === 'POST') {
        const body = await form(req)
        const pending = flows.get(url.searchParams.get('tab_id'))
        flows.delete(url.searchParams.get('tab_id'))
        const account = users.get(String(body.get('username') ?? '').trim().toLowerCase())
        if (!pending || !account?.digest || account.digest !== digest(account.subject, String(body.get('password') ?? ''))) {
          return res.writeHead(200, {'content-type': 'text/html'}).end(`<html><form action="${issuer}/login-actions/authenticate" method="post"><input type="password" name="password"></form></html>`)
        }
        const identity = randomBytes(16).toString('hex')
        const sid = `sid-${randomBytes(8).toString('hex')}`
        sessions.set(identity, {sub: account.subject, sid})
        res.setHeader('set-cookie', `KEYCLOAK_IDENTITY=${identity}; Path=/realms/${CLIENT.realm}/; HttpOnly`)
        return redirect(pending, account.subject, sid)
      }
      if (url.pathname === `/realms/${CLIENT.realm}/protocol/openid-connect/token` && req.method === 'POST') {
        const body = await form(req)
        const pending = codes.get(body.get('code'))
        codes.delete(body.get('code'))
        const challenge = createHash('sha256').update(body.get('code_verifier') ?? '').digest('base64url')
        if (!pending || pending.challenge !== challenge || body.get('client_id') !== CLIENT.clientId) return json(400, {error: 'invalid_grant'})
        const now = Math.floor(Date.now() / 1000)
        // The candidate signs tokens for a different audience. Its sign-in contract is broken.
        const audience = broken(version) ? 'broken-client' : CLIENT.clientId
        const claims = {iss: issuer, sub: pending.sub, sid: pending.sid, iat: now, exp: now + 300, email_verified: true}
        return json(200, {
          access_token: jwt({...claims, azp: audience}),
          id_token: jwt({...claims, aud: audience, azp: audience, nonce: pending.nonce}),
          refresh_token: jwt({...claims, typ: 'Refresh', azp: audience}),
        })
      }
      return res.writeHead(404).end()
    })
    await new Promise(resolve => app.listen(ports.app ?? 0, '127.0.0.1', resolve))
    await new Promise(resolve => health.listen(ports.health ?? 0, '127.0.0.1', resolve))
    const close = () => Promise.all([app, health].map(server => new Promise(done => {
      server.closeAllConnections?.()
      server.close(() => done())
    })))
    return {
      ports: {app: app.address().port, health: health.address().port},
      close,
      node: new UpgradeNode({name, url: `http://127.0.0.1:${app.address().port}`, health: `http://127.0.0.1:${health.address().port}/health/ready`, version}),
    }
  }

  const names = [`idpass-${space}-a`, `idpass-${space}-b`]
  const running = new Map()
  for (const name of names) running.set(name, await start(name, imageVersion(PREVIOUS)))
  const cluster = {
    origin,
    get nodes() { return Object.freeze(names.map(name => running.get(name).node)) },
    async stop(name) {
      operations.push({op: 'stop', node: name})
      await running.get(name).close()
    },
    async upgrade(name, image) {
      const entry = running.get(name)
      operations.push({op: 'upgrade', node: name, to: imageVersion(image)})
      await entry.close().catch(() => {})
      if (restartMs) await new Promise(resolve => setTimeout(resolve, restartMs))
      const replaced = await start(name, imageVersion(image), entry.ports)
      running.set(name, replaced)
      return replaced.node
    },
  }
  // Gives a restored trial account a fresh password, held in memory only.
  const prepare = user => {
    const password = `${randomBytes(12).toString('base64url')}aA1!`
    users.get(user.username).digest = digest(user.id, password)
    return {username: user.username, password}
  }
  const close = () => Promise.all([...running.values()].map(entry => entry.close().catch(() => {})))
  return {cluster, operations, prepare, close}
}

async function recoverySpace(name, port, options = {}) {
  const key = randomBytes(32)
  const backup = openBackup(sealBackup(trialBackup(name), key), key)
  const space = await clusterFromBackup(backup, {space: name, port, ...options})
  const accounts = backup.users.map(user => ({user, credentials: space.prepare(user)}))
  const servers = new ReadyServers(space.cluster.nodes)
  const trial = new RollingUpgradeTrial(space.cluster, {servers})
  const upgrade = await trial.run(accounts[0].credentials, {target: CANDIDATE})
  assert.equal(upgrade.ok, false)
  assert.equal(upgrade.reason, 'login-incompatible')
  return {...space, backup, accounts, servers, trial}
}

test('id-p333.test.mjs#bir: yedekten kurulan küme yük altında eski sürüme sınırlar içinde döner ve yayın onaylanır', async () => {
  const space = await recoverySpace('id-p333-donus', 18533)
  try {
    const limits = {maxMs: 30_000, maxFailedLogins: 0}
    const result = await space.trial.rollback(space.accounts[0].credentials, {previous: PREVIOUS, load: 3, limits})

    assert.equal(result.ok, true)
    assert.equal(result.releaseApproved, true)
    assert.equal(result.dataLoss, false)
    assert.equal(result.withinLimits, true)
    assert.deepEqual(result.exceeded, [])
    assert.deepEqual(result.limits, limits)
    assert.equal(Number.isInteger(result.durationMs), true)
    assert.ok(result.durationMs >= 0 && result.durationMs <= limits.maxMs)
    assert.equal(result.load.workers, 3)
    assert.ok(result.load.attempted >= 3, `yük girişi sayısı ${result.load.attempted}`)
    assert.equal(result.load.failed, 0)
    assert.equal(result.newLogins.interrupted, false)
    assert.deepEqual(space.cluster.nodes.map(node => node.version), ['26.8.1', '26.8.1'])

    // No data loss: every account from the backup signs in again with the same Keycloak user number.
    const client = new HeadlessUpgradeClient({origin: space.cluster.origin, ...CLIENT, servers: space.servers, nodes: space.cluster.nodes})
    for (const {user, credentials} of space.accounts) {
      const signed = await client.signIn(credentials)
      assert.equal(signed.ok, true)
      assert.equal(signed.subject, user.id)
    }

    const serialized = JSON.stringify(result)
    for (const {user, credentials} of space.accounts) {
      for (const secret of [credentials.password, credentials.username, user.id]) assert.equal(serialized.includes(secret), false)
    }
  } finally {
    await space.close()
  }
})

test('id-p333.test.mjs#iki: geri dönüş süre sınırını aşarsa büyüme sürümüne onay verilmez', async () => {
  const space = await recoverySpace('id-p333-gec', 18538, {restartMs: 250})
  try {
    const credentials = space.accounts[0].credentials
    const before = space.operations.length
    for (const limits of [{maxMs: 0}, {maxMs: 1.5}, {maxMs: 100, maxFailedLogins: -1}, 'hizli']) {
      await assert.rejects(space.trial.rollback(credentials, {previous: PREVIOUS, limits}), TypeError)
    }
    await assert.rejects(space.trial.rollback(credentials, {previous: PREVIOUS, load: -1}), TypeError)
    assert.equal(space.operations.length, before)

    const result = await space.trial.rollback(credentials, {previous: PREVIOUS, load: 2, limits: {maxMs: 100}})
    assert.equal(result.ok, false)
    assert.equal(result.reason, 'recovery-limit-exceeded')
    assert.equal(result.releaseApproved, false)
    assert.equal(result.withinLimits, false)
    assert.deepEqual(result.exceeded, ['durationMs'])
    assert.ok(result.durationMs > 100, `geri dönüş süresi ${result.durationMs}`)
    assert.equal(result.dataLoss, false)
    assert.equal(result.load.failed, 0)
    assert.deepEqual(result.limits, {maxMs: 100, maxFailedLogins: 0})
    // The rollback itself finished. Only the approval is refused.
    assert.deepEqual(space.cluster.nodes.map(node => node.version), ['26.8.1', '26.8.1'])
  } finally {
    await space.close()
  }
})

test('Yük sınırı verilmeden ölçüm yapılır, başarısız giriş varken yayın onaylanmaz', async t => {
  const space = await recoverySpace('id-p333-olcum', 18539)
  t.after(space.close)
  const {credentials, user} = space.accounts[0]
  t.mock.method(HeadlessUpgradeClient.prototype, 'signIn', async (_, options) =>
    options ? {ok: true, subject: user.id} : {ok: false})
  const trial = new RollingUpgradeTrial(space.cluster, {servers: space.servers, probe: {measure: async () => ({ok: true})}})
  const result = await trial.rollback(credentials, {previous: PREVIOUS, load: 1})
  assert.ok(result.load.failed > 0)
  assert.equal(result.ok, true)
  assert.equal(result.releaseApproved, false)
  assert.equal(result.withinLimits, undefined)
})

test('Yükte farklı kimlikle açılan oturum hata payı içinde bile yayını durdurur', async t => {
  const space = await recoverySpace('id-p333-farkli', 18540)
  t.after(space.close)
  const {credentials, user} = space.accounts[0]
  let changed = false
  t.mock.method(HeadlessUpgradeClient.prototype, 'signIn', async (_, options) => {
    if (!options && !changed) {
      changed = true
      return {ok: true, subject: space.accounts[1].user.id}
    }
    return {ok: true, subject: user.id}
  })
  const result = await space.trial.rollback(credentials, {
    previous: PREVIOUS, load: 1, limits: {maxMs: 30_000, maxFailedLogins: 1},
  })
  assert.equal(result.load.failed, 1)
  assert.equal(result.load.identityMismatches, 1)
  assert.equal(result.dataLoss, true)
  assert.equal(result.reason, 'data-loss')
  assert.equal(result.ok, false)
  assert.equal(result.releaseApproved, false)
  assert.equal(JSON.stringify(result).includes(space.accounts[1].user.id), false)
})

test('Erken dönüşte son girişin sonucu ölçüme girer', async t => {
  const space = await recoverySpace('id-p333-son', 18541)
  t.after(space.close)
  const {credentials, user} = space.accounts[0]
  const entered = Promise.withResolvers()
  const finish = Promise.withResolvers()
  let attempts = 0
  t.mock.method(HeadlessUpgradeClient.prototype, 'signIn', async (_, options) => {
    if (!options && ++attempts === 2) {
      entered.resolve()
      await finish.promise
      return {ok: false}
    }
    return {ok: true, subject: user.id}
  })
  t.mock.method(space.cluster, 'stop', async () => {
    await entered.promise
    setImmediate(finish.resolve)
    throw new Error('Deneme sunucusu durmadı')
  })
  const result = await space.trial.rollback(credentials, {previous: PREVIOUS, load: 1})
  assert.equal(result.reason, 'rollback-failed')
  assert.equal(result.load.attempted, 2)
  assert.equal(result.load.failed, 1)
  assert.equal(result.releaseApproved, false)
})

test('Tek başına başarısız giriş sınırı verilirse küme kurulmadan hata bildirilir', () => {
  const script = fileURLToPath(new URL('../upgrade.mjs', import.meta.url))
  const result = spawnSync(process.execPath, [script, '--rollback', '--load=1', '--max-failed=2'], {
    encoding: 'utf8', env: {PATH: ''}, timeout: 10_000,
  })
  assert.equal(result.status, 1)
  assert.match(result.stderr, /--max-failed için --max-ms gerekli/)
})

for (const [attempt, phase] of [[2, 'during-rollback-1-stop'], [3, 'before-rollback-1-probe'], [6, 'after-rollback-1']]) {
  test(`Ara girişte kimlik değişince işlem ilk hatada durur (${phase})`, async t => {
    const space = await recoverySpace('id-p333-ara', 18542)
    t.after(space.close)
    const {credentials, user} = space.accounts[0]
    const second = space.cluster.nodes[1].name
    await space.cluster.upgrade(second, 'idpass-keycloak:26.8.2')
    const before = space.operations.length
    let calls = 0
    t.mock.method(HeadlessUpgradeClient.prototype, 'signIn', async () => ({
      ok: true, subject: ++calls === attempt ? space.accounts[1].user.id : user.id,
    }))
    const trial = new RollingUpgradeTrial(space.cluster, {servers: space.servers, probe: {measure: async () => ({ok: true})}})
    const result = await trial.rollback(credentials, {previous: PREVIOUS})
    assert.equal(result.reason, 'data-loss')
    assert.equal(result.dataLoss, true)
    assert.equal(result.releaseApproved, false)
    assert.equal(result.newLogins.phases.at(-1).phase, phase)
    assert.equal(calls, attempt)
    if (attempt <= 3) {
      assert.deepEqual(result.untouched, [second])
      assert.ok(space.operations.slice(before).every(op => op.node !== second))
    }
  })
}

for (const elapsed of [100, 100.4]) {
  test(`100 milisaniye sınırı yuvarlama öncesinde uygulanır (${elapsed})`, async t => {
    const space = await recoverySpace('id-p333-sure', 18543)
    t.after(space.close)
    let calls = 0
    const trial = new RollingUpgradeTrial(space.cluster, {servers: space.servers, now: () => calls++ === 0 ? 0 : elapsed})
    const result = await trial.rollback(space.accounts[0].credentials, {previous: PREVIOUS, limits: {maxMs: 100}})
    assert.equal(result.releaseApproved, elapsed <= 100)
    assert.equal(result.durationMs, Math.ceil(elapsed))
    assert.deepEqual(result.exceeded, elapsed <= 100 ? [] : ['durationMs'])
    assert.equal(calls, 2)
  })
}
