// ID-128: a realm backup is restored on an isolated server and a sample account signs in again.
// Docker is not available in CI. A small Docker stand-in records commands, and a small HTTP server
// stands in for the restored Keycloak. It imports exactly the file that the product copies in.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {createHash, randomBytes} from 'node:crypto'
import {mkdtemp, readFile, readdir, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {RestoreTrial, BackupCheck, LocalRestoreServer, checkBackupFile} from '../restore.mjs'
import {localClient} from '../failover.mjs'

const REALM_FILE = new URL('../keycloak.json', import.meta.url)
const client = localClient()

function jwt(claims) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${part({alg: 'none'})}.${part(claims)}.`
}

async function body(req) {
  let text = ''
  for await (const chunk of req) text += chunk
  return text
}

// A fake restored Keycloak. It knows nothing until `load(realm)` imports a backup.
// `drop` lists provider aliases that the import loses, to stand for a broken restore.
async function fakeKeycloak({drop = []} = {}) {
  const state = {realm: null, passwords: new Map(), sessions: new Map(), flows: new Map(), codes: new Map(), log: []}
  let origin
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, origin)
    const realm = state.realm
    const json = (status, value) => res.writeHead(status, {'content-type': 'application/json'}).end(JSON.stringify(value))
    state.log.push(`${req.method} ${url.pathname}`)
    if (!realm) return res.writeHead(503).end()
    const name = realm.realm
    const issuer = `${origin}/realms/${name}`
    if (url.pathname === `/realms/${name}/.well-known/openid-configuration`) return json(200, {issuer})
    if (url.pathname === '/realms/master/protocol/openid-connect/token') {
      const form = new URLSearchParams(await body(req))
      return form.get('username') === 'trial-admin' && form.get('password') ? json(200, {access_token: 'yonetici'}) : json(401, {})
    }
    if (url.pathname.startsWith(`/admin/realms/${name}/`)) {
      if (req.headers.authorization !== 'Bearer yonetici') return json(401, {})
      const path = url.pathname.slice(`/admin/realms/${name}`.length)
      if (path === '/clients') return json(200, realm.clients.map(item => ({clientId: item.clientId})))
      if (path === '/identity-provider/instances') {
        return json(200, realm.identityProviders.filter(item => !drop.includes(item.alias)).map(item => ({
          ...item, config: {...item.config, ...(item.config.clientSecret ? {clientSecret: '**********'} : {})},
        })))
      }
      const reset = path.match(/^\/users\/([^/]+)\/reset-password$/)
      if (reset && req.method === 'PUT') {
        const user = realm.users.find(item => item.id === reset[1])
        if (!user) return json(404, {})
        state.passwords.set(user.username, JSON.parse(await body(req)).value)
        return res.writeHead(204).end()
      }
      return json(404, {})
    }
    if (url.pathname === `/realms/${name}/protocol/openid-connect/auth`) {
      const pending = {redirectUri: url.searchParams.get('redirect_uri'), state: url.searchParams.get('state'),
        nonce: url.searchParams.get('nonce'), challenge: url.searchParams.get('code_challenge')}
      if (!realm.clients.some(item => item.clientId === url.searchParams.get('client_id') && item.redirectUris.includes(pending.redirectUri))) {
        return res.writeHead(400).end()
      }
      const flow = randomBytes(8).toString('hex')
      state.flows.set(flow, pending)
      return res.writeHead(200, {'content-type': 'text/html'}).end(`<form action="${issuer}/login-actions/authenticate?tab_id=${flow}" method="post">` +
        '<input name="username"><input type="password" name="password"></form>')
    }
    if (url.pathname === `/realms/${name}/login-actions/authenticate` && req.method === 'POST') {
      const form = new URLSearchParams(await body(req))
      const pending = state.flows.get(url.searchParams.get('tab_id'))
      const user = realm.users.find(item => item.username === form.get('username'))
      if (!pending || !user || state.passwords.get(user.username) !== form.get('password')) {
        return res.writeHead(200, {'content-type': 'text/html'}).end('<form action="/x"><input name="password"></form>')
      }
      const code = randomBytes(8).toString('hex')
      state.codes.set(code, {...pending, sub: user.id})
      return res.writeHead(302, {location: `${pending.redirectUri}?state=${pending.state}&code=${code}`,
        'set-cookie': `KEYCLOAK_IDENTITY=${randomBytes(8).toString('hex')}; Path=/realms/${name}/`}).end()
    }
    if (url.pathname === `/realms/${name}/protocol/openid-connect/token` && req.method === 'POST') {
      const form = new URLSearchParams(await body(req))
      const pending = state.codes.get(form.get('code'))
      const challenge = createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url')
      if (!pending || pending.challenge !== challenge) return json(400, {error: 'invalid_grant'})
      return json(200, {access_token: 'erisim', id_token: jwt({iss: issuer, aud: form.get('client_id'), sub: pending.sub, nonce: pending.nonce})})
    }
    res.writeHead(404).end()
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  origin = `http://127.0.0.1:${port}`
  return {
    port, state,
    load(text) { state.realm = JSON.parse(text) },
    close: () => new Promise(done => { server.closeAllConnections(); server.close(() => done()) }),
  }
}

// Docker stand-in. `cp` hands the copied file to the fake Keycloak, as the real import would.
function fakeDocker(keycloak) {
  const calls = []
  const copied = []
  const id = () => randomBytes(32).toString('hex')
  return {
    calls, copied,
    async forwardKeycloak(id, port) {
      calls.push({args: ['forward', id, port]})
      return async () => { calls.push({args: ['stop-forward', id]}) }
    },
    async exec(args, options) {
      calls.push({args, env: options?.env})
      if (args[0] === 'network' && args[1] === 'create') return {stdout: `${id()}\n`}
      if (args[0] === 'create') return {stdout: `${id()}\n`}
      if (args[0] === 'cp') {
        const text = await readFile(args[1], 'utf8')
        copied.push({source: args[1], target: args[2], text})
        keycloak.load(text)
      }
      return {stdout: '', stderr: ''}
    },
  }
}

async function setup(options) {
  const keycloak = await fakeKeycloak(options)
  const docker = fakeDocker(keycloak)
  const workdir = await mkdtemp(join(tmpdir(), 'id-128-'))
  const server = new LocalRestoreServer(docker, {port: keycloak.port, workdir, sleep: async () => {}})
  return {keycloak, docker, workdir, server, async close() { await keycloak.close(); await rm(workdir, {recursive: true, force: true}) }}
}

test('ID-128-A Geçerli yedek izole sunucuda geri yüklenir ve örnek hesap yeniden giriş yapar', async () => {
  const before = await readFile(REALM_FILE, 'utf8')
  const run = await setup()
  try {
    const {durationMs, ...result} = await checkBackupFile(REALM_FILE, {server: run.server})
    assert.deepEqual(result, {
      ok: true, realm: 'idpass-local', server: 'idpass-restore-kc',
      providers: ['microsoft', 'google', 'apple', 'facebook', 'linkedin', 'twitter', 'deneme', 'kurum-saml'],
      account: {status: 'page', sameUser: true},
      members: 0,
      revoked: {checked: 0, reopened: false},
    })
    assert.ok(Number.isInteger(durationMs) && durationMs >= 0)
    // The server ran on its own network, listened only on this machine and imported only the backup copy.
    const commands = run.docker.calls.map(call => call.args)
    assert.deepEqual(commands[0], ['network', 'create', '--internal', 'idpass-restore-trial'])
    const created = commands.find(args => args[0] === 'create')
    assert.ok(created.includes('--network') && created.includes('idpass-restore-trial'))
    assert.equal(created.includes('-p'), false)
    const target = commands.find(args => args[0] === 'start')[1]
    assert.deepEqual(commands.find(args => args[0] === 'forward'), ['forward', target, run.keycloak.port])
    const stopped = commands.findIndex(args => args[0] === 'stop-forward' && args[1] === target)
    assert.ok(stopped >= 0 && stopped < commands.findIndex(args => args[0] === 'rm'))
    assert.ok(created.includes('--import-realm'))
    assert.ok(!created.some(arg => /PASSWORD=/.test(arg)), 'admin secret travels only in the environment')
    assert.equal(run.docker.copied.length, 1)
    assert.match(run.docker.copied[0].target, /:\/opt\/keycloak\/data\/import\/idpass-local-realm\.json$/)
    // The file was copied before the container started.
    const cp = commands.findIndex(args => args[0] === 'cp')
    const start = commands.findIndex(args => args[0] === 'start')
    assert.ok(cp >= 0 && cp < start)
    // The restored copy held the sample account without any password.
    const restored = JSON.parse(run.docker.copied[0].text)
    const sample = restored.users.at(-1)
    assert.match(sample.username, /^restore-[0-9a-f]{8}@example\.test$/)
    assert.equal(sample.credentials, undefined)
    // The trial removed its server, its network and its temporary folder.
    assert.ok(commands.some(args => args[0] === 'rm' && args.includes('-f')))
    assert.ok(commands.some(args => args[0] === 'network' && args[1] === 'rm'))
    assert.deepEqual(await readdir(run.workdir), [])
    // The backup file is unchanged, and the result carries no password, token or user number.
    assert.equal(await readFile(REALM_FILE, 'utf8'), before)
    const text = JSON.stringify(result)
    for (const secret of [...run.keycloak.state.passwords.values(), sample.id, 'erisim', 'KEYCLOAK_IDENTITY']) {
      assert.ok(!text.includes(secret))
    }
  } finally {
    await run.close()
  }
})

test('ID-128-B Eksik sağlayıcı ayarı olan geri yükleme başarılı sayılmaz', async () => {
  const run = await setup()
  try {
    const backup = JSON.parse(await readFile(REALM_FILE, 'utf8'))
    delete backup.identityProviders.find(item => item.alias === 'google').config.clientSecret
    backup.identityProviders.find(item => item.alias === 'microsoft').config.tokenUrl = ''
    const file = join(run.workdir, 'eksik-yedek.json')
    await writeFile(file, JSON.stringify(backup))
    const result = await checkBackupFile(file, {server: run.server})
    assert.deepEqual(result, {ok: false, reason: 'backup-incomplete', missing: [
      'identityProviders.microsoft.config.tokenUrl',
      'identityProviders.google.config.clientSecret',
    ]})
    // No server was started for the incomplete backup.
    assert.deepEqual(run.docker.calls.filter(call => call.args[0] !== 'rm'), [])
    assert.deepEqual(run.keycloak.state.log, [])
  } finally {
    await run.close()
  }
})

test('Sunucu bir sağlayıcıyı kaybederse geri yükleme başarılı sayılmaz ve giriş denenmez', async () => {
  const run = await setup({drop: ['apple']})
  try {
    const {durationMs, ...result} = await checkBackupFile(REALM_FILE, {server: run.server})
    assert.ok(Number.isInteger(durationMs) && durationMs >= 0)
    assert.deepEqual(result, {ok: false, reason: 'restore-incomplete', server: 'idpass-restore-kc', missing: ['identityProviders.apple']})
    assert.equal(run.keycloak.state.passwords.size, 0)
    assert.ok(!run.keycloak.state.log.some(line => line.includes('/login-actions/')))
    assert.ok(run.docker.calls.some(call => call.args[0] === 'network' && call.args[1] === 'rm'))
  } finally {
    await run.close()
  }
})

test('Yedek denetimi istemciyi, sağlayıcı akışını ve eşleyiciyi ister', async () => {
  const realm = JSON.parse(await readFile(REALM_FILE, 'utf8'))
  assert.deepEqual(BackupCheck.missing(realm, {clientId: client.clientId}), [])
  const broken = structuredClone(realm)
  broken.clients = broken.clients.filter(item => item.clientId !== 'idpass-local')
  broken.authenticationFlows = broken.authenticationFlows.filter(flow => flow.alias !== 'idpass-hesap-bagla')
  broken.identityProviders = broken.identityProviders.filter(item => item.alias !== 'microsoft')
  assert.deepEqual(BackupCheck.missing(broken, {clientId: client.clientId}), [
    'clients.idpass-local',
    'identityProviders.deneme.firstBrokerLoginFlowAlias',
    'identityProviderMappers.organization',
  ])
  assert.deepEqual(BackupCheck.missing({realm: 'x', clients: []}), ['identityProviders'])
  assert.deepEqual(BackupCheck.missing(null), ['realm'])
})

test('Okunamayan yedek dosyası sunucu açmadan reddedilir', async () => {
  const run = await setup()
  try {
    const file = join(run.workdir, 'bozuk.json')
    await writeFile(file, '{bozuk')
    assert.deepEqual(await checkBackupFile(file, {server: run.server}), {ok: false, reason: 'backup-unreadable'})
    assert.deepEqual(run.docker.calls, [])
    assert.throws(() => new LocalRestoreServer(run.docker, {network: 'bridge'}), /kendi ağını/)
  } finally {
    await run.close()
  }
})

test('Maskeli sağlayıcı anahtarı yedek olarak kullanılamaz', async () => {
  const backup = JSON.parse(await readFile(REALM_FILE, 'utf8'))
  const google = backup.identityProviders.find(provider => provider.alias === 'google')
  google.config.clientSecret = '**********'
  assert.ok(BackupCheck.missing(backup).includes('identityProviders.google.config.clientSecret'))
})

test('İkinci deneme çalışan sunucuyu silemez', async () => {
  const backup = JSON.parse(await readFile(REALM_FILE, 'utf8'))
  let release, removed = 0
  const first = new Promise(resolve => { release = resolve })
  const server = {
    restore: async () => first, inspect() {}, prepareAccount() {}, remove() { removed++ },
  }
  const trial = new RestoreTrial(server, () => {}, {clientId: client.clientId})
  const pending = trial.run(backup)
  const other = trial.run(backup)
  release(null)
  assert.equal((await other).reason, 'restore-busy')
  await pending
  assert.equal(removed, 1)
})
