// ID-P247 (IP-B35): an encrypted trial backup is restored into an empty, isolated server.
// Application settings and the right memberships come back, the time is recorded,
// and access that was revoked before the backup stays closed.
// Docker is not available in CI. A Docker stand-in hands the copied file to a small HTTP server
// that stands in for the restored Keycloak. Only made-up trial accounts are used.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {createHash, randomBytes} from 'node:crypto'
import {mkdtemp, readFile, readdir, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {LocalRestoreServer, checkBackupFile, sealBackup, openBackup} from '../restore.mjs'

const REALM_FILE = new URL('../keycloak.json', import.meta.url)

// Keycloak realm export with users, the form a real installation backs up.
async function trialBackup() {
  const realm = JSON.parse(await readFile(REALM_FILE, 'utf8'))
  realm.users = [...realm.users,
    {id: '7d1f0c1e-0000-4000-8000-000000000001', username: 'okuyucu@example.test', email: 'okuyucu@example.test',
      enabled: true, groups: ['/deneme-kurumu/okuyucular']},
    {id: '7d1f0c1e-0000-4000-8000-000000000002', username: 'kapali@example.test', email: 'kapali@example.test',
      enabled: false, groups: ['/deneme-kurumu/genel']},
  ]
  return realm
}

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
// `reopen` lists usernames the import turns back on. `extraGroup` adds a group to every user.
async function fakeKeycloak({reopen = [], extraGroup, unavailable = false} = {}) {
  const state = {realm: null, passwords: new Map(), flows: new Map(), codes: new Map(), log: [], logins: []}
  let origin
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, origin)
    const realm = state.realm
    const json = (status, value) => res.writeHead(status, {'content-type': 'application/json'}).end(JSON.stringify(value))
    state.log.push(`${req.method} ${url.pathname}`)
    if (!realm) return res.writeHead(503).end()
    const name = realm.realm
    const issuer = `${origin}/realms/${name}`
    const users = realm.users.map(user => ({...user, enabled: reopen.includes(user.username) ? true : user.enabled !== false}))
    if (url.pathname === `/realms/${name}/.well-known/openid-configuration`) return json(200, {issuer})
    if (url.pathname === '/realms/master/protocol/openid-connect/token') {
      const form = new URLSearchParams(await body(req))
      return form.get('username') === 'trial-admin' && form.get('password') ? json(200, {access_token: 'yonetici'}) : json(401, {})
    }
    if (url.pathname.startsWith(`/admin/realms/${name}/`)) {
      if (req.headers.authorization !== 'Bearer yonetici') return json(401, {})
      const path = url.pathname.slice(`/admin/realms/${name}`.length)
      if (path === '/clients') return json(200, realm.clients.map(item => ({clientId: item.clientId})))
      if (path === '/identity-provider/instances') return json(200, realm.identityProviders)
      if (path === '/users') {
        const first = Number(url.searchParams.get('first') ?? 0)
        const max = Number(url.searchParams.get('max') ?? 100)
        return json(200, users.slice(first, first + max).map(({id, username, enabled}) => ({id, username, enabled})))
      }
      const groups = path.match(/^\/users\/([^/]+)\/groups$/)
      if (groups) {
        const user = users.find(item => item.id === groups[1])
        if (!user) return json(404, {})
        const paths = [...(user.groups ?? []), ...(extraGroup && !user.serviceAccountClientId ? [extraGroup] : [])]
        return json(200, paths.map(item => ({name: item.split('/').at(-1), path: item})))
      }
      const reset = path.match(/^\/users\/([^/]+)\/reset-password$/)
      if (reset && req.method === 'PUT') {
        const user = users.find(item => item.id === reset[1])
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
      const user = users.find(item => item.username === form.get('username'))
      state.logins.push(form.get('username'))
      if (unavailable && user?.enabled === false) return res.writeHead(503).end()
      // Keycloak shows the form again for a disabled account, even with the right password.
      if (!pending || !user || !user.enabled || state.passwords.get(user.username) !== form.get('password')) {
        return res.writeHead(200, {'content-type': 'text/html'}).end(`<form action="${issuer}/login-actions/authenticate?tab_id=${url.searchParams.get('tab_id')}" method="post">` +
          '<input name="username"><input type="password" name="password"></form>')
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
  origin = `http://127.0.0.1:${server.address().port}`
  return {
    port: server.address().port, state,
    // Keycloak gives an id to every imported account that has none, such as service accounts.
    load(text) {
      state.realm = JSON.parse(text)
      for (const user of state.realm.users) user.id ??= randomBytes(16).toString('hex')
    },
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
    async forwardKeycloak() { return async () => {} },
    async exec(args) {
      calls.push(args)
      if (args[0] === 'network' && args[1] === 'create') return {stdout: `${id()}\n`}
      if (args[0] === 'create') return {stdout: `${id()}\n`}
      if (args[0] === 'cp') {
        const text = await readFile(args[1], 'utf8')
        copied.push(text)
        keycloak.load(text)
      }
      return {stdout: '', stderr: ''}
    },
  }
}

async function setup(options) {
  const keycloak = await fakeKeycloak(options)
  const docker = fakeDocker(keycloak)
  const workdir = await mkdtemp(join(tmpdir(), 'id-p247-'))
  const server = new LocalRestoreServer(docker, {port: keycloak.port, workdir, sleep: async () => {}})
  const key = randomBytes(32)
  const file = join(workdir, 'yedek.idpass')
  await writeFile(file, sealBackup(await trialBackup(), key))
  return {keycloak, docker, workdir, server, key, file,
    async close() { await keycloak.close(); await rm(workdir, {recursive: true, force: true}) }}
}

test('ID-P247-A Şifreli deneme yedeği boş ortama yüklenir, ayarlar ve üyelikler gelir, süre kaydedilir', async () => {
  const run = await setup()
  try {
    // The sealed file holds no readable account or setting.
    const sealed = await readFile(run.file)
    for (const plain of ['okuyucu@example.test', 'idpass-local', 'deneme-kurumu']) assert.ok(!sealed.includes(plain))
    assert.deepEqual(openBackup(sealed, run.key), await trialBackup())

    // The server starts empty and imports only the decrypted copy.
    assert.equal(run.keycloak.state.realm, null)
    const {durationMs, ...result} = await checkBackupFile(run.file, {server: run.server, key: run.key})
    assert.deepEqual(result, {
      ok: true, realm: 'idpass-local', server: 'idpass-restore-kc',
      providers: ['microsoft', 'google', 'apple', 'facebook', 'linkedin', 'twitter', 'deneme', 'kurum-saml'],
      account: {status: 'page', sameUser: true},
      members: 2,
      revoked: {checked: 1, reopened: false},
    })
    assert.ok(Number.isInteger(durationMs) && durationMs >= 0, 'restore time is recorded')
    // The revoked account tried to sign in with a valid fresh password and was turned away.
    assert.ok(run.keycloak.state.logins.includes('kapali@example.test'))
    assert.equal(run.docker.copied.length, 1)
    // The decrypted copy never stays on disk. Only the sealed file is left.
    assert.deepEqual(await readdir(run.workdir), ['yedek.idpass'])
    const text = JSON.stringify(result)
    for (const secret of [...run.keycloak.state.passwords.values(), 'okuyucu@example.test', 'kapali@example.test', run.key.toString('hex')]) {
      assert.ok(!text.includes(secret))
    }
  } finally {
    await run.close()
  }
})

test('ID-P247-B İptal edilen erişim geri yüklemede açılırsa sonuç başarısız olur', async () => {
  const run = await setup({reopen: ['kapali@example.test'], extraGroup: '/deneme-kurumu/genel'})
  try {
    const {durationMs, ...result} = await checkBackupFile(run.file, {server: run.server, key: run.key})
    assert.deepEqual(result, {ok: false, reason: 'restore-incomplete', server: 'idpass-restore-kc',
      missing: ['users.4.groups', 'users.5.enabled']})
    assert.ok(Number.isInteger(durationMs) && durationMs >= 0)
    // No account signed in on a restore that reopened access.
    assert.deepEqual(run.keycloak.state.logins, [])
    assert.ok(run.docker.calls.some(args => args[0] === 'network' && args[1] === 'rm'))
  } finally {
    await run.close()
  }
})

test('Yanlış anahtarla ya da anahtarsız şifreli yedek sunucu açmadan reddedilir', async () => {
  const run = await setup()
  try {
    assert.deepEqual(await checkBackupFile(run.file, {server: run.server, key: randomBytes(32)}), {ok: false, reason: 'backup-unreadable'})
    assert.deepEqual(await checkBackupFile(run.file, {server: run.server}), {ok: false, reason: 'backup-unreadable'})
    const bytes = await readFile(run.file)
    bytes[bytes.length - 1] ^= 1
    assert.throws(() => openBackup(bytes, run.key))
    assert.deepEqual(run.docker.calls, [])
    assert.throws(() => sealBackup({realm: 'x'}, randomBytes(16)), /anahtar/)
  } finally {
    await run.close()
  }
})

test('Anahtar verildiğinde yalnız şifreli yedek kabul edilir', async () => {
  const plain = Buffer.from(JSON.stringify(await trialBackup()))
  assert.deepEqual(openBackup(plain), await trialBackup())
  assert.throws(() => openBackup(plain, randomBytes(32)))
})

test('Giriş sunucusu yanıt vermediğinde iptal denetimi başarılı sayılmaz', async () => {
  const run = await setup({unavailable: true})
  try {
    const result = await checkBackupFile(run.file, {server: run.server, key: run.key})
    assert.equal(result.ok, false)
    assert.equal(result.reason, 'revoked-unverified')
  } finally {
    await run.close()
  }
})
