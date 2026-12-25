// ID-P354: a sealed `pg_dump` dump is restored into an empty, isolated PostgreSQL and Keycloak.
// The sample account signs in with its own password, an old dump opens with its old key,
// and a plain dump is refused before any server starts.
// Docker is not available in CI. A Docker stand-in plays PostgreSQL: `pg_restore` loads the copied
// dump into a small HTTP server that stands in for Keycloak reading that database.
// The stand-in dump is "PGDMP" followed by trial rows. Only made-up trial accounts are used.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {createHash, randomBytes} from 'node:crypto'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {mkdir, mkdtemp, readFile, readdir, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {LocalDumpRestoreServer, checkDumpFile, dumpKeyId, openDump, readKeyRing, sealDump} from '../restore.mjs'

const run = promisify(execFile)
const RESTORE = fileURLToPath(new URL('../restore.mjs', import.meta.url))
const REALM = JSON.parse(await readFile(new URL('../keycloak.json', import.meta.url), 'utf8'))
const SAMPLE = {id: '5a1e0000-0000-4000-8000-000000000354', username: 'ornek@example.test', password: `Deneme-${randomBytes(6).toString('hex')}aA1!`}
const hash = text => createHash('sha256').update(text).digest('hex')

// What `pg_dump -Fc` of the live database would hold, in the stand-in format.
function trialDump(users = [{id: SAMPLE.id, username: SAMPLE.username, enabled: true, passwordHash: hash(SAMPLE.password)}]) {
  const rows = {realm: REALM.realm, clients: REALM.clients.map(({clientId, redirectUris}) => ({clientId, redirectUris})), users}
  return Buffer.concat([Buffer.from('PGDMP'), Buffer.from(JSON.stringify(rows))])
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

// A fake Keycloak that knows only what the restored database holds. It answers once it has started.
async function fakeKeycloak() {
  const state = {db: null, started: false, flows: new Map(), codes: new Map(), logins: []}
  let origin
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, origin)
    const json = (status, value) => res.writeHead(status, {'content-type': 'application/json'}).end(JSON.stringify(value))
    if (!state.started || !state.db) return res.writeHead(503).end()
    const name = state.db.realm
    const issuer = `${origin}/realms/${name}`
    const form = html => res.writeHead(200, {'content-type': 'text/html'}).end(`<form action="${issuer}/login-actions/authenticate?tab_id=${html}" method="post">` +
      '<input name="username"><input type="password" name="password"></form>')
    if (url.pathname === `/realms/${name}/.well-known/openid-configuration`) return json(200, {issuer})
    if (url.pathname === `/realms/${name}/protocol/openid-connect/auth`) {
      const pending = {redirectUri: url.searchParams.get('redirect_uri'), state: url.searchParams.get('state'),
        nonce: url.searchParams.get('nonce'), challenge: url.searchParams.get('code_challenge')}
      if (!state.db.clients.some(item => item.clientId === url.searchParams.get('client_id') && item.redirectUris.includes(pending.redirectUri))) {
        return res.writeHead(400).end()
      }
      const flow = randomBytes(8).toString('hex')
      state.flows.set(flow, pending)
      return form(flow)
    }
    if (url.pathname === `/realms/${name}/login-actions/authenticate` && req.method === 'POST') {
      const fields = new URLSearchParams(await body(req))
      const pending = state.flows.get(url.searchParams.get('tab_id'))
      const user = state.db.users.find(item => item.username === fields.get('username'))
      state.logins.push(fields.get('username'))
      if (!pending || !user || !user.enabled || user.passwordHash !== hash(fields.get('password') ?? '')) return form(url.searchParams.get('tab_id'))
      const code = randomBytes(8).toString('hex')
      state.codes.set(code, {...pending, sub: user.id})
      return res.writeHead(302, {location: `${pending.redirectUri}?state=${pending.state}&code=${code}`,
        'set-cookie': `KEYCLOAK_IDENTITY=${randomBytes(8).toString('hex')}; Path=/realms/${name}/`}).end()
    }
    if (url.pathname === `/realms/${name}/protocol/openid-connect/token` && req.method === 'POST') {
      const fields = new URLSearchParams(await body(req))
      const pending = state.codes.get(fields.get('code'))
      const challenge = createHash('sha256').update(fields.get('code_verifier') ?? '').digest('base64url')
      if (!pending || pending.challenge !== challenge) return json(400, {error: 'invalid_grant'})
      return json(200, {access_token: 'erisim', id_token: jwt({iss: issuer, aud: fields.get('client_id'), sub: pending.sub, nonce: pending.nonce})})
    }
    res.writeHead(404).end()
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${server.address().port}`
  return {port: server.address().port, state,
    close: () => new Promise(done => { server.closeAllConnections(); server.close(() => done()) })}
}

// Docker stand-in. The database container keeps the copied file. `pg_restore` loads it.
// Starting the Keycloak container lets the fake Keycloak answer from that database.
function fakeDocker(keycloak) {
  const calls = []
  const names = new Map()
  const files = new Map()
  let restored = null
  const make = () => randomBytes(32).toString('hex')
  return {
    calls, files, get restored() { return restored },
    async forwardKeycloak() { return async () => {} },
    async exec(args, {env = {}} = {}) {
      calls.push({args, env: Object.keys(env)})
      if (args[0] === 'network' && args[1] === 'create') return {stdout: `${make()}\n`}
      if (args[0] === 'create') {
        const id = make()
        names.set(id, args[args.indexOf('--name') + 1])
        return {stdout: `${id}\n`}
      }
      if (args[0] === 'cp') {
        const [id, path] = args[2].split(':')
        files.set(`${names.get(id)}:${path}`, await readFile(args[1]))
      }
      if (args[0] === 'start' && names.get(args[1]) === 'idpass-dump-kc') {
        keycloak.state.db = restored
        keycloak.state.started = true
      }
      if (args[0] === 'exec' && args[2] === 'pg_restore') {
        const file = files.get(`${names.get(args[1])}:${args.at(-1)}`)
        if (!file || !file.subarray(0, 5).equals(Buffer.from('PGDMP'))) throw new Error('docker exec çalışmadı, kod 1')
        restored = JSON.parse(file.subarray(5).toString('utf8'))
      }
      if (args[0] === 'exec' && args[2] === 'rm') files.delete(`${names.get(args[1])}:${args.at(-1)}`)
      return {stdout: '', stderr: ''}
    },
  }
}

async function setup() {
  const keycloak = await fakeKeycloak()
  const docker = fakeDocker(keycloak)
  const workdir = await mkdtemp(join(tmpdir(), 'id-p354-'))
  const server = new LocalDumpRestoreServer(docker, {port: keycloak.port, workdir, sleep: async () => {}})
  return {keycloak, docker, workdir, server,
    async close() { await keycloak.close(); await rm(workdir, {recursive: true, force: true}) }}
}

test('ID-P354-A Şifreli döküm boş veritabanına yüklenir ve örnek hesap aynı parolayla giriş yapar', async () => {
  const trial = await setup()
  try {
    const key = randomBytes(32)
    const file = join(trial.workdir, 'keycloak.dump.idpass')
    await writeFile(file, sealDump(trialDump(), key))
    const sealed = await readFile(file)
    for (const plain of ['PGDMP', SAMPLE.username, REALM.realm]) assert.ok(!sealed.includes(plain))

    const {durationMs, ...result} = await checkDumpFile(file, {server: trial.server, keys: [key], sample: SAMPLE})
    assert.deepEqual(result, {ok: true, server: 'idpass-dump-kc', keyId: dumpKeyId(key), account: {status: 'page', sameUser: true}})
    assert.ok(Number.isInteger(durationMs) && durationMs >= 0)
    assert.deepEqual(trial.keycloak.state.logins, [SAMPLE.username])

    // The dump went into an empty PostgreSQL on a closed network, and Keycloak started only after the load.
    const steps = trial.docker.calls.map(({args}) => args)
    assert.deepEqual(steps[0], ['network', 'create', '--internal', 'idpass-dump-trial'])
    const restoreAt = steps.findIndex(args => args[2] === 'pg_restore')
    const keycloakAt = steps.findIndex(args => args[0] === 'create' && args.includes('idpass-dump-kc'))
    assert.ok(restoreAt > 0 && keycloakAt > restoreAt)
    assert.ok(steps.some(args => args[0] === 'create' && args.includes('postgres:17-alpine')))
    assert.ok(steps[restoreAt].includes('--no-owner'))
    for (const args of steps) assert.ok(!args.includes('-p') && !args.includes('--import-realm'))
    // Every trial resource is gone, and no plain dump stays on disk or in the container.
    assert.ok(steps.some(args => args[0] === 'network' && args[1] === 'rm'))
    assert.equal(trial.docker.files.size, 0)
    assert.deepEqual(await readdir(trial.workdir), ['keycloak.dump.idpass'])
    // No key and no password reaches a command line or the result.
    const seen = JSON.stringify([result, trial.docker.calls])
    for (const secret of [SAMPLE.password, key.toString('hex'), key.toString('base64')]) assert.ok(!seen.includes(secret))
  } finally {
    await trial.close()
  }
})

test('ID-P354-B Anahtar değiştikten sonra eski döküm eski anahtarla açılır', async () => {
  const trial = await setup()
  try {
    const oldKey = randomBytes(32)
    const newKey = randomBytes(32)
    const folder = join(trial.workdir, 'anahtarlar')
    await mkdir(folder, {mode: 0o700})
    await writeFile(join(folder, '2026-11.key'), oldKey, {mode: 0o600})
    await writeFile(join(folder, '2026-12.key'), newKey, {mode: 0o600})
    const oldFile = join(trial.workdir, 'eski.dump.idpass')
    await writeFile(oldFile, sealDump(trialDump(), oldKey))
    assert.notEqual(dumpKeyId(oldKey), dumpKeyId(newKey))

    // Only the new key: the old dump names a key the ring no longer has. No server starts.
    assert.deepEqual(await checkDumpFile(oldFile, {server: trial.server, keys: [newKey], sample: SAMPLE}), {ok: false, reason: 'dump-key-missing'})
    assert.deepEqual(trial.docker.calls, [])

    // The key folder holds the old key next to the new one, so the old dump opens with the old key.
    const keys = await readKeyRing(folder)
    const {durationMs, ...result} = await checkDumpFile(oldFile, {server: trial.server, keys, sample: SAMPLE})
    assert.deepEqual(result, {ok: true, server: 'idpass-dump-kc', keyId: dumpKeyId(oldKey), account: {status: 'page', sameUser: true}})
    // A new dump uses the new key from the same ring.
    assert.equal(openDump(sealDump(trialDump(), newKey), keys).keyId, dumpKeyId(newKey))
  } finally {
    await trial.close()
  }
})

test('ID-P354-C Şifresiz döküm verilirse deneme dökümü reddeder ve sunucu açmaz', async () => {
  const trial = await setup()
  try {
    const key = randomBytes(32)
    const plainDump = join(trial.workdir, 'duz.dump')
    await writeFile(plainDump, trialDump())
    const plainSql = join(trial.workdir, 'duz.sql')
    await writeFile(plainSql, '-- PostgreSQL database dump\nCREATE TABLE user_entity ();\n')
    for (const file of [plainDump, plainSql]) {
      assert.deepEqual(await checkDumpFile(file, {server: trial.server, keys: [key], sample: SAMPLE}), {ok: false, reason: 'dump-unencrypted'})
    }
    assert.deepEqual(trial.docker.calls, [])
    assert.throws(() => openDump(trialDump(), [key]), {code: 'dump-unencrypted'})
  } finally {
    await trial.close()
  }
})

test('ID-P354-C Komut satırı şifresiz dökümü Docker açmadan reddeder', async () => {
  const workdir = await mkdtemp(join(tmpdir(), 'id-p354-cli-'))
  try {
    const keys = join(workdir, 'anahtarlar')
    await mkdir(keys)
    const key = randomBytes(32)
    await writeFile(join(keys, 'deneme.key'), key)
    const sample = join(workdir, 'ornek.json')
    await writeFile(sample, JSON.stringify(SAMPLE))
    const file = join(workdir, 'duz.dump')
    await writeFile(file, trialDump())
    // An unreachable engine proves that the refusal comes before any Docker command.
    const env = {...process.env, IDPASS_DUMP_KEY_DIR: keys, IDPASS_RESTORE_SAMPLE_FILE: sample, DOCKER_HOST: 'unix:///nonexistent/id-p354.sock'}
    const error = await run(process.execPath, [RESTORE, '--dump', file], {env}).then(() => null, error => error)
    assert.equal(error?.code, 1)
    assert.deepEqual(JSON.parse(error.stdout), {ok: false, reason: 'dump-unencrypted'})
    for (const secret of [SAMPLE.password, key.toString('hex')]) assert.ok(!`${error.stdout}${error.stderr}`.includes(secret))
  } finally {
    await rm(workdir, {recursive: true, force: true})
  }
})

test('Değiştirilmiş şifreli döküm ya da yanlış parola başarılı sayılmaz', async () => {
  const trial = await setup()
  try {
    const key = randomBytes(32)
    const bytes = sealDump(trialDump(), key)
    bytes[bytes.length - 1] ^= 1
    const file = join(trial.workdir, 'bozuk.dump.idpass')
    await writeFile(file, bytes)
    assert.deepEqual(await checkDumpFile(file, {server: trial.server, keys: [key], sample: SAMPLE}), {ok: false, reason: 'dump-unreadable'})
    assert.deepEqual(trial.docker.calls, [])
    assert.throws(() => sealDump(Buffer.from('{"realm":"x"}'), key), {code: 'dump-format'})

    await writeFile(file, sealDump(trialDump(), key))
    const {durationMs, ...result} = await checkDumpFile(file, {server: trial.server, keys: [key], sample: {...SAMPLE, password: 'yanlis-parola'}})
    assert.deepEqual(result, {ok: false, reason: 'sign-in', server: 'idpass-dump-kc', keyId: dumpKeyId(key), account: {status: 'rejected', sameUser: false}})
    assert.ok(trial.docker.calls.some(({args}) => args[0] === 'network' && args[1] === 'rm'))
  } finally {
    await trial.close()
  }
})
