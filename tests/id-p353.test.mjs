// ID-P353: the Keycloak database returns to a chosen time from a base backup and the WAL archive.
// Docker is not available in CI. A Docker stand-in replays the copied base backup and WAL files
// up to the target time, as PostgreSQL recovery would, and a small HTTP server stands in for the
// Keycloak started on that database. Only made-up trial accounts are used.
// The live run with real PostgreSQL 17 and Keycloak is `node point-in-time.mjs trial`.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {createHash, randomBytes} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import {mkdir, mkdtemp, readFile, readdir, rm, utimes, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {PointInTimeRestore, WalArchive, main} from '../point-in-time.mjs'
import {localClient} from '../failover.mjs'

const CLIENT = localClient()
const T0 = Date.parse('2026-12-26T09:00:00.000Z')
const at = seconds => new Date(T0 + seconds * 1000)

function jwt(claims) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${part({alg: 'none'})}.${part(claims)}.`
}

async function body(req) {
  let text = ''
  for await (const chunk of req) text += chunk
  return text
}

// A fake Keycloak on the restored database. It knows only the accounts that recovery replayed.
async function fakeKeycloak() {
  const state = {users: null, flows: new Map(), codes: new Map()}
  let origin
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, origin)
    const issuer = `${origin}/realms/${CLIENT.realm}`
    const json = (status, value) => res.writeHead(status, {'content-type': 'application/json'}).end(JSON.stringify(value))
    const form = action => res.writeHead(200, {'content-type': 'text/html'})
      .end(`<form action="${issuer}/login-actions/authenticate?tab_id=${action}" method="post"><input name="username"><input type="password" name="password"></form>`)
    if (!state.users) return res.writeHead(503).end()
    if (url.pathname === `/realms/${CLIENT.realm}/.well-known/openid-configuration`) return json(200, {issuer})
    if (url.pathname === `/realms/${CLIENT.realm}/protocol/openid-connect/auth`) {
      const flow = randomBytes(8).toString('hex')
      state.flows.set(flow, {redirectUri: url.searchParams.get('redirect_uri'), state: url.searchParams.get('state'),
        nonce: url.searchParams.get('nonce'), challenge: url.searchParams.get('code_challenge')})
      return form(flow)
    }
    if (url.pathname === `/realms/${CLIENT.realm}/login-actions/authenticate`) {
      const fields = new URLSearchParams(await body(req))
      const pending = state.flows.get(url.searchParams.get('tab_id'))
      const user = state.users.find(item => item.username === fields.get('username'))
      if (!pending || !user || user.password !== fields.get('password')) return form(url.searchParams.get('tab_id'))
      const code = randomBytes(8).toString('hex')
      state.codes.set(code, {...pending, sub: user.id})
      return res.writeHead(302, {location: `${pending.redirectUri}?state=${pending.state}&code=${code}`}).end()
    }
    if (url.pathname === `/realms/${CLIENT.realm}/protocol/openid-connect/token`) {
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

// Docker stand-in. `cp` of the restore folder replays the WAL records written before the target,
// the way PostgreSQL does with recovery_target_time. Each fake WAL file holds JSON lines.
function fakeDocker(keycloak) {
  const calls = []
  const seen = {target: null, staged: null}
  const id = () => randomBytes(32).toString('hex')
  return {
    calls, seen,
    async forwardKeycloak() { return async () => {} },
    async exec(args, {env = {}} = {}) {
      calls.push(args)
      if (args[0] === 'network' && args[1] === 'create') return {stdout: `${id()}\n`}
      if (args[0] === 'create') {
        if (env.IDPASS_RECOVERY_TARGET) seen.target = env.IDPASS_RECOVERY_TARGET
        return {stdout: `${id()}\n`}
      }
      if (args[0] === 'cp') {
        const folder = args[1]
        seen.staged = folder
        const extract = await mkdtemp(join(tmpdir(), 'id-p353-pg-'))
        execFileSync('tar', ['-xf', join(folder, 'base.tar'), '-C', extract])
        const users = JSON.parse(await readFile(join(extract, 'state.json'), 'utf8')).users
        await rm(extract, {recursive: true, force: true})
        const target = Date.parse(seen.target.replace(' ', 'T').replace('+00', 'Z'))
        for (const name of (await readdir(join(folder, 'wal'))).sort()) {
          for (const line of (await readFile(join(folder, 'wal', name), 'utf8')).split('\n').filter(Boolean)) {
            const record = JSON.parse(line)
            if (Date.parse(record.at) < target) users.push(record.user)
          }
        }
        keycloak.state.users = users
      }
      if (args[0] === 'exec' && args.includes('psql')) return {stdout: 'f\n', stderr: ''}
      return {stdout: '', stderr: ''}
    },
  }
}

// A base backup tar as pg_basebackup writes it: backup_label names the first WAL file.
async function baseTar(workdir) {
  const folder = join(workdir, 'base-src')
  await mkdir(folder)
  await writeFile(join(folder, 'backup_label'),
    'START WAL LOCATION: 0/2000028 (file 000000010000000000000002)\nCHECKPOINT LOCATION: 0/2000080\nLABEL: pg_basebackup base backup\n')
  await writeFile(join(folder, 'state.json'), JSON.stringify({users: []}))
  execFileSync('tar', ['-cf', join(workdir, 'base.tar'), '-C', folder, 'backup_label', 'state.json'], {env: {...process.env, COPYFILE_DISABLE: '1'}})
  const tar = await readFile(join(workdir, 'base.tar'))
  await rm(folder, {recursive: true, force: true})
  await rm(join(workdir, 'base.tar'))
  return tar
}

const account = name => ({id: randomBytes(16).toString('hex'), username: `${name}@example.test`, password: randomBytes(12).toString('base64url')})

// PostgreSQL writes finished WAL files to the spool. The shipper encrypts them into the archive.
async function spoolWal(spool, name, records, closedAt) {
  const file = join(spool, name)
  await writeFile(file, records.map(record => JSON.stringify(record)).join('\n') + '\n')
  await utimes(file, closedAt, closedAt)
}

async function setup() {
  const workdir = await mkdtemp(join(tmpdir(), 'id-p353-'))
  const key = randomBytes(32)
  const keyFile = join(workdir, 'anahtar')
  await writeFile(keyFile, key)
  const archiveFolder = join(workdir, 'arsiv')
  const spool = join(workdir, 'spool')
  await mkdir(spool)
  const archive = new WalArchive(archiveFolder, key)
  await archive.putBase(await baseTar(workdir), {takenAt: at(0)})
  const keycloak = await fakeKeycloak()
  const docker = fakeDocker(keycloak)
  const stage = join(workdir, 'stage')
  await mkdir(stage)
  const restore = new PointInTimeRestore(docker, archive, {port: keycloak.port, sleep: async () => {}, workdir: stage})
  // The shipper runs through the command entry point, as the DevOps service does.
  const ship = async () => {
    const previous = process.env.IDPASS_BACKUP_KEY_FILE
    process.env.IDPASS_BACKUP_KEY_FILE = keyFile
    try { assert.equal(await main(['ship', spool, archiveFolder], {print: () => {}}), 0) } finally {
      if (previous === undefined) delete process.env.IDPASS_BACKUP_KEY_FILE
      else process.env.IDPASS_BACKUP_KEY_FILE = previous
    }
  }
  return {workdir, archive, archiveFolder, spool, keycloak, docker, restore, stage, ship,
    async close() { await keycloak.close(); await rm(workdir, {recursive: true, force: true}) }}
}

test('ID-P353-A Bir saatten önce ve sonra açılan iki hesap var, o saate dönülünce yalnız ilk hesap giriş yapar', async () => {
  const run = await setup()
  try {
    const first = account('ilk')
    const second = account('ikinci')
    await spoolWal(run.spool, '000000010000000000000002', [{at: at(1).toISOString(), user: first}], at(1.5))
    await spoolWal(run.spool, '000000010000000000000003', [{at: at(3).toISOString(), user: second}], at(4))
    await run.ship()
    assert.deepEqual(await readdir(run.spool), [], 'shipped files leave the spool')

    // The archive is encrypted. No account name or password is readable in it.
    for (const kind of ['base', 'wal']) {
      for (const name of await readdir(join(run.archiveFolder, kind))) {
        const bytes = await readFile(join(run.archiveFolder, kind, name))
        for (const plain of [first.username, second.username, first.password, second.password, 'backup_label']) {
          assert.ok(!bytes.includes(plain), `${kind}/${name} hides ${plain.slice(0, 4)}`)
        }
      }
    }

    const target = at(2)
    const {durationMs, ...result} = await run.restore.run({target, accounts: [first, second]})
    assert.deepEqual(result, {
      ok: true, target: target.toISOString(), base: 'base-20261226T090000000Z', segments: 2, accounts: ['page', 'rejected'],
    })
    assert.ok(Number.isInteger(durationMs) && durationMs >= 0)
    assert.equal(run.docker.seen.target, '2026-12-26 09:00:02.000+00')

    // Database and Keycloak run on an internal network without published ports.
    const network = run.docker.calls.find(args => args[0] === 'network' && args[1] === 'create')
    assert.ok(network.includes('--internal'))
    for (const args of run.docker.calls.filter(item => item[0] === 'create')) {
      assert.ok(!args.includes('-p') && !args.includes('--publish'))
    }
    // The decrypted copy is gone, the trial removed its servers, and the result holds no secret.
    assert.deepEqual(await readdir(run.stage), [])
    assert.equal(run.docker.calls.filter(args => args[0] === 'rm').length, 2)
    assert.ok(run.docker.calls.some(args => args[0] === 'network' && args[1] === 'rm'))
    const text = JSON.stringify(result)
    for (const secret of [first.username, first.password, second.password, first.id]) assert.ok(!text.includes(secret))
  } finally {
    await run.close()
  }
})

test('ID-P353-B Arşivden bir parça eksikse geri dönüş açık bir hatayla durur', async () => {
  const run = await setup()
  try {
    const first = account('ilk')
    await spoolWal(run.spool, '000000010000000000000002', [{at: at(1).toISOString(), user: first}], at(1.5))
    // 000000010000000000000003 never reached the archive.
    await spoolWal(run.spool, '000000010000000000000004', [{at: at(5).toISOString(), user: account('son')}], at(6))
    await run.ship()

    const result = await run.restore.run({target: at(3), accounts: [first]})
    assert.deepEqual(result, {
      ok: false, reason: 'wal-missing',
      message: 'Arşivde eksik WAL parçası var: 000000010000000000000003. Geri dönüş durdu.',
      missing: ['000000010000000000000003'],
    })
    // Nothing started and nothing decrypted was left behind.
    assert.deepEqual(run.docker.calls, [])
    assert.deepEqual(await readdir(run.stage), [])

    // A file whose bytes were changed is refused too, before any server starts.
    const wal = join(run.archiveFolder, 'wal', '000000010000000000000002')
    const bytes = await readFile(wal)
    bytes[bytes.length - 1] ^= 1
    await writeFile(wal, bytes)
    const damaged = await run.restore.run({target: at(1.2), accounts: [first]})
    assert.equal(damaged.ok, false)
    assert.equal(damaged.reason, 'archive-damaged')
    assert.deepEqual(run.docker.calls, [])

    // A target past the newest WAL file is refused as well.
    const short = await run.restore.run({target: at(60)})
    assert.equal(short.reason, 'wal-missing')
  } finally {
    await run.close()
  }
})
