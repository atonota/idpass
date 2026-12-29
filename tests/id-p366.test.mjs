// ID-P366: upgrade.mjs is split by responsibility. The public entry stays the same.
// A checks the line limit, the exported names and the package file list, and runs the command.
// B uses the package entry with two separate company trial spaces and a caller without trial rights.
// Docker and Keycloak are represented by in-memory fakes. No live system is touched.
import test from 'node:test'
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {readFileSync, readdirSync} from 'node:fs'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import * as upgrade from '@atonota/idpass/upgrade'

const ROOT = fileURLToPath(new URL('../', import.meta.url))
const ENTRY = join(ROOT, 'upgrade.mjs')
const MAX_LINES = 999
const PUBLIC_NAMES = [
  'CompatibilityProbe', 'DockerRuntime', 'HeadlessUpgradeClient', 'LocalUpgradeCluster',
  'RollingUpgradeTrial', 'UpgradeNode', 'imageVersion',
]

const lineCount = file => {
  const text = readFileSync(join(ROOT, file), 'utf8')
  return text.split('\n').length - (text.endsWith('\n') ? 1 : 0)
}

const command = args => spawnSync(process.execPath, [ENTRY, ...args], {
  encoding: 'utf8', env: {PATH: ''}, timeout: 10_000,
})

test('id-p366.test.mjs#bir: upgrade.mjs ve parçaları 999 satırı aşmaz, giriş adları ve komut çıktısı aynı kalır', () => {
  const parts = readdirSync(ROOT).filter(name => /^upgrade(?:-[a-z-]+)?\.mjs$/.test(name)).sort()
  assert.ok(parts.length > 1, 'upgrade.mjs sorumluluklarına göre bölünmedi')
  for (const part of parts) {
    assert.ok(lineCount(part) <= MAX_LINES, `${part} ${lineCount(part)} satır`)
  }
  assert.deepEqual(Object.keys(upgrade).sort(), PUBLIC_NAMES)
  // Every part ships in the package, otherwise the installed entry cannot load it.
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
  assert.equal(pkg.exports['./upgrade'], './upgrade.mjs')
  for (const part of parts) assert.ok(pkg.files.includes(part), `${part} pakette yok`)

  // The command still checks its options before any container work starts.
  const lonely = command(['--rollback', '--load=1', '--max-failed=2'])
  assert.equal(lonely.status, 1)
  assert.match(lonely.stderr, /--max-failed için --max-ms gerekli/)
  const noRollback = command(['--load=2'])
  assert.equal(noRollback.status, 1)
  assert.match(noRollback.stderr, /Geçersiz --load seçeneği/)
  const heavy = command(['--rollback', '--load=17'])
  assert.equal(heavy.status, 1)
  assert.match(heavy.stderr, /Geçersiz yük/)
})

// Fake Docker for one host. It records every command so each company space can be checked.
function fakeDocker() {
  const calls = []
  const active = new Set()
  let seq = 0
  return {
    calls,
    active,
    async exec(args) {
      calls.push(args)
      if ((args[0] === 'network' && args[1] === 'create') || args[0] === 'create') {
        const id = (++seq).toString(16).padStart(64, '0')
        active.add(id)
        return {stdout: `${id}\n`, stderr: ''}
      }
      if (args[0] === 'rm') active.delete(args[3])
      if (args[0] === 'network' && args[1] === 'rm') active.delete(args[2])
      return {stdout: '', stderr: ''}
    },
  }
}

const readyFetch = async url => String(url).endsWith('/health/ready')
  ? new Response(JSON.stringify({status: 'UP'}), {status: 200})
  : new Response(JSON.stringify({issuer: 'http://localhost:18690/realms/idpass-local'}), {status: 200})

test('id-p366.test.mjs#iki: iki şirketin deneme alanı ayrı kalır, yetkisiz istek reddedilir', async () => {
  const docker = fakeDocker()
  const companyA = new upgrade.LocalUpgradeCluster(docker, {
    space: 'size-id-09-sirket-a', image: 'idpass-keycloak:26.8.1',
    ports: [18691, 18692], healthPorts: [19691, 19692], publicPort: 18690,
    fetch: readyFetch, sleep: async () => {},
  })
  const companyB = new upgrade.LocalUpgradeCluster(docker, {
    space: 'size-id-09-sirket-b', image: 'idpass-keycloak:26.8.1',
    ports: [18694, 18695], healthPorts: [19694, 19695], publicPort: 18693,
    fetch: readyFetch, sleep: async () => {},
  })
  assert.notEqual(companyA.network, companyB.network)
  assert.notEqual(companyA.database, companyB.database)
  assert.notEqual(companyA.clusterName, companyB.clusterName)

  await companyA.start()
  await companyB.start()
  const beforeB = companyB.nodes.map(node => node.version)
  const callsBefore = docker.calls.length
  const upgraded = await companyA.upgrade('idpass-size-id-09-sirket-a-a', 'idpass-keycloak:26.8.2')
  assert.equal(upgraded.version, '26.8.2')
  assert.ok(upgraded instanceof upgrade.UpgradeNode)
  assert.equal(companyA.nodes[1].version, '26.8.1', 'ikinci sunucu bu adımda değişmemeli')
  assert.deepEqual(companyB.nodes.map(node => node.version), beforeB)
  // Upgrading company A never names a container, network or database of company B.
  const upgradeCalls = docker.calls.slice(callsBefore).flat().join(' ')
  assert.doesNotMatch(upgradeCalls, /sirket-b/)

  // A caller without trial rights cannot reach another company's node or a shared network.
  await assert.rejects(companyA.upgrade('idpass-size-id-09-sirket-b-a', 'idpass-keycloak:26.8.2'), /Bilinmeyen sunucu/)
  await assert.rejects(companyA.stop('idpass-size-id-09-sirket-b-b'), /Bilinmeyen sunucu/)
  assert.throws(() => new upgrade.LocalUpgradeCluster(docker, {space: 'size-id-09-sirket-c', network: 'host'}), /kendi ağını/)
  assert.throws(() => upgrade.imageVersion('--privileged'), /Geçersiz imaj/)
  assert.throws(() => new upgrade.UpgradeNode({
    name: 'yetkisiz', url: 'http://ops:secret@127.0.0.1:18696', health: 'http://127.0.0.1:19696/health/ready', version: '26.8.1',
  }), /Geçersiz sunucu adresi/)
  // The headless client keeps the same address rule after the split.
  assert.throws(() => new upgrade.HeadlessUpgradeClient({
    origin: 'http://sirket-b.example.test', realm: 'idpass-local', clientId: 'idpass-web',
    redirectUri: 'http://sirket-b.example.test/', servers: {pick() {}}, nodes: [],
  }), /Geçersiz sunucu adresi/)

  await companyA.remove()
  await companyB.remove()
  assert.equal(docker.active.size, 0)
})
