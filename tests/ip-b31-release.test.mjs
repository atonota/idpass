// IP-B31: a release can be rebuilt byte for byte and installs into an empty project.
// The customer installs the tarball from the release page, not from a developer's folder.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {copyFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {buildRelease, notesPath} from '../scripts/release.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))

function tempDir(t, name) {
  const dir = mkdtempSync(join(tmpdir(), name))
  t.after(() => rmSync(dir, {recursive: true, force: true}))
  return dir
}

const sha256 = file => createHash('sha256').update(readFileSync(file)).digest('hex')

test('IP-B31-A: two builds of the same commit give the same file and the same checksum', t => {
  const first = buildRelease({outDir: tempDir(t, 'idpass-rel-a-')})
  const second = buildRelease({outDir: tempDir(t, 'idpass-rel-b-')})
  assert.equal(first.version, pkg.version)
  assert.equal(first.file, `atonota-idpass-${pkg.version}.tgz`)
  assert.match(first.sha256, /^[0-9a-f]{64}$/)
  assert.equal(first.sha256, second.sha256)
  assert.equal(readFileSync(first.sumsPath, 'utf8'), readFileSync(second.sumsPath, 'utf8'))
})

test('IP-B31-B: the checksum file matches the tarball in the standard sha256sum format', t => {
  const release = buildRelease({outDir: tempDir(t, 'idpass-rel-c-')})
  const sums = readFileSync(release.sumsPath, 'utf8')
  assert.equal(sums, `${release.sha256}  ${release.file}\n`)
  assert.equal(sha256(release.tarball), release.sha256)
})

test('IP-B31-C: the release installs into an empty project without the developer folder', t => {
  const release = buildRelease({outDir: tempDir(t, 'idpass-rel-d-')})
  const project = tempDir(t, 'idpass-empty-')
  // Only the published tarball travels to the customer's project.
  copyFileSync(release.tarball, join(project, release.file))
  writeFileSync(join(project, 'package.json'), JSON.stringify({name: 'customer', private: true, type: 'module'}))
  execFileSync('npm', ['install', './' + release.file, '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--legacy-peer-deps'],
    {cwd: project, encoding: 'utf8', stdio: 'pipe'})
  const installed = join(project, 'node_modules', '@atonota', 'idpass')
  assert.equal(lstatSync(installed).isSymbolicLink(), false, 'the package must be a copy, not a link to the repo')
  assert.equal(JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')).version, pkg.version)
  const lock = readFileSync(join(project, 'package-lock.json'), 'utf8')
  assert.ok(!lock.includes(root), 'the lock file must not point at the developer folder')
  const out = execFileSync('node', ['--input-type=module', '-e',
    "import {Idpass} from '@atonota/idpass'; console.log(typeof Idpass)"], {cwd: project, encoding: 'utf8'})
  assert.equal(out.trim(), 'function')
})

test('IP-B31-D: release notes exist for this version and name the checksum and the Keycloak base', () => {
  const notes = readFileSync(notesPath(pkg.version), 'utf8')
  const keycloak = readFileSync(join(root, 'Dockerfile'), 'utf8').match(/quay\.io\/keycloak\/keycloak:([\d.]+)/)[1]
  assert.ok(notes.includes(pkg.version), 'notes must name the version')
  assert.ok(notes.includes('SHA256SUMS'), 'notes must name the checksum file')
  assert.ok(notes.includes(keycloak), 'notes must name the Keycloak base version ' + keycloak)
})

test('IP-B31-E: a version without release notes is refused', t => {
  const notesDir = tempDir(t, 'idpass-no-notes-')
  mkdirSync(join(notesDir, 'empty'), {recursive: true})
  assert.throws(() => buildRelease({outDir: tempDir(t, 'idpass-rel-e-'), notesDir}), /sürüm notu/i)
})
