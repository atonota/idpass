// ID-P362: sdk/flutter/example/setup.mjs is split by responsibility. The public entry stays the same.
// A checks the line limit and the exported names, and runs the command without verification.
// B installs two isolated examples for two separate companies through the command entry
// and checks that a disallowed configuration is rejected. No live system is touched.
import test from 'node:test'
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {existsSync, mkdtempSync, readFileSync, readdirSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import * as setup from '../sdk/flutter/example/setup.mjs'

const EXAMPLE_DIR = fileURLToPath(new URL('../sdk/flutter/example/', import.meta.url))
const ENTRY = join(EXAMPLE_DIR, 'setup.mjs')
const MAX_LINES = 999
const PUBLIC_NAMES = ['installFlutterExample', 'validateExampleConfig', 'verifyFlutterExample']

const lineCount = file => {
  const text = readFileSync(join(EXAMPLE_DIR, file), 'utf8')
  return text.split('\n').length - (text.endsWith('\n') ? 1 : 0)
}

const runCli = args => spawnSync(process.execPath, [ENTRY, ...args], {encoding: 'utf8', timeout: 30_000})

test('ID-P362-A setup.mjs ve parçaları 999 satırı aşmaz, dışa açık adlar ve çıktı aynı kalır', t => {
  const parts = readdirSync(EXAMPLE_DIR).filter(name => /^setup(?:-[a-z-]+)?\.mjs$/.test(name)).sort()
  assert.ok(parts.length > 1, 'setup.mjs sorumluluklarına göre bölünmedi')
  for (const part of parts) {
    assert.ok(lineCount(part) <= MAX_LINES, `${part} ${lineCount(part)} satır`)
  }
  assert.deepEqual(Object.keys(setup).sort(), PUBLIC_NAMES)

  const workspace = mkdtempSync(join(tmpdir(), 'idpass-p362-a-'))
  t.after(() => rmSync(workspace, {recursive: true, force: true}))
  const target = join(workspace, 'size_id_05')
  const cli = runCli([target, '--no-verify', '--no-flutter'])
  assert.equal(cli.status, 0, cli.stderr)
  const output = JSON.parse(cli.stdout)
  assert.deepEqual(Object.keys(output).sort(), ['deviceVerification', 'installed'])
  assert.deepEqual(output.deviceVerification, {status: 'not_run'})
  assert.equal(output.installed.mode, 'template')
  assert.equal(output.installed.runCommand, undefined)
  assert.ok(existsSync(join(target, 'app', 'lib', 'example_app.dart')))
  assert.ok(existsSync(join(target, 'packages', 'idpass_flutter', 'lib', 'login.dart')))

  // A wrong option still prints the usage line and exits with an error.
  const usage = runCli([])
  assert.equal(usage.status, 1)
  assert.match(usage.stderr, /Kullanım: node sdk\/flutter\/example\/setup\.mjs <hedef-klasor>/)
})

test('ID-P362-B iki ayrı şirket ayrı kurulur, izinsiz ayar komut girişinde reddedilir', t => {
  const workspace = mkdtempSync(join(tmpdir(), 'idpass-p362-b-'))
  t.after(() => rmSync(workspace, {recursive: true, force: true}))
  const companies = [
    {name: 'sirket-a', issuer: 'https://id.size-id-05.example.test/realms/sirket_a', clientId: 'sirket-a-app'},
    {name: 'sirket-b', issuer: 'https://id.size-id-05.example.test/realms/sirket_b', clientId: 'sirket-b-app'},
  ]
  for (const company of companies) {
    const target = join(workspace, company.name)
    const cli = runCli([
      target, '--issuer', company.issuer, '--client-id', company.clientId,
      '--redirect-url', 'com.atonota.idpass:/oauth2redirect', '--no-verify', '--no-flutter',
    ])
    assert.equal(cli.status, 0, cli.stderr)
    const {installed} = JSON.parse(cli.stdout)
    assert.match(installed.runCommand, new RegExp(`IDPASS_ISSUER=${company.issuer}`))
    assert.match(installed.runCommand, new RegExp(`IDPASS_CLIENT_ID=${company.clientId}`))
    const other = companies.find(entry => entry !== company)
    assert.doesNotMatch(installed.runCommand, new RegExp(other.clientId))
  }

  // A plain HTTP issuer and a target inside the repository are refused, nothing is created.
  const insecure = join(workspace, 'insecure')
  const denied = runCli([insecure, '--issuer', 'http://id.size-id-05.example.test/realms/sirket_a', '--no-verify', '--no-flutter'])
  assert.notEqual(denied.status, 0)
  assert.equal(existsSync(insecure), false)
  const inside = join(EXAMPLE_DIR, 'size-id-05-denied')
  const insideRun = runCli([inside, '--no-verify', '--no-flutter'])
  assert.notEqual(insideRun.status, 0)
  assert.equal(existsSync(inside), false)
  assert.throws(() => setup.validateExampleConfig({issuer: 'https://id.size-id-05.example.test/realms/a', clientId: '', redirectUrl: 'com.atonota.idpass:/cb'}))
})
