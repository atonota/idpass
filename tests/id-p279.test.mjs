// ID-P279 (IP-B67): a new install is tried on real, isolated Frappe and Keycloak servers.
// A: the real trial. It needs local Docker and runs only when IDPASS_P279_SERVERS=1 is set.
//    Without servers the test is skipped. A skipped test is not a passed trial.
// B: when no server can be started, the trial never reports a pass.
import test from 'node:test'
import assert from 'node:assert/strict'
import {InstallTrial, LocalInstall, formatReport} from '../install-trial.mjs'
import {DockerRuntime} from '../trial-runtime.mjs'

const STEPS = ['servers', 'client', 'register', 'verify-email', 'unlinked-return', 'return', 'panel']

test('ID-P279-A yeni kurulumda tek kullanımlık müşteri kayıt olur ve Frappe\'ye döner', {timeout: 20 * 60_000}, async t => {
  if (process.env.IDPASS_P279_SERVERS !== '1') {
    t.skip('Gerçek sunucu istenmedi. Bu sınama geçmiş sayılmaz.')
    return
  }
  const servers = new LocalInstall(new DockerRuntime(), {keycloakImage: process.env.IDPASS_P279_KEYCLOAK_IMAGE})
  const report = await new InstallTrial(servers).run()
  console.log(formatReport(report))
  assert.equal(report.ok, true, JSON.stringify(report.steps))
  assert.match(report.servers.keycloak, /^\d+\.\d+\.\d+/)
  assert.match(report.servers.frappe, /^16\.\d+\.\d+/)
  assert.deepEqual(report.steps.map(step => [step.name, step.ok]), STEPS.map(name => [name, true]))
  const text = JSON.stringify(report)
  for (const secret of ['password', 'code=', 'sid=', 'KEYCLOAK_IDENTITY']) assert.equal(text.includes(secret), false)
  assert.match(formatReport(report), /Sonuç: GEÇTİ/)
})

test('ID-P279-B sunucu açılamazsa sınama geçti sayılmaz', async () => {
  const calls = []
  const runtime = {
    async exec(args) { calls.push(args[0]); throw new Error('docker çalışmadı') },
    async forwardKeycloak() { throw new Error('bağlantı yok') },
  }
  const report = await new InstallTrial(new LocalInstall(runtime, {sleep: async () => {}})).run()
  assert.equal(report.ok, false)
  assert.equal(report.reason, 'servers-missing')
  assert.equal(report.servers.keycloak, null)
  assert.equal(report.servers.frappe, null)
  assert.deepEqual(report.steps.map(step => [step.name, step.ok]), [['servers', false]])
  assert.equal(calls[0], 'network')
  const text = formatReport(report)
  assert.match(text, /Sonuç: GEÇMEDİ/)
  assert.doesNotMatch(text, /GEÇTİ/)

  // Servers that answer but never show a version are not a pass either.
  const silent = {
    async start() {}, async versions() { return {keycloak: null, frappe: null} }, async remove() { calls.push('remove') },
  }
  const second = await new InstallTrial(silent).run()
  assert.equal(second.ok, false)
  assert.equal(second.steps.at(-1).ok, false)
  assert.equal(calls.at(-1), 'remove')
})
