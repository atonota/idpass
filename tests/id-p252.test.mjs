// ID-P252 (IP-B40): the candidate package and the server image pass a dependency and access audit
// before release. A critical vulnerability or an access violation stops the release.
// The scanners are adapters. Here they are stand-ins with trial data, so real npm audit, image
// scanner and server access checks are not verified by this test.
import assert from 'node:assert/strict'
import test from 'node:test'
import {ReleaseAudit} from '@atonota/idpass/cloud/release-audit'

const CANDIDATE = Object.freeze({
  version: '0.1.0-rc.1',
  environment: 'deneme',
  package: {name: '@atonota/idpass', digest: 'sha256:' + 'a'.repeat(64)},
  image: {name: 'idpass-keycloak:0.1.0-rc.1', digest: 'sha256:' + 'b'.repeat(64)},
})

function scanner(name, result) {
  const calls = []
  return {
    calls,
    async scan(candidate) {
      calls.push(candidate)
      if (result instanceof Error) throw result
      return {scanner: name, version: candidate.version, ...result}
    },
  }
}

function setup({dependencies = {}, image = {}, access = {}} = {}) {
  const saved = []
  const audit = new ReleaseAudit({
    dependencies: scanner('npm-audit', dependencies instanceof Error ? dependencies
      : {digest: CANDIDATE.package.digest, findings: [], ...dependencies}),
    image: scanner('image-scan', image instanceof Error ? image
      : {digest: CANDIDATE.image.digest, findings: [], ...image}),
    access: scanner('access-check', access instanceof Error ? access
      : {digest: CANDIDATE.image.digest, violations: [], ...access}),
    records: {async save(record) { saved.push(record); return true }},
    now: () => Date.UTC(2026, 11, 24, 9, 0),
  })
  return {audit, saved}
}

test('ID-P252-A temiz aday sürüm onaylanır ve düzeltme kaydı sürümle saklanır', async () => {
  const {audit, saved} = setup({
    image: {findings: [{id: 'CVE-2026-0001', severity: 'LOW', component: 'openssl', fixedIn: '3.5.2'}]},
  })
  const record = await audit.check(CANDIDATE)
  assert.equal(record.status, 'approved')
  assert.deepEqual(record.reasons, [])
  assert.equal(record.version, '0.1.0-rc.1')
  assert.equal(record.environment, 'deneme')
  assert.equal(record.package, CANDIDATE.package.digest)
  assert.equal(record.image, CANDIDATE.image.digest)
  assert.equal(record.checkedAt, '2026-12-24T09:00:00.000Z')
  assert.deepEqual(record.steps.map(step => [step.step, step.scanner, step.expected, step.observed]), [
    ['dependencies', 'npm-audit', 'no_critical', 'clean'],
    ['image', 'image-scan', 'no_critical', 'findings'],
    ['access', 'access-check', 'no_violation', 'clean'],
  ])
  assert.deepEqual(record.fixes, [
    {step: 'image', id: 'CVE-2026-0001', severity: 'low', component: 'openssl', fixedIn: '3.5.2'},
  ])
  assert.deepEqual(saved, [record])
  assert.ok(Object.isFrozen(record))
})

test('ID-P252-B kritik açık veya erişim ihlali sürümü durdurur', async () => {
  const critical = setup({
    dependencies: {findings: [{id: 'GHSA-xxxx-yyyy-zzzz', severity: 'critical', component: 'keycloak-js', fixedIn: null}]},
  })
  const stopped = await critical.audit.check(CANDIDATE)
  assert.equal(stopped.status, 'stopped')
  assert.deepEqual(stopped.reasons, ['Kritik açık: dependencies GHSA-xxxx-yyyy-zzzz'])
  assert.deepEqual(stopped.fixes, [
    {step: 'dependencies', id: 'GHSA-xxxx-yyyy-zzzz', severity: 'critical', component: 'keycloak-js', fixedIn: null},
  ])
  assert.deepEqual(critical.saved, [stopped])

  const open = setup({access: {violations: [{rule: 'admin-console-public', target: '/admin'}]}})
  const denied = await open.audit.check(CANDIDATE)
  assert.equal(denied.status, 'stopped')
  assert.deepEqual(denied.reasons, ['Erişim ihlali: admin-console-public'])
  assert.equal(denied.steps[2].observed, 'violations')
})

test('ID-P252-C sonucu görülmeyen veya başka sürüme ait tarama geçer sayılmaz', async () => {
  const failed = setup({image: Object.assign(new Error('token=private'), {stack: 'private'})})
  const record = await failed.audit.check(CANDIDATE)
  assert.equal(record.status, 'stopped')
  assert.deepEqual(record.reasons, ['Tarama sonucu alınamadı: image'])
  assert.equal(record.steps[1].observed, 'failed')
  assert.doesNotMatch(JSON.stringify(record), /private/)

  const other = setup({dependencies: {version: '0.0.9'}})
  assert.deepEqual((await other.audit.check(CANDIDATE)).reasons, ['Tarama başka sürüme ait: dependencies'])

  const wrongImage = setup({access: {digest: 'sha256:' + 'c'.repeat(64)}})
  assert.deepEqual((await wrongImage.audit.check(CANDIDATE)).reasons, ['Tarama başka sürüme ait: access'])

  const unknown = setup({image: {findings: [{id: 'CVE-2026-0002', severity: 'belirsiz', component: 'x'}]}})
  assert.deepEqual((await unknown.audit.check(CANDIDATE)).reasons, ['Önem derecesi okunamadı: image CVE-2026-0002'])
})

test('ID-P252-D kayıt yazılamazsa sürüm onaylanmaz', async () => {
  const audit = new ReleaseAudit({
    dependencies: scanner('npm-audit', {digest: CANDIDATE.package.digest, findings: []}),
    image: scanner('image-scan', {digest: CANDIDATE.image.digest, findings: []}),
    access: scanner('access-check', {digest: CANDIDATE.image.digest, violations: []}),
    records: {async save() { throw new Error('private') }},
  })
  await assert.rejects(audit.check(CANDIDATE), {message: 'Sonuç kaydedilemedi'})
  await assert.rejects(audit.check({...CANDIDATE, version: '../x'}), {message: 'Geçersiz aday sürüm'})
})
