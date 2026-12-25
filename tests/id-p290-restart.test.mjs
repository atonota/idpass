import assert from 'node:assert/strict'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {BillingContinuity, paymentResultFile} from '../cloud/continuity.mjs'

// Isolated test data only. No real account, payment or customer. Nothing is sent anywhere.
const T0 = Date.parse('2026-12-24T10:00:00Z')

// One running process. Keycloak, the billing service and the admin notice channel are stand-ins.
function start(payments, notices = []) {
  const continuity = new BillingContinuity({
    session: async token => token === 'ayse-token' ? {active: true, subject: 'ayse'} : {active: false},
    authorize: async ({subject}) => subject === 'ayse',
    billing: async () => ({overdue: false}),
    notifyAdmins: async (organization, notice) => { notices.push({organization, ...notice}) },
    payments,
  })
  const access = organization => continuity.access({token: 'ayse-token', organization})
  const addon = organization => continuity.startAddon({token: 'ayse-token', organization, addon: 'sms'})
  return {continuity, notices, access, addon}
}

// The same invoice number exists in two organizations.
const event = (type, organization, at) => ({type, organization, invoice: 'INV-9', occurredAt: at})
const declined = (organization, at) => event('payment.failed', organization, at)
const succeeded = (organization, at) => event('payment.succeeded', organization, at)

async function folder(t) {
  const dir = await mkdtemp(join(tmpdir(), 'id-p290-'))
  t.after(() => rm(dir, {recursive: true, force: true}))
  return join(dir, 'payments.json')
}

test('ID-P290: yeniden başlatmadan sonra eski ret yeni ödemeyi geri almaz, iki kurum ayrı kalır', async t => {
  const path = await folder(t)

  const first = start(paymentResultFile(path))
  await first.continuity.paymentResult(declined('acme', T0))
  await first.continuity.paymentResult(declined('beta', T0))
  assert.deepEqual(await first.continuity.paymentResult(succeeded('acme', T0 + 60_000)), {status: 'applied', state: 'paid'})
  assert.equal(first.notices.length, 3)

  // The process restarts. Only the file is left.
  const second = start(paymentResultFile(path))
  assert.deepEqual(await second.continuity.paymentResult(declined('acme', T0)), {status: 'stale'})
  assert.deepEqual(await second.continuity.paymentResult(declined('acme', T0 + 30_000)), {status: 'stale'})
  assert.deepEqual(await second.access('acme'), {status: 'allowed', subject: 'ayse', billing: 'paid'})
  assert.deepEqual(await second.addon('acme'), {status: 'allowed', subject: 'ayse', addon: 'sms'})

  // beta still owes the same invoice number. acme's payment does not pay it.
  assert.deepEqual(await second.access('beta'), {status: 'allowed', subject: 'ayse', billing: 'overdue'})
  assert.deepEqual(await second.addon('beta'), {status: 'blocked', reason: 'invoice-overdue'})
  // beta's admins were already warned before the restart. No second warning.
  assert.deepEqual(second.notices, [])

  // A newer payment for beta still applies after the restart.
  assert.deepEqual(await second.continuity.paymentResult(succeeded('beta', T0 + 90_000)), {status: 'applied', state: 'paid'})
  assert.deepEqual(second.notices, [{organization: 'beta', kind: 'payment-recovered', invoice: 'INV-9'}])
  assert.deepEqual(await second.addon('beta'), {status: 'allowed', subject: 'ayse', addon: 'sms'})
})

test('ID-P290: depo okunamazsa ödeme bildirimi uygulanmaz ve dosya bozulmaz', async t => {
  const path = await folder(t)
  await writeFile(path, '{bozuk')
  const broken = start(paymentResultFile(path))
  assert.deepEqual(await broken.continuity.paymentResult(succeeded('acme', T0)), {status: 'retry', reason: 'store-unavailable'})
  assert.deepEqual(broken.notices, [])
  assert.equal(await readFile(path, 'utf8'), '{bozuk')

  // Without a store the old in-memory behaviour stays, and the result is lost on restart.
  const memory = start()
  await memory.continuity.paymentResult(declined('acme', T0))
  assert.equal((await memory.access('acme')).billing, 'overdue')
  assert.equal((await start().access('acme')).billing, 'paid')
})

test('ID-P290: aynı anda gelen bildirimler sırayla yazılır', async t => {
  const path = await folder(t)
  const one = start(paymentResultFile(path))
  const results = await Promise.all([
    one.continuity.paymentResult(succeeded('acme', T0 + 60_000)),
    one.continuity.paymentResult(declined('acme', T0)),
    one.continuity.paymentResult(declined('beta', T0)),
  ])
  assert.deepEqual(results, [{status: 'applied', state: 'paid'}, {status: 'stale'}, {status: 'applied', state: 'declined'}])
  const after = start(paymentResultFile(path))
  assert.equal((await after.access('acme')).billing, 'paid')
  assert.equal((await after.access('beta')).billing, 'overdue')
})

test('ID-P290: iki bağımsız okuyucu aynı dosyada eski olayı reddeder ve iki kurumu da korur', async t => {
  const path = await folder(t)
  const first = start(paymentResultFile(path))
  const second = start(paymentResultFile(path))
  const results = await Promise.all([
    first.continuity.paymentResult(declined('acme', T0 + 1)),
    second.continuity.paymentResult(succeeded('acme', T0)),
    second.continuity.paymentResult(declined('beta', T0)),
  ])
  assert.deepEqual(results, [{status: 'applied', state: 'declined'}, {status: 'stale'}, {status: 'applied', state: 'declined'}])
  const after = start(paymentResultFile(path))
  assert.equal((await after.access('acme')).billing, 'overdue')
  assert.equal((await after.access('beta')).billing, 'overdue')
  assert.deepEqual(after.notices, [])
})

test('ID-P290: ayrı depoların doğrudan yazımları birbirini silmez', async t => {
  const path = await folder(t)
  const record = {state: 'declined', invoice: 'INV-9', occurredAt: T0, notified: true}
  await Promise.all(['acme', 'beta'].map(name => paymentResultFile(path).set(name, record)))
  const saved = paymentResultFile(path)
  assert.deepEqual(await saved.get('acme'), record)
  assert.deepEqual(await saved.get('beta'), record)
})

test('ID-P290: özel kurum adları saklanır ve geçersiz ödeme türleri reddedilir', async t => {
  const path = await folder(t)
  const first = start(paymentResultFile(path))
  await first.continuity.paymentResult(declined('__proto__', T0))
  const after = start(paymentResultFile(path))
  assert.equal((await after.access('__proto__')).billing, 'overdue')
  assert.deepEqual(after.notices, [])
  const before = await readFile(path, 'utf8')
  for (const type of ['__proto__', 'constructor', 'toString', ['payment.succeeded']]) {
    assert.deepEqual(await after.continuity.paymentResult(event(type, 'acme', T0)), {status: 'rejected', reason: 'bad-event'})
  }
  assert.equal(await readFile(path, 'utf8'), before)
})

test('ID-P290: bozuk ödeme kaydında oturum sürer ama ücretli eklenti açılamaz', async t => {
  const path = await folder(t)
  const app = start(paymentResultFile(path))
  for (const data of ['{bozuk', '{"acme":null}', '{"acme":{"state":"paid"}}']) {
    await writeFile(path, data)
    assert.deepEqual(await app.access('acme'), {status: 'allowed', subject: 'ayse', billing: 'unknown'})
    assert.deepEqual(await app.addon('acme'), {status: 'blocked', reason: 'billing-unknown'})
    assert.deepEqual(app.notices, [])
    assert.equal(await readFile(path, 'utf8'), data)
  }
})

test('ID-P290: geciken bildirim diğer kurumu bekletmez ve yeni ödemeyi geri almaz', {timeout: 5000}, async t => {
  const path = await folder(t)
  const started = Promise.withResolvers()
  const release = Promise.withResolvers()
  const slow = new BillingContinuity({
    session: async () => ({active: false}),
    billing: async () => ({overdue: false}),
    notifyAdmins: async () => { started.resolve(); await release.promise },
    payments: paymentResultFile(path),
  })
  const pending = slow.paymentResult(declined('acme', T0))
  await started.promise
  const other = start(paymentResultFile(path))
  try {
    assert.equal((await other.continuity.paymentResult(declined('beta', T0))).status, 'applied')
    assert.equal((await other.continuity.paymentResult(succeeded('acme', T0 + 1))).status, 'applied')
  } finally {
    release.resolve()
    await pending
  }
  const after = start(paymentResultFile(path))
  assert.equal((await after.access('acme')).billing, 'paid')
  assert.equal((await after.access('beta')).billing, 'overdue')
  assert.deepEqual(after.notices, [])
})
