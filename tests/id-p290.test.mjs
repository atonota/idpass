import assert from 'node:assert/strict'
import test from 'node:test'
import {BillingContinuity} from '../cloud/continuity.mjs'

// Isolated test data only. No real account, payment or customer.
const T0 = Date.parse('2026-12-24T10:00:00Z')

// Stands in for Keycloak, the billing service and the admin notice channel.
function service() {
  const notices = []
  const invoices = new Map([['acme', {overdue: false}]])
  const continuity = new BillingContinuity({
    session: async token => token === 'ayse-token' ? {active: true, subject: 'ayse'} : {active: false},
    authorize: async ({subject, organization}) => subject === 'ayse' && organization === 'acme',
    billing: async organization => invoices.get(organization) ?? {overdue: false},
    notifyAdmins: async (organization, notice) => { notices.push({organization, ...notice}) },
  })
  const access = () => continuity.access({token: 'ayse-token', organization: 'acme'})
  const addon = () => continuity.startAddon({token: 'ayse-token', organization: 'acme', addon: 'sms'})
  return {continuity, notices, access, addon}
}

const declined = at => ({type: 'payment.failed', organization: 'acme', invoice: 'INV-9', occurredAt: at})
const succeeded = at => ({type: 'payment.succeeded', organization: 'acme', invoice: 'INV-9', occurredAt: at})

test('ID-P290 IP-U10: işlem reddi müşteriyi uyarır, sonraki başarılı ödeme hizmeti yeniler', async () => {
  const {continuity, notices, access, addon} = service()

  assert.deepEqual(await continuity.paymentResult(declined(T0)), {status: 'applied', state: 'declined'})
  assert.deepEqual(notices, [{organization: 'acme', kind: 'payment-declined', invoice: 'INV-9'}])
  // Daily work goes on. A new paid add-on waits for the payment.
  assert.deepEqual(await access(), {status: 'allowed', subject: 'ayse', billing: 'overdue'})
  assert.deepEqual(await addon(), {status: 'blocked', reason: 'invoice-overdue'})
  // The decline warns once, not on every access.
  assert.equal(notices.length, 1)

  assert.deepEqual(await continuity.paymentResult(succeeded(T0 + 60_000)), {status: 'applied', state: 'paid'})
  assert.deepEqual(notices[1], {organization: 'acme', kind: 'payment-recovered', invoice: 'INV-9'})
  assert.deepEqual(await access(), {status: 'allowed', subject: 'ayse', billing: 'paid'})
  assert.deepEqual(await addon(), {status: 'allowed', subject: 'ayse', addon: 'sms'})
})

test('ID-P290 IP-U10: geç gelen eski bildirim durumu geriye çevirmez', async () => {
  const {continuity, notices, access, addon} = service()
  await continuity.paymentResult(declined(T0))
  await continuity.paymentResult(succeeded(T0 + 60_000))

  // The old decline arrives late. The same success arrives again.
  assert.deepEqual(await continuity.paymentResult(declined(T0)), {status: 'stale'})
  assert.deepEqual(await continuity.paymentResult(declined(T0 + 30_000)), {status: 'stale'})
  assert.deepEqual(await continuity.paymentResult(succeeded(T0 + 60_000)), {status: 'stale'})
  assert.equal(notices.length, 2)
  assert.deepEqual(await access(), {status: 'allowed', subject: 'ayse', billing: 'paid'})
  assert.deepEqual(await addon(), {status: 'allowed', subject: 'ayse', addon: 'sms'})

  // A newer decline is a new event and warns again.
  assert.deepEqual(await continuity.paymentResult(declined(T0 + 120_000)), {status: 'applied', state: 'declined'})
  assert.equal(notices.at(-1).kind, 'payment-declined')
  assert.equal((await access()).billing, 'overdue')
})

test('ID-P290: bozuk ödeme bildirimi durumu değiştirmez', async () => {
  const {continuity, notices, access} = service()
  for (const event of [null, {}, {...declined(T0), type: 'payment.refunded'}, {...declined(T0), organization: '../acme'},
    {...declined(T0), invoice: ''}, {...declined(T0), occurredAt: 'dün'}, {...declined(T0), occurredAt: -1}]) {
    assert.deepEqual(await continuity.paymentResult(event), {status: 'rejected', reason: 'bad-event'})
  }
  assert.deepEqual(notices, [])
  assert.equal((await access()).billing, 'paid')
})
