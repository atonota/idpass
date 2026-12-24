import assert from 'node:assert/strict'
import test from 'node:test'
import {DeliveryCostReport, deliveryCostLines} from '../cloud/delivery-cost.mjs'
import {MonthlyDrafts} from '../cloud/invoices.mjs'

// IP-U13: one send, one retry and one failed delivery for a trial customer.
// All data is made up. Nothing here sends a message or takes a payment.
const PERIOD = '2026-11'
const TARIFF = {sms: {unitPrice: 3, currency: 'USD', approved: true}}

function report(reports) {
  return new DeliveryCostReport({
    tariffs: {approved: async () => structuredClone(TARIFF)},
    deliveries: {list: async () => structuredClone(reports)},
  })
}

// The monthly service draft for the same customer, with an in-memory store.
function serviceDrafts() {
  const saved = new Map()
  return new MonthlyDrafts({
    usage: {charges: async () => [{id: 'plan', description: 'Aylık hizmet', amount: 49900}]},
    extras: {list: async () => []},
    store: {
      find: async ({customer, month}) => saved.get(`${customer}/${month}`) ?? null,
      saveOnce: async draft => {
        const key = `${draft.customer}/${draft.month}`
        if (saved.has(key)) return {created: false, draft: saved.get(key)}
        saved.set(key, draft)
        return {created: true, draft}
      },
    },
    now: () => Date.parse('2026-12-02T09:00:00Z'),
  })
}

test('ID-P293-A gönderim, yeniden deneme ve başarısız teslim ücretli kalemi hizmetten ayrı ve doğru gösterir', async () => {
  const lines = await report([
    // Gönderim teslim edildi.
    {messageId: 'g-1', channel: 'sms', status: 'delivered'},
    // İlk deneme düştü. Yeniden deneme yeni numarayla teslim edildi.
    {messageId: 'y-1', channel: 'sms', status: 'failed'},
    {messageId: 'y-1-r1', retryOf: 'y-1', channel: 'sms', status: 'delivered'},
    // Başarısız teslim ücret doğurmaz.
    {messageId: 'b-1', channel: 'sms', status: 'failed'},
  ]).lines({account: 'deneme-musteri', period: PERIOD})
  assert.deepEqual(lines, [{channel: 'sms', currency: 'USD', count: 2, unitPrice: 3, amount: 6}])

  const service = await serviceDrafts().close({customer: 'deneme-musteri', month: PERIOD})
  assert.deepEqual(service.draft.lines.map(line => [line.kind, line.id, line.amount]), [['usage', 'plan', 49900]])
  assert.equal(service.draft.total, 49900)
  // Hizmet taslağında ileti satırı yoktur. İleti satırında hizmet yoktur.
  assert.equal(lines.some(line => line.channel === 'plan'), false)
})

test('ID-P293-B geç gelen ilk teslim ile yeniden deneme aynı ücreti iki kez yazmaz', async () => {
  const reports = [
    {messageId: 'y-1', channel: 'sms', status: 'failed'},
    {messageId: 'y-1-r1', retryOf: 'y-1', channel: 'sms', status: 'delivered'},
    // Sağlayıcı ilk denemenin de teslim edildiğini sonradan bildirdi.
    {messageId: 'y-1', channel: 'sms', status: 'delivered'},
    // İkinci yeniden deneme de teslim edildi ve bildirimi iki kez geldi.
    {messageId: 'y-1-r2', retryOf: 'y-1-r1', channel: 'sms', status: 'delivered'},
    {messageId: 'y-1-r2', retryOf: 'y-1-r1', channel: 'sms', status: 'delivered'},
  ]
  const lines = await report(reports).lines({account: 'deneme-musteri', period: PERIOD})
  assert.deepEqual(lines, [{channel: 'sms', currency: 'USD', count: 1, unitPrice: 3, amount: 3}])

  // Bozuk bağ reddedilir.
  assert.throws(() => deliveryCostLines(TARIFF, [
    {messageId: 'y-1', channel: 'sms', status: 'failed'},
    {messageId: 'y-1-r1', retryOf: 'y-1', channel: 'whatsapp', status: 'delivered'},
  ]), /kanalı tutarsız/)
  assert.throws(() => deliveryCostLines(TARIFF, [
    {messageId: 'y-1', retryOf: 'y-1', channel: 'sms', status: 'delivered'},
  ]), TypeError)
  assert.throws(() => deliveryCostLines(TARIFF, [
    {messageId: 'a', retryOf: 'b', channel: 'sms', status: 'delivered'},
    {messageId: 'b', retryOf: 'a', channel: 'sms', status: 'delivered'},
  ]), /Yeniden deneme bağı/)
  assert.throws(() => deliveryCostLines(TARIFF, [
    {messageId: 'y-1-r1', retryOf: 'y-1', channel: 'sms', status: 'delivered'},
    {messageId: 'y-1-r1', retryOf: 'y-2', channel: 'sms', status: 'delivered'},
  ]), /Yeniden deneme bağı/)
})
