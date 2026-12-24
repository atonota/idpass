import assert from 'node:assert/strict'
import test from 'node:test'
import {DeliveryCostReport, deliveryCostLines} from '../cloud/delivery-cost.mjs'

const PERIOD = '2026-12'

// Stands in for the approved tariff store and the provider's delivery reports.
function trial({tariff, reports}) {
  const calls = []
  const report = new DeliveryCostReport({
    tariffs: {
      approved: async query => {
        calls.push(['approved', query])
        return structuredClone(tariff)
      },
    },
    deliveries: {
      list: async query => {
        calls.push(['list', query])
        return structuredClone(reports)
      },
    },
  })
  return {report, calls}
}

const TARIFF = {
  sms: {unitPrice: 3, currency: 'USD', approved: true},
  whatsapp: {unitPrice: 50, currency: 'TRY', approved: true},
}

test('ID-171-A tanesi 3 sent olan iki SMS için SMS satırı 6 sent gösterir', async () => {
  const area = trial({
    tariff: TARIFF,
    reports: [
      {messageId: 'm-1', channel: 'sms', status: 'delivered'},
      {messageId: 'm-2', channel: 'sms', status: 'delivered'},
    ],
  })
  const lines = await area.report.lines({account: 'hesap-a', period: PERIOD})
  assert.deepEqual(lines, [{channel: 'sms', currency: 'USD', count: 2, unitPrice: 3, amount: 6}])
  assert.deepEqual(area.calls.map(call => call[1]), [
    {account: 'hesap-a', period: PERIOD},
    {account: 'hesap-a', period: PERIOD},
  ])
})

test('ID-171-A kanal ve para birimi ayrı satırda kalır', async () => {
  const area = trial({
    tariff: TARIFF,
    reports: [
      {messageId: 'm-1', channel: 'sms', status: 'delivered'},
      {messageId: 'w-1', channel: 'whatsapp', status: 'delivered'},
      {messageId: 'm-2', channel: 'sms', status: 'delivered'},
    ],
  })
  const lines = await area.report.lines({account: 'hesap-a', period: PERIOD})
  assert.deepEqual(lines, [
    {channel: 'sms', currency: 'USD', count: 2, unitPrice: 3, amount: 6},
    {channel: 'whatsapp', currency: 'TRY', count: 1, unitPrice: 50, amount: 50},
  ])
})

test('ID-171-B teslim edilmemiş tekrar bildirimi yeni gider doğurmaz', async () => {
  const before = deliveryCostLines(TARIFF, [{messageId: 'm-1', channel: 'sms', status: 'delivered'}])
  const area = trial({
    tariff: TARIFF,
    reports: [
      {messageId: 'm-1', channel: 'sms', status: 'delivered'},
      // Sağlayıcı aynı teslimi ikinci kez bildirdi.
      {messageId: 'm-1', channel: 'sms', status: 'delivered'},
      // Yeniden gönderilen bildirim teslim edilmedi.
      {messageId: 'm-1-tekrar', channel: 'sms', status: 'failed'},
      {messageId: 'm-1-tekrar-2', channel: 'sms', status: 'pending'},
    ],
  })
  const after = await area.report.lines({account: 'hesap-a', period: PERIOD})
  assert.deepEqual(after, before)
  assert.equal(after[0].amount, 3)
  assert.equal(after[0].count, 1)
})

test('ID-171-B hiç teslim yoksa gider satırı da yoktur', () => {
  const lines = deliveryCostLines(TARIFF, [{messageId: 'm-9', channel: 'sms', status: 'failed'}])
  assert.deepEqual(lines, [])
})

test('ID-171 onaysız tarifeyle teslim edilen ileti ücretsiz sayılmaz', async () => {
  const area = trial({
    tariff: {sms: {unitPrice: 3, currency: 'USD', approved: false}},
    reports: [{messageId: 'm-1', channel: 'sms', status: 'delivered'}],
  })
  await assert.rejects(area.report.lines({account: 'hesap-a', period: PERIOD}), /Onaylı tarife yok: sms/)
  assert.throws(() => deliveryCostLines({}, [{messageId: 'm-1', channel: 'sms', status: 'delivered'}]), /Onaylı tarife yok/)
  // Kesirli fiyat onaylı sayılmaz.
  assert.throws(() => deliveryCostLines({sms: {unitPrice: 2.5, currency: 'USD', approved: true}},
    [{messageId: 'm-1', channel: 'sms', status: 'delivered'}]), /Onaylı tarife yok/)
})

test('ID-171 bozuk girdi ve tutarsız kayıt reddedilir', async () => {
  const area = trial({tariff: TARIFF, reports: []})
  await assert.rejects(area.report.lines({account: '../x', period: PERIOD}), TypeError)
  await assert.rejects(area.report.lines({account: 'hesap-a', period: '2026-13'}), TypeError)
  assert.equal(area.calls.length, 0)

  assert.throws(() => deliveryCostLines(TARIFF, [{messageId: 'm-1', channel: 'sms'}]), TypeError)
  assert.throws(() => deliveryCostLines(TARIFF, [
    {messageId: 'm-1', channel: 'sms', status: 'delivered'},
    {messageId: 'm-1', channel: 'whatsapp', status: 'delivered'},
  ]), /kanalı tutarsız/)
  assert.throws(() => new DeliveryCostReport({}), TypeError)
})

test('ID-171 kaynak yanıt vermezse gider gösterilmez', async () => {
  const report = new DeliveryCostReport({
    tariffs: {approved: async () => { throw new Error('bağlantı yok') }},
    deliveries: {list: async () => []},
  })
  await assert.rejects(report.lines({account: 'hesap-a', period: PERIOD}), /Gider kaynakları yanıt vermedi/)
})
