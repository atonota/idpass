import assert from 'node:assert/strict'
import test from 'node:test'
import {PaymentResults, paymentHookHandler} from '../cloud/payment-hook.mjs'

const HEADER = 'payment-signature'
const HOOK = 'https://idpass.example/cloud/payment-hook'

// Stands in for the payment provider and the invoice store. Every trial gets its own data.
// The provider library is represented by verifyEvent: it accepts only a body that was signed as it is.
function trial() {
  const signed = new Map()
  let next = 0
  const sign = event => {
    const body = JSON.stringify(event)
    const signature = `imza-${++next}`
    signed.set(signature, body)
    return {body, signature}
  }
  const verifyEvent = async ({rawBody, signature}) => {
    assert.ok(rawBody instanceof Uint8Array)
    const body = Buffer.from(rawBody).toString('utf8')
    if (!signed.has(signature) || signed.get(signature) !== body) throw new Error('signature mismatch')
    return JSON.parse(body)
  }

  const rows = new Map()
  const calls = []
  const key = (account, invoice) => `${account}\n${invoice}`
  const invoices = {
    read: async ({account, invoice}) => {
      calls.push(['read', account, invoice])
      const row = rows.get(key(account, invoice))
      return row ? {...row} : null
    },
    // One atomic step: open becomes paid, or nothing changes.
    markPaid: async ({account, invoice, amount, currency, paymentKey}) => {
      calls.push(['markPaid', account, invoice, amount])
      const row = rows.get(key(account, invoice))
      if (!row || row.status !== 'open' || row.amount !== amount || row.currency !== currency) return false
      row.status = 'paid'
      row.paymentKey = paymentKey
      return true
    },
  }
  const addInvoice = (account, invoice, amount, currency = 'TRY') => {
    rows.set(key(account, invoice), {account, invoice, amount, currency, status: 'open'})
  }
  const invoiceOf = (account, invoice) => rows.get(key(account, invoice))
  const results = new PaymentResults({verifyEvent, invoices})
  const handler = paymentHookHandler(results, {signatureHeader: HEADER})
  const send = ({body, signature}) => handler(new Request(HOOK, {
    method: 'POST', body, headers: {'content-type': 'application/json', [HEADER]: signature},
  }))
  return {sign, send, results, addInvoice, invoiceOf, calls}
}

const paid = (account, invoice, amount, currency = 'TRY') =>
  ({id: `olay-${account}-${invoice}`, type: 'payment.succeeded', account, invoice, amount, currency})

test('ID-168-A aynı imzalı ödeme iki kez gelince fatura bir kez ödendi olur', async () => {
  const area = trial()
  area.addInvoice('hesap-a', 'FTR-1', 12_000)
  const notice = area.sign(paid('hesap-a', 'FTR-1', 12_000))

  const first = await area.send(notice)
  assert.equal(first.status, 200)
  assert.deepEqual(await first.json(), {status: 'paid'})

  const second = await area.send(notice)
  assert.equal(second.status, 200)
  assert.deepEqual(await second.json(), {status: 'duplicate'})

  assert.equal(area.invoiceOf('hesap-a', 'FTR-1').status, 'paid')
  assert.equal(area.calls.filter(call => call[0] === 'markPaid').length, 1)
})

test('ID-168-A aynı anda gelen iki aynı bildirim faturayı tek kez öder', async () => {
  const area = trial()
  area.addInvoice('hesap-a', 'FTR-2', 5_000)
  const notice = area.sign(paid('hesap-a', 'FTR-2', 5_000))

  const answers = await Promise.all([area.send(notice), area.send(notice)])
  const statuses = (await Promise.all(answers.map(answer => answer.json()))).map(body => body.status).sort()
  assert.deepEqual(statuses, ['duplicate', 'paid'])
  assert.equal(area.invoiceOf('hesap-a', 'FTR-2').status, 'paid')
})

test('ID-168-B tutarı farklı imzalı bildirim fatura durumunu değiştirmez', async () => {
  const area = trial()
  area.addInvoice('hesap-a', 'FTR-3', 12_000)
  const notice = area.sign(paid('hesap-a', 'FTR-3', 1_200))

  const answer = await area.send(notice)
  assert.equal(answer.status, 200)
  assert.deepEqual(await answer.json(), {status: 'kept', reason: 'amount-mismatch'})
  assert.equal(area.invoiceOf('hesap-a', 'FTR-3').status, 'open')
  assert.equal(area.calls.some(call => call[0] === 'markPaid'), false)

  // Para birimi farklıysa da fatura açık kalır.
  const other = await area.send(area.sign(paid('hesap-a', 'FTR-3', 12_000, 'EUR')))
  assert.deepEqual(await other.json(), {status: 'kept', reason: 'amount-mismatch'})
  assert.equal(area.invoiceOf('hesap-a', 'FTR-3').status, 'open')
})

test('ID-168 imzası tutmayan veya değiştirilmiş bildirim reddedilir', async () => {
  const area = trial()
  area.addInvoice('hesap-a', 'FTR-4', 12_000)
  const notice = area.sign(paid('hesap-a', 'FTR-4', 12_000))

  const forged = await area.send({body: notice.body, signature: 'uydurma'})
  assert.equal(forged.status, 400)
  assert.deepEqual(await forged.json(), {status: 'rejected', reason: 'bad-signature'})

  const changed = await area.send({body: notice.body.replace('FTR-4', 'FTR-5'), signature: notice.signature})
  assert.equal(changed.status, 400)

  const unsigned = await area.send({body: notice.body, signature: ''})
  assert.equal(unsigned.status, 400)

  assert.equal(area.invoiceOf('hesap-a', 'FTR-4').status, 'open')
  assert.deepEqual(area.calls, [])
})

test('ID-168 aynı fatura numarası başka hesabın faturasını ödemez', async () => {
  const area = trial()
  area.addInvoice('hesap-a', 'FTR-6', 12_000)
  const answer = await area.send(area.sign(paid('hesap-b', 'FTR-6', 12_000)))
  assert.deepEqual(await answer.json(), {status: 'kept', reason: 'unknown-invoice'})
  assert.equal(area.invoiceOf('hesap-a', 'FTR-6').status, 'open')
})

test('ID-168 başka bir ödemeyle kapanmış fatura yeniden yazılmaz', async () => {
  const area = trial()
  area.addInvoice('hesap-a', 'FTR-7', 12_000)
  await area.send(area.sign(paid('hesap-a', 'FTR-7', 12_000)))
  const before = {...area.invoiceOf('hesap-a', 'FTR-7')}

  // Aynı tutarla gelen yeni olay da aynı ödeme sayılır. Fatura bir kez ödenir.
  const again = await area.send(area.sign({...paid('hesap-a', 'FTR-7', 12_000), id: 'baska-olay'}))
  assert.deepEqual(await again.json(), {status: 'duplicate'})
  assert.deepEqual(area.invoiceOf('hesap-a', 'FTR-7'), before)
})

test('ID-168 ödeme dışı olay faturaya dokunmaz', async () => {
  const area = trial()
  area.addInvoice('hesap-a', 'FTR-8', 12_000)
  const answer = await area.send(area.sign({...paid('hesap-a', 'FTR-8', 12_000), type: 'payment.failed'}))
  assert.equal(answer.status, 200)
  assert.deepEqual(await answer.json(), {status: 'ignored'})
  assert.equal(area.invoiceOf('hesap-a', 'FTR-8').status, 'open')
  assert.deepEqual(area.calls, [])
})

test('ID-168 fatura kaydı yanıt vermezse sağlayıcı yeniden denesin diye 503 döner', async () => {
  const results = new PaymentResults({
    verifyEvent: async () => paid('hesap-a', 'FTR-9', 100),
    invoices: {read: async () => { throw new Error('down') }, markPaid: async () => true},
  })
  const handler = paymentHookHandler(results, {signatureHeader: HEADER})
  const answer = await handler(new Request(HOOK, {method: 'POST', body: '{}', headers: {[HEADER]: 'x'}}))
  assert.equal(answer.status, 503)
  const wrongMethod = await handler(new Request(HOOK, {method: 'GET'}))
  assert.equal(wrongMethod.status, 405)
})

test('ID-168 eksik bağımlılıkla kurulmaz', () => {
  assert.throws(() => new PaymentResults({invoices: {read() {}, markPaid() {}}}), TypeError)
  assert.throws(() => new PaymentResults({verifyEvent: async () => ({})}), TypeError)
  assert.throws(() => paymentHookHandler({}, {signatureHeader: HEADER}), TypeError)
})

test('ID-168 boyutu bilinmeyen büyük isteğin okunması sınırda durur', async () => {
  let cancelled = false
  const body = new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(65537)) },
    pull(controller) { controller.enqueue(new Uint8Array(1)); controller.close() },
    cancel() { cancelled = true }
  })
  const handler = paymentHookHandler(new PaymentResults({
    verifyEvent: async () => null, invoices: {read: async () => null, markPaid: async () => false}
  }), {signatureHeader: HEADER})
  const answer = await handler(new Request(HOOK, {method: 'POST', body, duplex: 'half'}))
  assert.equal(answer.status, 400)
  assert.equal(cancelled, true)
})
