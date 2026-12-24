import assert from 'node:assert/strict'
import test from 'node:test'
import {SpendingLimit} from '../cloud/limits.mjs'

// Isolated trial data. No real customer, address or money is used.
const CLIENTS = new Map([['trial-web', 'trial-low'], ['other-web', 'trial-other']])
const PRICES = new Map([['sms-code', 200]])
const ADDRESSES = new Map([['trial-low', 'billing@trial-low.example'], ['trial-other', 'billing@trial-other.example']])

function memoryStore(budgets) {
  const rows = new Map(Object.entries(budgets))
  return {
    rows,
    async reserve({customer, cents}) {
      const remaining = rows.get(customer)
      const accepted = remaining >= cents
      if (accepted) rows.set(customer, remaining - cents)
      return {accepted, remaining: rows.get(customer)}
    },
  }
}

function trial({mailer, budgets = {'trial-low': 300, 'trial-other': 1000}} = {}) {
  const store = memoryStore(budgets)
  const sent = []
  const events = []
  mailer ??= {async send(message) { sent.push(message); events.push('mail') }}
  const limit = new SpendingLimit({
    customerOf: id => CLIENTS.get(id) ?? null,
    priceOf: name => PRICES.get(name) ?? null,
    addressOf: name => ADDRESSES.get(name) ?? null,
    mailer,
    store,
  })
  return {limit, store, sent, events}
}

test('ID-P283 A: the low trial limit stops the second charge and warns only its own address before answering', async () => {
  const {limit, store, sent, events} = trial()

  const first = await limit.reserve({clientId: 'trial-web', service: 'sms-code'})
  assert.equal(first.status, 'accepted')
  assert.equal(first.remaining, 100)
  assert.deepEqual(sent, [])

  const second = limit.reserve({clientId: 'trial-web', service: 'sms-code'}).then(result => { events.push('answer'); return result })
  const refused = await second

  assert.equal(refused.status, 'limit-reached')
  assert.equal(refused.alert, 'sent')
  assert.equal(store.rows.get('trial-low'), 100)
  assert.equal(store.rows.get('trial-other'), 1000)
  assert.equal(sent.length, 1)
  assert.equal(sent[0].to, 'billing@trial-low.example')
  assert.match(sent[0].text, /200/)
  assert.match(sent[0].text, /100/)
  assert.doesNotMatch(sent[0].subject + sent[0].text, /trial-other/)
  // The warning left before the refusal was answered.
  assert.deepEqual(events, ['mail', 'answer'])
})

test('ID-P283 B: a failed or missing warning never turns the refusal into a charge', async () => {
  const down = trial({mailer: {async send() { throw new Error('smtp down') }}})
  const result = await down.limit.reserve({clientId: 'trial-web', service: 'sms-code', customer: 'trial-other', cents: 1})
  // 300 still covers one charge. The second one is over the limit.
  assert.equal(result.status, 'accepted')
  const over = await down.limit.reserve({clientId: 'trial-web', service: 'sms-code'})
  assert.equal(over.status, 'limit-reached')
  assert.equal(over.alert, 'failed')
  assert.equal(down.store.rows.get('trial-low'), 100)

  const {limit, store, sent} = trial({budgets: {'trial-low': 100, 'trial-other': 1000}})
  const unknownAddress = new SpendingLimit({
    customerOf: () => 'trial-low', priceOf: () => 200, addressOf: () => 'not an address',
    mailer: {async send(message) { sent.push(message) }}, store,
  })
  const refused = await unknownAddress.reserve({clientId: 'trial-web', service: 'sms-code'})
  assert.equal(refused.status, 'limit-reached')
  assert.equal(refused.alert, 'no-address')
  assert.deepEqual(sent, [])
  assert.equal(store.rows.get('trial-low'), 100)

  // The other customer's charge goes on and sends no warning.
  const other = await limit.reserve({clientId: 'other-web', service: 'sms-code'})
  assert.equal(other.status, 'accepted')
  assert.equal(other.alert, undefined)
  assert.deepEqual(sent, [])
})
