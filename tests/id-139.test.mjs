import assert from 'node:assert/strict'
import test from 'node:test'
import {quoteMonthly} from '@atonota/idpass/cloud/quote'

test('approved example: 25000 retained, branding, 2 connections is 14700 cents', () => {
  assert.deepEqual(quoteMonthly({retainedUsers: 25000, branding: true, connections: 2}), {
    usageCents: 3000,
    brandingCents: 1900,
    connectionCents: 9800,
    totalCents: 14700,
  })
})

test('small customer with no extras pays nothing', () => {
  assert.deepEqual(quoteMonthly({retainedUsers: 0, branding: false, connections: 0}), {
    usageCents: 0,
    brandingCents: 0,
    connectionCents: 0,
    totalCents: 0,
  })
})

test('first 10000 retained accounts are free, the next one is charged', () => {
  assert.equal(quoteMonthly({retainedUsers: 10000, branding: false, connections: 0}).usageCents, 0)
  assert.equal(quoteMonthly({retainedUsers: 9999, branding: false, connections: 0}).usageCents, 0)
  // 1 extra account costs 0.2 cents, which rounds to 0.
  assert.equal(quoteMonthly({retainedUsers: 10001, branding: false, connections: 0}).usageCents, 0)
  // 3 extra accounts cost 0.6 cents, which rounds to 1.
  assert.equal(quoteMonthly({retainedUsers: 10003, branding: false, connections: 0}).usageCents, 1)
})

test('usage is prorated per account and rounded once to the nearest cent', () => {
  const usage = (extra) =>
    quoteMonthly({retainedUsers: 10000 + extra, branding: false, connections: 0}).usageCents
  assert.equal(usage(2), 0) // 0.4
  assert.equal(usage(4), 1) // 0.8
  assert.equal(usage(5), 1) // 1.0
  assert.equal(usage(7), 1) // 1.4
  assert.equal(usage(8), 2) // 1.6
  assert.equal(usage(1000), 200) // 2 dollars per thousand
  assert.equal(usage(1234), 247) // 246.8
})

test('branding and connections are flat fees added to the total', () => {
  assert.deepEqual(quoteMonthly({retainedUsers: 10008, branding: true, connections: 3}), {
    usageCents: 2,
    brandingCents: 1900,
    connectionCents: 14700,
    totalCents: 16602,
  })
})

test('large safe values still return safe integers', () => {
  const quote = quoteMonthly({retainedUsers: Number.MAX_SAFE_INTEGER, branding: true, connections: 0})
  assert.ok(Number.isSafeInteger(quote.usageCents))
  assert.ok(Number.isSafeInteger(quote.totalCents))
})

test('bad input is rejected', () => {
  const ok = {retainedUsers: 1, branding: false, connections: 0}
  const bad = [
    undefined,
    null,
    42,
    {},
    {...ok, retainedUsers: -1},
    {...ok, retainedUsers: 1.5},
    {...ok, retainedUsers: '25000'},
    {...ok, retainedUsers: Number.NaN},
    {...ok, retainedUsers: Number.POSITIVE_INFINITY},
    {...ok, retainedUsers: Number.MAX_SAFE_INTEGER + 1},
    {...ok, retainedUsers: 10n},
    {...ok, connections: -1},
    {...ok, connections: 0.5},
    {...ok, connections: '2'},
    {...ok, connections: undefined},
    {...ok, branding: 'true'},
    {...ok, branding: 1},
    {...ok, branding: undefined},
    {retainedUsers: 1, connections: 0},
  ]
  for (const input of bad) {
    assert.throws(() => quoteMonthly(input), TypeError, `accepted ${String(input && JSON.stringify(input, (_, v) => (typeof v === 'bigint' ? `${v}n` : v)))}`)
  }
})

test('overflowing totals are rejected', () => {
  assert.throws(
    () => quoteMonthly({retainedUsers: 0, branding: false, connections: Number.MAX_SAFE_INTEGER}),
    RangeError,
  )
  assert.throws(
    () => quoteMonthly({retainedUsers: Number.MAX_SAFE_INTEGER, branding: true, connections: Math.floor(Number.MAX_SAFE_INTEGER / 4900)}),
    RangeError,
  )
})
