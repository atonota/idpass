import assert from 'node:assert/strict'
import test from 'node:test'
import {AddonCancellation, addonActive, periodCharges} from '../cloud/cancel.mjs'

// IP-U11 acceptance check. Only isolated trial data. No real account, payment or customer.
const issuer = 'http://localhost:8080/realms/idpass'
const AUDIENCE = 'idpass-billing'
// The December period ends at midnight in Istanbul. That is 21:00 UTC on 31 December.
const DECEMBER_START = '2026-11-30T21:00:00.000Z'
const JANUARY_START = '2026-12-31T21:00:00.000Z'
const FEBRUARY_START = '2027-01-31T21:00:00.000Z'
const PANEL_TIME = Date.parse('2026-12-15T09:00:00.000Z')
const OWNER = '11111111-2910-4111-8111-000000000001'
const MEMBER = '22222222-2910-4222-8222-000000000002'

// Stands in for the panel's server call: the trusted token check, the Keycloak billing right and the store.
function panel() {
  const rows = new Map([['deneme-hesap', {
    account: 'deneme-hesap',
    periodStart: DECEMBER_START,
    periodEnd: JANUARY_START,
    addons: {branding: {monthly: 25_000}, support: {monthly: 10_000}},
  }]])
  const tokens = new Map([
    ['sahip', {iss: issuer, aud: AUDIENCE, sub: OWNER}],
    ['uye', {iss: issuer, aud: AUDIENCE, sub: MEMBER}],
  ])
  const cancellation = new AddonCancellation({
    issuer,
    audience: AUDIENCE,
    verifyAccessToken: async token => {
      if (!tokens.has(token)) throw new Error('bad signature')
      return tokens.get(token)
    },
    // Only the account owner holds the billing right.
    authorize: async ({subject, account}) => subject === OWNER && account === 'deneme-hesap',
    subscriptions: {
      read: async ({account}) => structuredClone(rows.get(account) ?? null),
      scheduleCancel: async ({account, addon, cancelAt}) => {
        const line = rows.get(account)?.addons?.[addon]
        if (!line || line.cancelAt !== undefined) return false
        line.cancelAt = cancelAt
        return true
      },
    },
    now: () => PANEL_TIME,
  })
  return {cancellation, rows}
}

test('ID-P291 IP-U11 sahip ek hizmeti iptal eder, hak dönem sonunda kapanır ve sonraki faturaya girmez', async () => {
  const area = panel()
  const result = await area.cancellation.cancel({token: 'sahip', account: 'deneme-hesap', addon: 'branding'})
  assert.equal(result.status, 'scheduled')
  assert.equal(result.cancelAt, JANUARY_START)

  const subscription = area.rows.get('deneme-hesap')
  // Paid time stays open until the last millisecond of December in Istanbul.
  assert.equal(addonActive(subscription, 'branding', PANEL_TIME), true)
  assert.equal(addonActive(subscription, 'branding', Date.parse(JANUARY_START) - 1), true)
  // The right closes at the period end.
  assert.equal(addonActive(subscription, 'branding', Date.parse(JANUARY_START)), false)
  assert.equal(addonActive(subscription, 'branding', Date.parse(FEBRUARY_START)), false)
  // The other add-on keeps running.
  assert.equal(addonActive(subscription, 'support', Date.parse(JANUARY_START)), true)

  // The next invoice carries no line amount for the cancelled add-on.
  const january = periodCharges(subscription, JANUARY_START)
  assert.equal(january.lines.branding, 0)
  assert.equal(january.total, 10_000)
  assert.equal(periodCharges(subscription, DECEMBER_START).total, 35_000)
})

test('ID-P291 IP-U11 yetkisiz iptal hakkı kapatmaz ve faturayı değiştirmez', async () => {
  const area = panel()
  await assert.rejects(area.cancellation.cancel({token: 'uye', account: 'deneme-hesap', addon: 'branding'}), /yetki/)

  const subscription = area.rows.get('deneme-hesap')
  assert.equal(addonActive(subscription, 'branding', Date.parse(JANUARY_START)), true)
  assert.equal(periodCharges(subscription, JANUARY_START).lines.branding, 25_000)

  // An unknown add-on has no right, and broken input is refused.
  assert.equal(addonActive(subscription, 'yok', PANEL_TIME), false)
  assert.throws(() => addonActive(subscription, '__proto__', PANEL_TIME), TypeError)
  assert.throws(() => addonActive(subscription, 'branding', Number.NaN), TypeError)
})
