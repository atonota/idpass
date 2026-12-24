import assert from 'node:assert/strict'
import test from 'node:test'
import {AddonCancellation, periodCharges} from '../cloud/cancel.mjs'

const issuer = 'http://localhost:8080/realms/idpass'
const AUDIENCE = 'idpass-billing'
// The December period ends at midnight in Istanbul. That is 21:00 UTC on 31 December.
const DECEMBER_START = '2026-11-30T21:00:00.000Z'
const JANUARY_START = '2026-12-31T21:00:00.000Z'
// 31 December, 23:30 in Istanbul. The UTC calendar day is the same, the local one would end in 30 minutes.
const LATE_EVENING = Date.parse('2026-12-31T20:30:00.000Z')
const AYSE = '11111111-1700-4111-8111-000000000001'
const BORA = '22222222-1700-4222-8222-000000000002'

// Stands in for the trusted token check, the Keycloak billing right and the subscription store.
function trial({now = () => LATE_EVENING} = {}) {
  const rows = new Map()
  const calls = []
  const tokens = new Map([
    ['ayse', {iss: issuer, aud: AUDIENCE, sub: AYSE}],
    ['bora', {iss: issuer, aud: AUDIENCE, sub: BORA}],
    ['yabanci', {iss: 'http://localhost:8080/realms/baska', aud: AUDIENCE, sub: AYSE}],
  ])
  // Only Ayşe may manage the billing of hesap-a.
  const rights = new Set([`${AYSE}\nhesap-a`])
  const subscriptions = {
    read: async ({account}) => {
      calls.push(['read', account])
      const row = rows.get(account)
      return row ? structuredClone(row) : null
    },
    // One atomic step on an active add-on that has no end yet.
    scheduleCancel: async ({account, addon, cancelAt}) => {
      calls.push(['scheduleCancel', account, addon, cancelAt])
      const line = rows.get(account)?.addons?.[addon]
      if (!line || line.cancelAt !== undefined) return false
      line.cancelAt = cancelAt
      return true
    },
  }
  rows.set('hesap-a', {
    account: 'hesap-a',
    periodStart: DECEMBER_START,
    periodEnd: JANUARY_START,
    addons: {branding: {monthly: 25_000}, support: {monthly: 10_000}},
  })
  const cancellation = new AddonCancellation({
    issuer,
    audience: AUDIENCE,
    verifyAccessToken: async token => {
      if (!tokens.has(token)) throw new Error('bad signature')
      return tokens.get(token)
    },
    authorize: async ({subject, account}) => rights.has(`${subject}\n${account}`),
    subscriptions,
    now,
  })
  return {cancellation, rows, calls}
}

test('ID-170-A dönem sonunda iptal edilen marka paketinin yeni ay tutarı sıfırdır', async () => {
  const area = trial()
  const result = await area.cancellation.cancel({token: 'ayse', account: 'hesap-a', addon: 'branding'})
  assert.deepEqual(result, {status: 'scheduled', created: true, account: 'hesap-a', addon: 'branding', cancelAt: JANUARY_START})

  const subscription = area.rows.get('hesap-a')
  // Yeni ayın marka tutarı sıfırdır. Diğer ek hizmet sürer.
  const january = periodCharges(subscription, JANUARY_START)
  assert.equal(january.lines.branding, 0)
  assert.equal(january.lines.support, 10_000)
  assert.equal(january.total, 10_000)

  // Ödenmiş aralık bitene kadar paket açık kalır.
  const december = periodCharges(subscription, DECEMBER_START)
  assert.equal(december.lines.branding, 25_000)
  assert.equal(december.total, 35_000)

  // Daha sonraki aylara da ücret taşınmaz.
  assert.equal(periodCharges(subscription, '2027-01-31T21:00:00.000Z').lines.branding, 0)
})

test('ID-170-A ikinci iptal isteği bitiş anını değiştirmez', async () => {
  const area = trial()
  await area.cancellation.cancel({token: 'ayse', account: 'hesap-a', addon: 'branding'})
  const again = await area.cancellation.cancel({token: 'ayse', account: 'hesap-a', addon: 'branding'})
  assert.equal(again.created, false)
  assert.equal(again.cancelAt, JANUARY_START)
  assert.equal(area.calls.filter(call => call[0] === 'scheduleCancel').length, 1)
})

test('ID-170-B yetkisiz iptal isteği abonelik koşullarını değiştirmez', async () => {
  const area = trial()
  const before = structuredClone(area.rows.get('hesap-a'))

  await assert.rejects(area.cancellation.cancel({token: 'bora', account: 'hesap-a', addon: 'branding'}), /yetki/)
  await assert.rejects(area.cancellation.cancel({token: 'uydurma', account: 'hesap-a', addon: 'branding'}), /Oturum doğrulanamadı/)
  await assert.rejects(area.cancellation.cancel({token: 'yabanci', account: 'hesap-a', addon: 'branding'}), /Oturum doğrulanamadı/)

  assert.deepEqual(area.rows.get('hesap-a'), before)
  assert.equal(area.calls.length, 0)
  assert.equal(periodCharges(area.rows.get('hesap-a'), JANUARY_START).lines.branding, 25_000)
})

test('ID-170 dönemi geçmiş abonelikte yanlış güne iptal yazılmaz', async () => {
  // 1 Ocak 00:30 İstanbul. Kayıtlı dönem bitmiş ama henüz yenilenmemiş.
  const area = trial({now: () => Date.parse('2026-12-31T21:30:00.000Z')})
  await assert.rejects(area.cancellation.cancel({token: 'ayse', account: 'hesap-a', addon: 'branding'}), /Dönem bilgisi güncel değil/)
  assert.equal(area.rows.get('hesap-a').addons.branding.cancelAt, undefined)
})

test('ID-170 olmayan ek hizmet ve bozuk girdi reddedilir', async () => {
  const area = trial()
  await assert.rejects(area.cancellation.cancel({token: 'ayse', account: 'hesap-a', addon: 'yok'}), /Ek hizmet bulunamadı/)
  await assert.rejects(area.cancellation.cancel({token: 'ayse', account: '../x', addon: 'branding'}), TypeError)
  assert.throws(() => periodCharges(area.rows.get('hesap-a'), '2026-12-31 21:00'), TypeError)
  assert.throws(() => new AddonCancellation({issuer, audience: AUDIENCE}), TypeError)
})

test('ID-170 geçersiz eklenti adı ve taşan toplam reddedilir', () => {
  assert.throws(() => periodCharges({addons: {['__proto__']: {monthly: 1}}}, DECEMBER_START), TypeError)
  const addons = {one: {monthly: Number.MAX_SAFE_INTEGER}, two: {monthly: 1}}
  assert.throws(() => periodCharges({addons}, DECEMBER_START), TypeError)
})
