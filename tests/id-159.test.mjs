import test from 'node:test'
import assert from 'node:assert/strict'
import {SecurityCenter, KeycloakAccountDevices, KeycloakSignInAlerts} from '../account/security-center.mjs'

const ISSUER = 'https://id.example/realms/idpass'
const AUDIENCE = 'idpass-account'

// The trusted token check is represented here. Real servers verify the Keycloak signature.
function verifier(tokens) {
  return async token => {
    if (!Object.hasOwn(tokens, token)) throw new Error('bad token')
    return {iss: ISSUER, aud: AUDIENCE, azp: AUDIENCE, sub: tokens[token]}
  }
}

// Keycloak Account API answers only for the token owner.
const twoDevices = [
  {id: 'dev-1', browser: 'Firefox/128', os: 'Linux', mobile: false, lastAccess: 1_700_000_100, current: true,
    sessions: [{id: 'sess-1'}]},
  {id: 'dev-2', browser: 'Safari/17', os: 'iOS', mobile: true, lastAccess: 1_700_000_000,
    sessions: [{id: 'sess-2'}]},
]

function devicesProvider(byToken) {
  const calls = []
  return {calls, issuer: ISSUER, async devices(request) { calls.push(request); return byToken[request.token] ?? [] }}
}

function alertsProvider(list, {fail = false} = {}) {
  const calls = []
  return {
    calls, issuer: ISSUER,
    async alerts(request) { calls.push(request); if (fail) throw new Error('down'); return list },
  }
}

test('ID-159-A iki cihaz ve ikinci cihaza ait uyarıda uyarı yalnız ikinci cihaz satırında görünür', async () => {
  const alerts = alertsProvider([
    {id: 'ev-1', userId: 'user-1', sessionId: 'sess-2', type: 'LOGIN', time: 1_700_000_000_000},
    // Another account's alert never reaches this screen.
    {id: 'ev-9', userId: 'user-2', sessionId: 'sess-1', type: 'LOGIN', time: 1_700_000_000_000},
  ])
  const center = new SecurityCenter({
    verifyAccessToken: verifier({'tok-1': 'user-1'}), devices: devicesProvider({'tok-1': twoDevices}), alerts, audience: AUDIENCE,
  })
  const view = await center.load({token: 'tok-1'})
  assert.equal(view.subject, 'user-1')
  assert.equal(view.alertsAvailable, true)
  assert.equal(view.alertsError, undefined)
  assert.equal(view.devices.length, 2)
  const [first, second] = view.devices
  assert.equal(first.id, 'dev-1')
  assert.deepEqual(first.alerts, [])
  assert.equal(second.id, 'dev-2')
  assert.deepEqual(second.alerts, [{id: 'ev-1', type: 'LOGIN', at: new Date(1_700_000_000_000).toISOString()}])
  assert.equal(alerts.calls[0].subject, 'user-1')
  // Session ids and tokens stay inside the module.
  assert.equal(JSON.stringify(view).includes('sess-'), false)
  assert.equal(JSON.stringify(view).includes('tok-1'), false)
})

test('ID-159-B uyarı hizmeti kapalıyken cihazlar görünür ve uyarılar için erişim hatası belirtilir', async () => {
  const center = new SecurityCenter({
    verifyAccessToken: verifier({'tok-1': 'user-1'}), devices: devicesProvider({'tok-1': twoDevices}),
    alerts: alertsProvider([], {fail: true}), audience: AUDIENCE,
  })
  const view = await center.load({token: 'tok-1'})
  assert.equal(view.devices.length, 2)
  assert.equal(view.alertsAvailable, false)
  assert.equal(view.alertsError, 'Uyarılara şu an erişilemiyor')
  // "No alerts" is never claimed while the service is down.
  for (const device of view.devices) assert.equal(device.alerts, null)
})

test('ID-159 tanınmayan cihaz listede açıkça belirtilir', async () => {
  const devices = [{id: 'dev-3', lastAccess: 1_700_000_000, sessions: [{id: 'sess-3'}]}]
  const center = new SecurityCenter({
    verifyAccessToken: verifier({t: 'user-1'}), devices: devicesProvider({t: devices}),
    alerts: alertsProvider([{id: 'ev-2', userId: 'user-1', sessionId: 'sess-gone', type: 'LOGIN', time: 1_700_000_000_000}]),
    audience: AUDIENCE,
  })
  const view = await center.load({token: 't'})
  assert.equal(view.devices[0].label, 'Tanınmayan cihaz')
  assert.equal(view.devices[0].recognized, false)
  // An alert for a session that is no longer listed is shown on its own unrecognized row, not hidden.
  const orphan = view.devices.find(device => device.id === null)
  assert.equal(orphan.recognized, false)
  assert.equal(orphan.alerts[0].id, 'ev-2')
})

test('ID-159 başka hesap, sahte oturum ve bozuk veri güvenli biçimde reddedilir', async () => {
  const devices = devicesProvider({'tok-1': twoDevices})
  const center = new SecurityCenter({
    verifyAccessToken: verifier({'tok-1': 'user-1'}), devices, alerts: alertsProvider([]), audience: AUDIENCE,
  })
  await assert.rejects(center.load({token: 'tok-1', subject: 'user-2'}), /Başka hesap için işlem yapılamaz/)
  await assert.rejects(center.load({token: 'forged'}), /Oturum doğrulanamadı/)
  await assert.rejects(center.load({}), /Geçersiz oturum/)
  assert.equal(devices.calls.length, 0)

  const broken = new SecurityCenter({
    verifyAccessToken: verifier({t: 'user-1'}), devices: devicesProvider({t: [{id: ''}]}), alerts: alertsProvider([]), audience: AUDIENCE,
  })
  await assert.rejects(broken.load({token: 't'}), /Geçersiz cihaz verisi/)

  const brokenAlerts = new SecurityCenter({
    verifyAccessToken: verifier({t: 'user-1'}), devices: devicesProvider({t: twoDevices}),
    alerts: alertsProvider([{id: 'x', userId: 'user-1', sessionId: 'sess-1', type: 'LOGIN', time: 'yesterday'}]), audience: AUDIENCE,
  })
  const view = await brokenAlerts.load({token: 't'})
  assert.equal(view.alertsAvailable, false)
})

test('ID-159 Keycloak bağdaştırıcıları doğru uç noktaları sorar', async () => {
  const requests = []
  const fetch = async (url, init) => { requests.push({url: String(url), init}); return {ok: true, status: 200, json: async () => []} }
  const devices = new KeycloakAccountDevices({baseUrl: 'https://id.example', realm: 'idpass', fetch})
  assert.equal(devices.issuer, ISSUER)
  await devices.devices({token: 'tok-1'})
  assert.equal(requests[0].url, 'https://id.example/realms/idpass/account/sessions/devices')
  assert.equal(requests[0].init.headers.Authorization, 'Bearer tok-1')

  const alerts = new KeycloakSignInAlerts({baseUrl: 'https://id.example', realm: 'idpass', accessToken: async () => 'svc', fetch})
  await alerts.alerts({subject: 'user-1'})
  const url = new URL(requests[1].url)
  assert.equal(url.pathname, '/admin/realms/idpass/events')
  assert.equal(url.searchParams.get('user'), 'user-1')
  assert.equal(url.searchParams.get('type'), 'LOGIN')
  assert.throws(() => new KeycloakAccountDevices({baseUrl: 'http://id.example', realm: 'idpass'}), /Geçersiz kimlik sağlayıcı adresi/)
})

test('ID-159: keep the verified login and read Keycloak session-level device fields', async () => {
  const input = {token: 'original'}
  const devices = devicesProvider({original: [{id: null, browser: null, os: 'Linux', current: null,
    sessions: [{id: 'private-id', browser: 'Firefox', current: true}]}]})
  const center = new SecurityCenter({verifyAccessToken: verifier({original: 'alice'}), devices,
    alerts: alertsProvider([]), audience: AUDIENCE})
  const result = center.load(input)
  input.token = 'changed'
  const view = await result
  assert.equal(devices.calls[0].token, 'original')
  assert.equal(view.devices[0].current, true)
  assert.equal(view.devices[0].label, 'Firefox, Linux')
  assert.ok(view.devices[0].id)
  assert.ok(!JSON.stringify(view).includes('private-id'))
})
