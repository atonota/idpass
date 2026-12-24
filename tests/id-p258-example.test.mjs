// ID-P258 example: the account center shows two devices and closes only the chosen other device.
// Everything runs against an isolated Keycloak 26 stand-in. No live account, device or service is used.
// This checks the example wiring only. It is not acceptance on two physical devices.
import assert from 'node:assert/strict'
import test from 'node:test'
import {createDeviceCenter} from '../examples/devices/page.mjs'

const ORIGIN = 'https://id.p258-ornek.example'
const REALM = 'p258-ornek'
const ISSUER = `${ORIGIN}/realms/${REALM}`
const ACCOUNT_CLIENT = 'idpass-account'
const SERVICE_TOKEN = 'service-events-token'
const SUBJECT = 'deneme-kullanici'
const OTHER_SUBJECT = 'baska-kullanici'

const COMPUTER = {
  id: 'cihaz-bilgisayar', os: 'Windows', browser: 'Chrome/131.0', mobile: false,
  userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
}
const PHONE = {
  id: 'cihaz-telefon', os: 'iOS', browser: 'Mobile Safari/18.1', mobile: true,
  userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
}

const jwt = claims => ['e30', Buffer.from(JSON.stringify(claims)).toString('base64url'), 'imza'].join('.')
const claimsOf = token => {
  try { return JSON.parse(Buffer.from(String(token).split('.')[1], 'base64url').toString('utf8')) } catch { return null }
}

// Small Keycloak 26 stand-in: token refresh, userinfo, Account API devices and session delete, admin LOGIN events.
class IsolatedKeycloak {
  now = Date.UTC(2026, 11, 24, 9, 0, 0)
  #seq = 0
  #sessions = new Map()
  #events = []

  signIn(subject, device) {
    const sid = `oturum-${++this.#seq}`
    this.#sessions.set(sid, {sid, subject, device, last: Math.floor(this.now / 1000)})
    this.#events.push({type: 'LOGIN', userId: subject, sessionId: sid, time: this.now, details: {user_agent: device.userAgent}})
    this.now += 60_000
    return {sid, ...this.#tokens(sid)}
  }

  #tokens(sid) {
    const {subject} = this.#sessions.get(sid)
    const exp = Math.floor(this.now / 1000) + 300
    const base = {iss: ISSUER, sub: subject, sid, exp}
    return {
      accessToken: jwt({...base, aud: ACCOUNT_CLIENT, azp: ACCOUNT_CLIENT, jti: `t-${++this.#seq}`}),
      refreshToken: jwt({...base, typ: 'Refresh', azp: ACCOUNT_CLIENT, jti: `r-${++this.#seq}`}),
    }
  }

  alive(sid) { return this.#sessions.has(sid) }

  #caller(token) {
    const claims = claimsOf(token)
    if (!claims || claims.iss !== ISSUER || claims.typ === 'Refresh' || claims.exp * 1000 <= this.now) return null
    const session = this.#sessions.get(claims.sid)
    return session && session.subject === claims.sub ? {claims, session} : null
  }

  verifyAccessToken = async token => {
    const caller = this.#caller(token)
    if (!caller) throw new Error('Oturum kapalı')
    return caller.claims
  }

  fetch = async (input, init = {}) => {
    const url = new URL(String(input))
    const method = (init.method ?? 'GET').toUpperCase()
    const header = init.headers?.Authorization ?? init.headers?.authorization ?? ''
    const token = header.startsWith('Bearer ') ? header.slice(7) : ''
    const path = url.pathname
    if (method === 'POST' && path === `/realms/${REALM}/protocol/openid-connect/token`) {
      const claims = claimsOf(new URLSearchParams(String(init.body)).get('refresh_token'))
      if (!claims || claims.typ !== 'Refresh' || !this.#sessions.has(claims.sid)) {
        return Response.json({error: 'invalid_grant', error_description: 'Session not active'}, {status: 400})
      }
      const issued = this.#tokens(claims.sid)
      return Response.json({access_token: issued.accessToken, refresh_token: issued.refreshToken, token_type: 'Bearer'})
    }
    if (method === 'GET' && path === `/realms/${REALM}/protocol/openid-connect/userinfo`) {
      const caller = this.#caller(token)
      return caller ? Response.json({sub: caller.session.subject}) : new Response(null, {status: 401})
    }
    if (method === 'GET' && path === `/admin/realms/${REALM}/events`) {
      if (token !== SERVICE_TOKEN) return new Response(null, {status: 403})
      const user = url.searchParams.get('user')
      return Response.json(this.#events.filter(event => !user || event.userId === user).toReversed())
    }
    const caller = this.#caller(token)
    if (path === `/realms/${REALM}/account/sessions/devices` && method === 'GET') {
      if (!caller) return new Response(null, {status: 401})
      const devices = new Map()
      for (const session of this.#sessions.values()) {
        if (session.subject !== caller.session.subject) continue
        const {device} = session
        const row = devices.get(device.id) ?? {
          id: device.id, os: device.os, browser: device.browser, mobile: device.mobile, current: false, lastAccess: 0, sessions: [],
        }
        const current = session.sid === caller.session.sid
        row.sessions.push({id: session.sid, current, lastAccess: session.last})
        row.current ||= current
        row.lastAccess = Math.max(row.lastAccess, session.last)
        devices.set(device.id, row)
      }
      const rows = [...devices.values()]
      if (this.unstableOrder) {
        const [current, ...others] = rows
        for (const row of others) delete row.id
        return Response.json([current, ...this.unstableOrder(others)])
      }
      return Response.json(rows)
    }
    const remove = path.match(new RegExp(`^/realms/${REALM}/account/sessions/([^/]+)$`))
    if (remove && method === 'DELETE') {
      if (!caller) return new Response(null, {status: 401})
      const target = this.#sessions.get(decodeURIComponent(remove[1]))
      if (!target || target.subject !== caller.session.subject) return new Response(null, {status: 404})
      this.#sessions.delete(target.sid)
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 404})
  }
}

function setup() {
  const keycloak = new IsolatedKeycloak()
  const computer = keycloak.signIn(SUBJECT, COMPUTER)
  const phone = keycloak.signIn(SUBJECT, PHONE)
  const stranger = keycloak.signIn(OTHER_SUBJECT, PHONE)
  const handle = createDeviceCenter({
    baseUrl: ORIGIN, realm: REALM, audience: ACCOUNT_CLIENT, timeZone: 'UTC',
    verifyAccessToken: keycloak.verifyAccessToken,
    serviceToken: async () => SERVICE_TOKEN,
    fetch: keycloak.fetch,
  })
  const open = (token, init = {}) => handle(new Request('http://127.0.0.1:5174/devices', {
    ...init, headers: {...(token ? {authorization: 'Bearer ' + token} : {}), ...init.headers},
  }))
  const close = (token, deviceId) => handle(new Request('http://127.0.0.1:5174/devices/close', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + token, 'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({deviceId}),
  }))
  const refresh = async session => (await keycloak.fetch(`${ISSUER}/protocol/openid-connect/token`, {
    method: 'POST',
    body: new URLSearchParams({grant_type: 'refresh_token', client_id: ACCOUNT_CLIENT, refresh_token: session.refreshToken}).toString(),
  })).status
  return {keycloak, computer, phone, stranger, open, close, refresh}
}

const rows = html => [...html.matchAll(/<li class="device"[^>]*>([\s\S]*?)<\/li>/g)].map(match => match[1])

test('ID-P258 kalıcı kimliği olmayan iki telefonun sırası değişince ikisi de açık kalır', async () => {
  const {keycloak, computer, phone, open, close} = setup()
  const other = keycloak.signIn(SUBJECT, {...PHONE, id: 'ikinci-telefon', browser: 'Firefox'})
  keycloak.unstableOrder = devices => devices
  const original = await (await open(computer.accessToken)).text()
  assert.equal(rows(original).length, 3)
  keycloak.unstableOrder = devices => devices.reverse()
  const response = await close(computer.accessToken, 'device-2')
  assert.equal(response.status, 404)
  assert.ok(keycloak.alive(phone.sid))
  assert.ok(keycloak.alive(other.sid))
  assert.doesNotMatch(original, /name="deviceId"/)
})

test('ID-P258 örnek ekranı iki cihazı gösterir ve yalnız seçilen telefonu kapatır', async () => {
  const {keycloak, computer, phone, open, close, refresh} = setup()

  const before = await open(computer.accessToken)
  assert.equal(before.status, 200)
  assert.equal(before.headers.get('cache-control'), 'no-store')
  const page = await before.text()
  const devices = rows(page)
  assert.equal(devices.length, 2)
  const computerRow = devices.find(row => row.includes('Chrome/131.0, Windows'))
  const phoneRow = devices.find(row => row.includes('Mobile Safari/18.1, iOS'))
  assert.match(computerRow, /Bu cihaz/)
  assert.doesNotMatch(computerRow, /<button/)
  assert.match(phoneRow, /<button[^>]*name="deviceId"[^>]*value="cihaz-telefon"/)
  assert.match(page, /Chrome, Windows/)
  assert.match(page, /Safari, iPhone/)

  const after = await close(computer.accessToken, PHONE.id)
  assert.equal(after.status, 200)
  const closed = await after.text()
  assert.match(closed, /role="status"[^>]*>[^<]*Mobile Safari\/18\.1, iOS[^<]*kapatıldı/)
  const left = rows(closed)
  assert.equal(left.length, 1)
  assert.match(left[0], /Chrome\/131\.0, Windows/)

  assert.equal(keycloak.alive(computer.sid), true)
  assert.equal(keycloak.alive(phone.sid), false)
  assert.equal(await refresh(computer), 200)
  assert.equal((await open(computer.accessToken)).status, 200)

  // The sign-in history still shows both sign-ins of this account and no other account's sign-in.
  const history = [...closed.matchAll(/<li class="sign-in">([\s\S]*?)<\/li>/g)].map(match => match[1])
  assert.equal(history.length, 2)
  assert.match(history[0], /24 Aralık 2026 Perşembe 09:01.*Safari, iPhone/)
  assert.match(history[1], /24 Aralık 2026 Perşembe 09:00.*Chrome, Windows/)
  for (const secret of [computer.sid, phone.sid, computer.accessToken, SERVICE_TOKEN]) assert.equal(closed.includes(secret), false)
})

test('ID-P258 örneğinde kapatılan telefon yeni oturum bilgisi alamaz ve hatalı istek reddedilir', async () => {
  const {keycloak, computer, phone, stranger, open, close, refresh} = setup()
  assert.equal((await close(computer.accessToken, PHONE.id)).status, 200)

  assert.equal(await refresh(phone), 400)
  assert.equal((await open(phone.accessToken)).status, 401)
  assert.equal((await close(phone.accessToken, COMPUTER.id)).status, 401)
  assert.equal(keycloak.alive(computer.sid), true)

  // The device in use is closed with sign-out, not from this list.
  const current = await close(computer.accessToken, COMPUTER.id)
  assert.equal(current.status, 409)
  assert.match(await current.text(), /Kullandığınız cihaz için çıkış yapın/)
  assert.equal(keycloak.alive(computer.sid), true)

  // A closed device and another account's device are not found. The other account stays signed in.
  assert.equal((await close(computer.accessToken, PHONE.id)).status, 404)
  assert.equal(keycloak.alive(stranger.sid), true)
  assert.equal((await close(computer.accessToken, '<b>x</b>')).status, 404)
  assert.equal((await close(computer.accessToken, '')).status, 400)

  assert.equal((await open('')).status, 401)
  assert.equal((await open('bozuk')).status, 401)
  assert.equal((await open(computer.accessToken, {method: 'PUT'})).status, 405)
  const still = await open(computer.accessToken)
  assert.equal(still.status, 200)
  assert.equal(rows(await still.text()).length, 1)
})
