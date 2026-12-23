import test from 'node:test'
import assert from 'node:assert/strict'
import {LogoutRelay, MemoryLogoutStore} from '@atonota/idpass/logout'

const issuer = 'http://localhost:8080/realms/idpass-local'
const event = 'http://schemas.openid.net/event/backchannel-logout'

// Stands in for the provider library. It accepts only tokens it signed.
function provider() {
  const signed = new Map()
  return {
    sign(claims) {
      const token = 'logout-private-' + signed.size
      signed.set(token, claims)
      return token
    },
    async verify(token, options) {
      const claims = signed.get(token)
      if (!claims) throw new Error('signature-private')
      const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
      if (claims.iss !== options.issuer) throw new Error('issuer-private')
      if (!audience.some(aud => options.audience.includes(aud))) throw new Error('audience-private')
      return {payload: claims}
    },
  }
}

// A connected application with its own session store. It can be down for a while.
function application(sessionId) {
  const app = {sessions: new Set([sessionId]), received: [], down: false}
  app.listener = (ended, notice) => {
    app.received.push({ended, notice})
    if (app.down) throw new Error('app-down-private')
    app.sessions.delete(ended.session)
  }
  app.access = session => app.sessions.has(session)
  return app
}

// The admin check stands in for a verified admin token with the resend role.
const authorize = request => request?.credential === 'admin-resend'

// One notice reaches two applications: the portal answers, the shop is down.
async function oneConfirmedOnePending() {
  const keys = provider()
  const store = new MemoryLogoutStore()
  const relay = new LogoutRelay({issuer, verify: (token, options) => keys.verify(token, options), store, authorize})
  const portal = application('sid-26'), shop = application('sid-26')
  relay.register('portal', portal.listener)
  relay.register('shop', shop.listener)
  shop.down = true
  const token = keys.sign({
    iss: issuer, aud: ['portal', 'shop'], sub: 'user-26', sid: 'sid-26', jti: 'notice-26',
    iat: Math.floor(Date.now() / 1000), events: {[event]: {}},
  })
  await assert.rejects(relay.receive(token), {message: 'Çıkış bildirimi iletilemedi'})
  const records = (await store.list()).map(({id, clientId, status}) => ({id, clientId, status}))
    .sort((a, b) => a.clientId.localeCompare(b.clientId))
  assert.deepEqual(records, [
    {id: 'notice-26', clientId: 'portal', status: 'confirmed'},
    {id: 'notice-26', clientId: 'shop', status: 'pending'},
  ])
  return {keys, store, relay, portal, shop, token}
}

test('id-26.test.mjs#bir: bekleyen hedef aynı işlem numarasıyla yeniden alır ve bekleme biter', async () => {
  const {store, relay, shop} = await oneConfirmedOnePending()
  assert.equal(shop.access('sid-26'), true)
  assert.deepEqual((await relay.pendingResends()).map(item => item.clientId), ['shop'])

  // A request without the admin credential changes nothing.
  for (const request of [{id: 'notice-26'}, {id: 'notice-26', credential: 'user'}, undefined]) {
    await assert.rejects(relay.resend(request), {message: 'Yeniden gönderme yetkisi yok'})
  }
  assert.equal(shop.received.length, 1)

  shop.down = false
  const result = await relay.resend({id: 'notice-26', credential: 'admin-resend'})
  assert.deepEqual(result, {id: 'notice-26', sent: ['shop'], pending: []})

  assert.equal(shop.received.length, 2)
  const [first, second] = shop.received
  assert.equal(second.notice.id, 'notice-26')
  assert.equal(second.notice.id, first.notice.id)
  assert.deepEqual(second.ended, {type: 'session-ended', issuer, subject: 'user-26', session: 'sid-26'})
  assert.equal(JSON.stringify(shop.received).includes('private'), false)

  // The old session cannot reach the shop any more and nothing waits.
  assert.equal(shop.access('sid-26'), false)
  assert.deepEqual(await relay.pendingResends(), [])
  assert.equal((await store.list()).every(record => record.status === 'confirmed'), true)
  assert.equal(JSON.stringify(await store.list()).includes('private'), false)

  // Nothing is left to resend.
  await assert.rejects(relay.resend({id: 'notice-26', credential: 'admin-resend'}),
    {message: 'Bekleyen çıkış bildirimi yok'})
})

test('id-26.test.mjs#iki: başarılı hedef yeniden gönderimde tekrar bildirim almaz', async () => {
  const {relay, portal, shop, token} = await oneConfirmedOnePending()
  assert.equal(portal.received.length, 1)
  assert.equal(portal.access('sid-26'), false)

  // The shop is still down: it stays pending and the portal is not touched.
  await assert.rejects(relay.resend({id: 'notice-26', credential: 'admin-resend'}),
    {message: 'Çıkış bildirimi iletilemedi'})
  assert.equal(portal.received.length, 1)
  assert.deepEqual((await relay.pendingResends()).map(item => item.clientId), ['shop'])

  // Asking for the portal by name sends nothing.
  await assert.rejects(relay.resend({id: 'notice-26', clientId: 'portal', credential: 'admin-resend'}),
    {message: 'Bekleyen çıkış bildirimi yok'})

  shop.down = false
  assert.deepEqual(await relay.resend({id: 'notice-26', clientId: 'shop', credential: 'admin-resend'}),
    {id: 'notice-26', sent: ['shop'], pending: []})
  // Keycloak repeats the same notice later. No application gets it again.
  assert.equal(await relay.receive(token), true)

  assert.equal(portal.received.length, 1)
  assert.equal(shop.received.length, 3)
  assert.equal(shop.access('sid-26'), false)
})

test('Yanıt gecikince yeniden gönderim ikinci bir çıkış başlatmaz', async () => {
  const keys = provider()
  const relay = new LogoutRelay({issuer, verify: keys.verify, authorize, answerTimeout: 10})
  const answer = Promise.withResolvers()
  let calls = 0
  relay.register('shop', () => { calls++; return answer.promise })
  const token = keys.sign({
    iss: issuer, aud: 'shop', sub: 'user-26', sid: 'sid-26', jti: 'notice-26',
    iat: Math.floor(Date.now() / 1000), events: {[event]: {}},
  })
  const timeout = setTimeout(answer.resolve, 2000)
  try {
    await assert.rejects(relay.receive(token), /yanıt bekleniyor/)
    await assert.rejects(relay.resend({id: 'notice-26', credential: 'admin-resend'}), /bildirimi yok/)
    assert.equal(relay.pending().length, 1)
    assert.deepEqual(await relay.pendingResends(), [])
    answer.resolve()
    assert.equal(await relay.receive(token), true)
    assert.deepEqual(await relay.pendingResends(), [])
    assert.equal(calls, 1)
  } finally {
    clearTimeout(timeout)
    answer.resolve()
  }
})

test('Ortak depoda aynı bildirim numarası başka bir alana ait olabilir', async () => {
  const {store} = await oneConfirmedOnePending()
  const other = issuer + '-other'
  const keys = provider()
  const relay = new LogoutRelay({issuer: other, verify: keys.verify, store, authorize})
  const shop = application('other')
  relay.register('shop', shop.listener)
  assert.deepEqual(await relay.pendingResends(), [])
  await assert.rejects(relay.resend({id: 'notice-26', credential: 'admin-resend'}), /bildirimi yok/)
  const token = keys.sign({
    iss: other, aud: 'shop', sub: 'other', sid: 'other', jti: 'notice-26',
    iat: Math.floor(Date.now() / 1000), events: {[event]: {}},
  })
  await relay.receive(token)
  assert.equal(shop.received.length, 1)
  assert.equal(store.get(issuer, 'notice-26', 'shop').status, 'pending')
})

test('Yetki kontrolü sırasında hedef değiştirilemez', async () => {
  const {relay} = await oneConfirmedOnePending()
  const request = {id: 'notice-26', clientId: 'portal', credential: 'admin-resend'}
  const attempt = relay.resend(request)
  request.clientId = 'shop'
  await assert.rejects(attempt, /bildirimi yok/)
})
