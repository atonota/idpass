// ID-P330 IP-S07: a pending logout notice reaches the trial client after it comes back.
// Two trial clients share a Keycloak session. One client is unreachable for a while.
// The provider library is a small test signer. No live Keycloak or real account is used.
import test from 'node:test'
import assert from 'node:assert/strict'
import {LogoutRelay, MemoryLogoutStore} from '@atonota/idpass/logout'

const issuer = 'http://localhost:8080/realms/idpass-local'
const event = 'http://schemas.openid.net/event/backchannel-logout'
const authorize = request => request?.credential === 'admin-resend'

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
      if (!claims || claims.iss !== options.issuer) throw new Error('signature-private')
      const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
      if (!audience.some(aud => options.audience.includes(aud))) throw new Error('audience-private')
      return {payload: claims}
    },
  }
}

// A trial application with its own sessions. It records each notice it gets.
function application(...sessions) {
  const app = {sessions: new Set(sessions), received: []}
  app.listener = (ended, notice) => {
    app.received.push({ended, notice})
    app.sessions.delete(ended.session)
  }
  return app
}

async function unreachablePortal() {
  const keys = provider()
  const store = new MemoryLogoutStore()
  const relay = new LogoutRelay({issuer, verify: keys.verify, store, authorize})
  const local = application('sid-p330', 'sid-other')
  const portal = application('sid-p330', 'sid-other')
  relay.register('idpass-local', local.listener)
  const leave = relay.register('idpass-portal', portal.listener)
  // The portal goes away before Keycloak sends the notice.
  leave()
  const token = keys.sign({
    iss: issuer, aud: ['idpass-local', 'idpass-portal'], sub: 'trial-user-p330', sid: 'sid-p330',
    jti: 'notice-p330', iat: Math.floor(Date.now() / 1000), events: {[event]: {}},
  })
  await assert.rejects(relay.receive(token), {message: 'Çıkış bildirimi iletilemedi'})
  return {keys, store, relay, local, portal, token}
}

const queue = async store => (await store.list())
  .map(({id, clientId, status}) => ({id, clientId, status}))
  .sort((a, b) => a.clientId.localeCompare(b.clientId))

test('id-p330.test.mjs#bir: geri gelen istemci bekleyen bildirimi alır', async () => {
  const {store, relay, portal} = await unreachablePortal()
  assert.equal(portal.received.length, 0)
  assert.deepEqual(await queue(store), [
    {id: 'notice-p330', clientId: 'idpass-local', status: 'confirmed'},
    {id: 'notice-p330', clientId: 'idpass-portal', status: 'pending'},
  ])
  assert.deepEqual((await relay.pendingResends()).map(item => item.clientId), ['idpass-portal'])

  // The portal comes back and the admin resends the waiting notice.
  relay.register('idpass-portal', portal.listener)
  assert.deepEqual(await relay.resend({id: 'notice-p330', credential: 'admin-resend'}),
    {id: 'notice-p330', sent: ['idpass-portal'], pending: []})

  assert.equal(portal.received.length, 1)
  assert.deepEqual(portal.received[0].ended,
    {type: 'session-ended', issuer, subject: 'trial-user-p330', session: 'sid-p330'})
  assert.equal(portal.received[0].notice.id, 'notice-p330')
  assert.equal(portal.sessions.has('sid-p330'), false)
  assert.deepEqual((await queue(store)).map(item => item.status), ['confirmed', 'confirmed'])
  assert.deepEqual(await relay.pendingResends(), [])
  assert.equal(JSON.stringify(await store.list()).includes('private'), false)
})

test('id-p330.test.mjs#iki: geri gelen istemci başka istemcinin oturumunu kapatmaz', async () => {
  const {store, relay, local, portal, token} = await unreachablePortal()
  assert.equal(local.received.length, 1)

  // A running client cannot be registered twice. A never-known client gets no queue record.
  assert.throws(() => relay.register('idpass-local', () => {}), /zaten kayıtlı/)
  assert.equal((await store.list()).some(item => item.clientId === 'idpass-stranger'), false)

  relay.register('idpass-portal', portal.listener)
  await relay.resend({id: 'notice-p330', clientId: 'idpass-portal', credential: 'admin-resend'})
  // Keycloak repeats the notice. Nobody gets it again.
  assert.equal(await relay.receive(token), true)

  assert.equal(local.received.length, 1)
  assert.equal(portal.received.length, 1)
  // Only the ended session is closed. The other session stays open in both clients.
  assert.equal(local.sessions.has('sid-other'), true)
  assert.equal(portal.sessions.has('sid-other'), true)
  assert.equal(portal.received.every(item => item.ended.session === 'sid-p330'), true)
})
