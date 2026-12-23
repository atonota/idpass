// ID-25: the logout relay shows which applications have not answered a logout notice.
// Two sample receivers from keycloak.json share one Keycloak session. One answers. One stays silent.
// The provider library is represented by a small signer. No live Keycloak is contacted.
import test from 'node:test'
import assert from 'node:assert/strict'
import {LogoutRelay} from '@atonota/idpass/logout'

const issuer = 'http://localhost:8080/realms/idpass-local'
const event = 'http://schemas.openid.net/event/backchannel-logout'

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
      return {payload: claims}
    },
  }
}

function trial() {
  const keys = provider()
  const relay = new LogoutRelay({issuer, verify: (token, options) => keys.verify(token, options), answerTimeout: 20})
  const local = []
  let answerPortal
  relay.register('idpass-local', ended => { local.push(ended) })
  // The portal receives the notice but does not answer.
  relay.register('idpass-portal', () => new Promise(resolve => { answerPortal = resolve }))
  const token = keys.sign({
    iss: issuer, aud: ['idpass-local', 'idpass-portal'], sub: 'user-25', sid: 'session-25', jti: 'jti-25',
    iat: Math.floor(Date.now() / 1000), events: {[event]: {}},
  })
  return {relay, token, local, answer: () => answerPortal()}
}

test('id-25.test.mjs#bir: yalnız yanıt vermeyen uygulama beklemede görünür', async () => {
  const {relay, token, local} = trial()

  await assert.rejects(relay.receive(token), error => {
    assert.equal(error.message, 'Çıkış bildirimine yanıt bekleniyor')
    assert.equal(String(error.stack).includes('private'), false)
    return true
  })
  assert.equal(local.length, 1)

  assert.deepEqual(relay.pending(), [
    {clientId: 'idpass-portal', subject: 'user-25', session: 'session-25', status: 'pending'},
  ])
  assert.deepEqual(relay.deliveries().map(item => [item.clientId, item.status]), [
    ['idpass-local', 'completed'],
    ['idpass-portal', 'pending'],
  ])
  assert.equal(Object.isFrozen(relay.pending()[0]), true)
  assert.equal(JSON.stringify(relay.deliveries()).includes('private'), false)
})

test('id-25.test.mjs#iki: yanıtsız bildirim tamamlananlar arasında görünmez', async () => {
  const {relay, token, local, answer} = trial()

  await assert.rejects(relay.receive(token), /yanıt bekleniyor/)
  const completed = relay.completed()
  assert.deepEqual(completed, [
    {clientId: 'idpass-local', subject: 'user-25', session: 'session-25', status: 'completed'},
  ])
  assert.equal(completed.some(item => item.clientId === 'idpass-portal'), false)

  // Keycloak sends the same notice again. The answered app is not told twice. The silent one is still waited for.
  await assert.rejects(relay.receive(token), /yanıt bekleniyor/)
  assert.equal(local.length, 1)
  assert.equal(relay.completed().some(item => item.clientId === 'idpass-portal'), false)

  // The portal answers late. Only now does it count as completed.
  answer()
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(relay.pending(), [])
  assert.deepEqual(relay.completed().map(item => item.clientId), ['idpass-local', 'idpass-portal'])
  assert.equal(await relay.receive(token), true)
})
