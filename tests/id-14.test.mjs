import test from 'node:test'
import assert from 'node:assert/strict'
import {LogoutRelay} from '@atonota/idpass/logout'

const issuer = 'http://localhost:8080/realms/idpass-local'
const event = 'http://schemas.openid.net/event/backchannel-logout'

// Stands in for the provider library (for example jose jwtVerify with the realm keys).
// It accepts only tokens it signed and enforces the issuer and audience it is given.
function provider() {
  const signed = new Map()
  const checks = []
  return {
    checks,
    sign(claims) {
      const token = 'logout-private-' + signed.size
      signed.set(token, claims)
      return token
    },
    async verify(token, options) {
      checks.push(options)
      const claims = signed.get(token)
      if (!claims) throw new Error('signature-private')
      const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
      if (claims.iss !== options.issuer) throw new Error('issuer-private')
      if (!audience.some(aud => options.audience.includes(aud))) throw new Error('audience-private')
      return {payload: claims}
    },
  }
}

function logoutClaims(aud, overrides = {}) {
  return {
    iss: issuer, aud, sub: 'user-14', sid: 'session-' + aud, jti: 'jti-' + aud,
    iat: Math.floor(Date.now() / 1000), events: {[event]: {}}, ...overrides,
  }
}

// Two trial sessions: the portal and the shop share one Keycloak realm.
function twoSessions() {
  const keys = provider()
  const relay = new LogoutRelay({issuer, verify: (token, options) => keys.verify(token, options)})
  const portal = [], shop = []
  relay.register('portal', ended => portal.push(ended))
  relay.register('shop', ended => shop.push(ended))
  return {keys, relay, portal, shop}
}

test('id-14.test.mjs#bir: doğru istemci tek oturum bitiş olayı alır', async () => {
  const {keys, relay, portal, shop} = twoSessions()
  const token = keys.sign(logoutClaims('portal'))

  assert.equal(await relay.receive(token), true)
  // Keycloak may deliver the same notice again. The client still sees one end.
  assert.equal(await relay.receive(token), true)

  assert.deepEqual(portal, [{type: 'session-ended', issuer, subject: 'user-14', session: 'session-portal'}])
  assert.deepEqual(shop, [])
  assert.deepEqual(keys.checks[0], {issuer, audience: ['portal', 'shop'], maxTokenAge: 120})
  assert.equal(Object.isFrozen(portal[0]), true)
  assert.equal(JSON.stringify(portal).includes('private'), false)
})

test('id-14.test.mjs#iki: yabancı hedef için olay üretilmez', async () => {
  const {keys, relay, portal, shop} = twoSessions()
  const foreign = keys.sign(logoutClaims('other-app'))
  const unsigned = 'forged-private'
  const otherRealm = keys.sign(logoutClaims('portal', {iss: 'http://localhost:8080/realms/other'}))
  const notLogout = keys.sign(logoutClaims('portal', {events: {}}))
  const withNonce = keys.sign(logoutClaims('portal', {nonce: 'n'}))

  for (const token of [foreign, unsigned, otherRealm, notLogout, withNonce, '', undefined]) {
    await assert.rejects(relay.receive(token), error => {
      assert.equal(error.message, 'Geçersiz çıkış bildirimi')
      assert.equal(String(error.stack).includes('private'), false)
      return true
    })
  }
  assert.deepEqual(portal, [])
  assert.deepEqual(shop, [])
})
