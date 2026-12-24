import test from 'node:test'
import assert from 'node:assert/strict'
import {signIn} from '../sdk/typescript/login.ts'

const issuer = 'https://sso.example/realms/demo'
const redirectUri = 'https://portal.example/cb'
const registration = {issuer, redirectUri, clientId: 'portal'}

function fixture() {
  const saved = new Map()
  const page = {
    location: {href: 'https://portal.example/', assign(url) { this.href = url }},
    sessionStorage: {
      getItem: key => saved.get(key) ?? null, setItem: (k, v) => saved.set(k, v), removeItem: k => saved.delete(k)
    }
  }
  const payload = {iss: issuer, aud: 'portal', typ: 'ID', sub: 'demo', nonce: 'one-time',
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 60}
  let exchanges = 0, verified = 0, cleared = 0
  class Adapter {
    constructor(settings) {
      assert.deepEqual(settings, {url: 'https://sso.example', realm: 'demo', clientId: 'portal'})
    }
    async init(options) {
      assert.equal(options.flow, 'standard')
      assert.equal(options.pkceMethod, 'S256')
      assert.equal(options.useNonce, true)
      if (!page.location.href.startsWith(redirectUri)) return false
      exchanges++
      this.idToken = 'test.payload.signature'
      return true
    }
    clearToken() { cleared++ }
    async createLoginUrl() {
      const query = new URLSearchParams({client_id: 'portal', state: 'first', nonce: 'one-time',
        code_challenge_method: 'S256', code_challenge: 'challenge', redirect_uri: redirectUri, response_type: 'code'})
      return issuer + '/protocol/openid-connect/auth?' + query
    }
  }
  const jose = {
    createLocalJWKSet() { throw Error('No network in this fixture') },
    async jwtVerify(token, key, options) {
      verified++
      assert.equal(options.issuer, issuer)
      assert.equal(options.audience, 'portal')
      assert.deepEqual(options.algorithms, ['RS256'])
      assert.equal(token, 'test.payload.signature')
      return {payload}
    }
  }
  return {page, payload, count: () => [exchanges, verified, cleared], run: () => signIn(registration, Adapter, jose, page)}
}

test('ID-202 A: verified identity is returned once without credentials', async () => {
  const {page, run, count} = fixture()
  assert.equal(await run(), null)
  assert.ok(page.location.href.startsWith(issuer + '/protocol/openid-connect/auth?'))
  page.location.href = redirectUri + '?code=code&state=first'
  assert.deepEqual(await run(), {issuer, subject: 'demo'})
  await assert.rejects(run())
  assert.deepEqual(count().slice(0, 2), [1, 1])
})

test('ID-202 B: foreign or duplicate state never starts a code exchange', async () => {
  for (const suffix of ['state=wrong', 'state=first&state=x', 'state=first&iss=wrong', 'state=first&code=b']) {
    const {page, run, count} = fixture()
    await run()
    page.location.href = redirectUri + '?code=a&' + suffix
    await assert.rejects(run())
    assert.deepEqual(count().slice(0, 2), [0, 0])
  }
})

test('ID-202: reject a mismatched identity and discard the local session', async () => {
  for (const change of [{nonce: 'wrong'}, {exp: 1}, {iss: 'other'}, {aud: 'other'}]) {
    const {page, payload, count, run} = fixture()
    await run()
    Object.assign(payload, change)
    page.location.href = redirectUri + '?code=c&state=first'
    await assert.rejects(run())
    assert.deepEqual(count(), [1, 1, 1])
  }
})
