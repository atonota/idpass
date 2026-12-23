import test from 'node:test'
import assert from 'node:assert/strict'
import {EmailLinkLogin} from '@atonota/idpass/email-link'

const app = {url: 'https://login.example.test', realm: 'trial', clientId: 'portal', redirectUri: 'https://app.example.test/return'}
const issuer = app.url + '/realms/trial'
const authorization = issuer + '/protocol/openid-connect/auth?' + new URLSearchParams({
  client_id: app.clientId, redirect_uri: app.redirectUri, response_type: 'code', response_mode: 'query',
  scope: 'openid', state: 'browser-state', nonce: 'browser-nonce', code_challenge_method: 'S256',
  code_challenge: 'c'.repeat(43),
})
function setup() {
  let time = 0
  const sent = [], exchanges = []
  // The trusted Keycloak provider owns address verification and the one-use transaction.
  const provider = {
    async begin({issuer, clientId, redirectUri, email, state, nonce, codeChallenge}) {
      assert.equal(nonce, 'browser-nonce')
      assert.equal(codeChallenge, 'c'.repeat(43))
      assert.equal(clientId, app.clientId)
      assert.equal(redirectUri, app.redirectUri)
      return {transaction: 'opaque', recipient: email, issuer, clientId, state}
    },
    async redeemOnce(request) {
      exchanges.push(request)
      const params = new URLSearchParams({code: 'one-use', state: request.state, iss: issuer})
      return app.redirectUri + '?' + params
    },
  }
  const login = new EmailLinkLogin(app, {provider, send: mail => sent.push(mail), now: () => time})
  return {login, sent, provider, exchanges, later: () => { time += 301000 }}
}

async function issue({login, sent}) {
  assert.equal(await login.request('member@example.test', 'browser-session', authorization), undefined)
  assert.equal(sent[0].to, 'member@example.test')
  const url = new URL(sent[0].url)
  assert.equal(url.origin + url.pathname, app.redirectUri)
  assert.equal(url.search, '')
  return new URLSearchParams(url.hash.slice(1)).get('idpass_link')
}

test('ID-84-A bağlantı yalnız ilk tarayıcıdaki kayıtlı uygulamaya döner', async () => {
  const area = setup()
  const key = await issue(area)
  await assert.rejects(area.login.redeem(key, 'other'))
  assert.equal(area.exchanges.length, 0)
  const target = new URL(await area.login.redeem(key, 'browser-session'))
  assert.equal(target.origin + target.pathname, app.redirectUri)
  assert.equal(target.searchParams.get('state'), 'browser-state')
  assert.equal(target.searchParams.get('iss'), issuer)
  assert.equal(target.searchParams.get('code'), 'one-use')
})

test('ID-84-B eşzamanlı kullanım tek kod alır, tekrar oturum açmaz', async () => {
  const area = setup()
  const key = await issue(area)
  const open = () => area.login.redeem(key, 'browser-session')
  const results = await Promise.allSettled([open(), open()])
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1)
  await assert.rejects(open())
  assert.equal(area.exchanges.length, 1)
})

test('Süre, hedef, yayıncı ve istek eşleşmeden kod verilmez', async () => {
  const area = setup()
  const key = await issue(area)
  area.later()
  await assert.rejects(area.login.redeem(key, 'browser-session'))
  assert.equal(area.exchanges.length, 0)
  for (const amend of [u => { u.host = 'wrong.test' }, u => { u.pathname += '/bad' },
    u => u.searchParams.set('iss', 'wrong'), u => u.searchParams.append('code', 'extra'),
    u => u.searchParams.set('state', 'wrong'), u => u.searchParams.set('access_token', 'private')]) {
    const trial = setup()
    const valid = trial.provider.redeemOnce
    trial.provider.redeemOnce = async req => {
      const url = new URL(await valid(req))
      amend(url)
      return url.href
    }
    await assert.rejects(trial.login.redeem(await issue(trial), 'browser-session'), /geçersiz/)
  }
})

test('Yanlış uygulama, yinelenen istek kimliği veya eksik PKCE ile e-posta gönderilmez', async () => {
  const {login, sent} = setup()
  for (const url of [authorization.replace('S256', 'plain'), authorization + '&state=second',
    authorization.replace('client_id=portal', 'client_id=other'), authorization.replace('login.', 'wrong.')]) {
    await assert.rejects(login.request('member@example.test', 'browser-session', url))
  }
  assert.equal(sent.length, 0)
})

test('E-posta seçeneği tarayıcıda kodu sorgu üzerinden alır, S256 korunur', async () => {
  const {fromFrappe} = await import('@atonota/idpass/frappe')
  for (const emailLink of [true, false]) {
    let options
    const client = {init: async config => { options = config; return false }}
    const auth = fromFrappe(client, {}, {returnTo: app.redirectUri, emailLink})
    await auth.start()
    assert.equal(options.responseMode, emailLink ? 'query' : undefined)
    assert.equal(options.pkceMethod, 'S256')
    assert.equal(options.flow, 'standard')
    auth.close()
  }
})
