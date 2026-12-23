import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'

const issuer = 'http://localhost:8080/realms/idpass-local'

// Stands in for keycloak-js 26: the library sets these fields after a code exchange.
function keycloak(audience) {
  const exp = Math.floor(Date.now() / 1000) + 300
  const provider = {
    authServerUrl: 'http://localhost:8080/', realm: 'idpass-local', clientId: 'idpass-local',
    cleared: 0,
    init: async () => false,
    login: async () => {
      provider.authenticated = true
      provider.token = 'access-secret'
      provider.tokenParsed = {iss: issuer, sub: 'user-42', azp: audience, exp, email_verified: true, preferred_username: 'deneme'}
      provider.idTokenParsed = {iss: issuer, sub: 'user-42', aud: audience, exp, email: 'deneme@example.test'}
    },
    clearToken() {
      provider.cleared++
      provider.authenticated = false
      provider.token = provider.tokenParsed = provider.idTokenParsed = undefined
    },
  }
  return provider
}

test('ID-03-A deneme hesabı doğrulanır, görünüm yalnız durumu alır', async () => {
  const provider = keycloak('idpass-local')
  const app = new Idpass(provider, {returnTo: 'http://localhost:5173/'})
  const seen = []
  app.subscribe(state => seen.push(state))
  await app.login()
  assert.deepEqual(app.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(app.identity, {issuer, subject: 'user-42'})
  for (const state of seen) assert.deepEqual(Object.keys(state), ['status', 'authenticated'])
  assert.equal(JSON.stringify(seen).includes('secret') || JSON.stringify(seen).includes('user-42'), false)
  assert.equal(provider.cleared, 0)
  app.close()
  assert.equal(app.identity, null)
})

test('ID-03-B başka uygulama için verilen yanıt oturum açmaz', async () => {
  const provider = keycloak('other-app')
  const app = new Idpass(provider, {returnTo: 'http://localhost:5173/'})
  await app.login()
  assert.deepEqual(app.state, {status: 'rejected', authenticated: false})
  assert.equal(app.identity, null)
  assert.equal(provider.cleared, 1)
  assert.equal(provider.token, undefined)
})

for (const [label, change] of [
  ['başka sağlayıcı', p => { p.tokenParsed.iss = p.idTokenParsed.iss = 'https://evil.test/realms/idpass-local' }],
  ['süresi geçmiş yanıt', p => { p.tokenParsed.exp = 1 }],
  ['kimlik belirteci başka kişiye ait', p => { p.idTokenParsed.sub = 'user-7' }],
  ['birden fazla hedef ve farklı istemci', p => { p.idTokenParsed.aud = ['idpass-local','other']; p.idTokenParsed.azp = 'other' }],
  ['boş kimlik yanıtı', p => { p.idTokenParsed = null }],
  ['doğrulama bilgisi yok', p => { delete p.tokenParsed.email_verified }],
  ['kullanıcı numarası yok', p => { delete p.tokenParsed.sub }],
]) {
  test('Doğrulanmayan yanıt reddedilir: ' + label, async () => {
    const provider = keycloak('idpass-local')
    const login = provider.login
    provider.login = async () => { await login(); change(provider) }
    const app = new Idpass(provider, {returnTo: 'http://localhost:5173/'})
    await app.login()
    assert.equal(app.state.authenticated, false)
    assert.equal(app.identity, null)
  })
}

test('Yönlendirmeden dönüşte başlatma da aynı doğrulamayı yapar', async () => {
  const good = keycloak('idpass-local'), bad = keycloak('other-app')
  for (const p of [good, bad]) p.init = async () => { await p.login(); return true }
  const a = new Idpass(good, {returnTo: 'http://localhost:5173/'})
  const b = new Idpass(bad, {returnTo: 'http://localhost:5173/'})
  assert.equal((await a.start()).status, 'authenticated')
  assert.equal((await b.start()).status, 'rejected')
  
})
