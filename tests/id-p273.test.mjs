import test from 'node:test'
import assert from 'node:assert/strict'
import {LoginHelp, customerSignInLink} from '@atonota/idpass/login-help'

// Isolated trial values. No request leaves the test: the provider document comes from a stand-in fetch.
const ISSUER = 'https://kimlik.idpass-deneme.com.tr/realms/musteri'
const CENTER = 'https://hesap.idpass-deneme.com.tr/'
const HELP = new LoginHelp({general: 'https://destek.idpass-deneme.com.tr/giris'})

function provider(document = {issuer: ISSUER}, status = 200) {
  const calls = []
  const fetch = async (url, init) => { calls.push({url, init}); return Response.json(document, {status}) }
  return {calls, fetch}
}

const settings = (extra = {}) => ({provider: 'Atonota Kimlik', issuer: ISSUER, accountCenter: CENTER, help: HELP, ...extra})

test('ID-P273-A müşteri alanındaki giriş bağlantısı sağlayıcı adını gösterir ve hesap merkezine gider', async () => {
  const {calls, fetch} = provider()
  const link = await customerSignInLink(settings(), {fetch})
  assert.deepEqual(link, {
    provider: 'Atonota Kimlik',
    issuer: ISSUER,
    href: CENTER,
    help: [{kind: 'general', label: 'Genel destek', url: 'https://destek.idpass-deneme.com.tr/giris'}],
  })
  assert.ok(Object.isFrozen(link) && Object.isFrozen(link.help))
  // The provider document is read from the pinned issuer only, without cookies or redirects.
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, ISSUER + '/.well-known/openid-configuration')
  assert.equal(calls[0].init.redirect, 'error')
  assert.equal(calls[0].init.credentials, 'omit')

  // Without its own account center the link goes to the provider's account screen.
  const plain = await customerSignInLink(settings({accountCenter: undefined}), {fetch})
  assert.equal(plain.href, ISSUER + '/account')
})

test('ID-P273-B bağlantı localhost, örnek alan adı veya doğrulanmamış sağlayıcıya gitmez', async () => {
  const {calls, fetch} = provider()
  const fake = [
    'http://localhost:8080/realms/musteri', 'https://localhost/realms/musteri', 'https://127.0.0.1/realms/musteri',
    'https://[::1]/realms/musteri', 'https://id.localhost/realms/musteri', 'https://idpass.local/realms/musteri',
    'https://id.example/realms/musteri', 'https://login.example.org/realms/musteri', 'https://id.example.com/realms/musteri',
    'https://example.net/realms/musteri', 'https://id.test/realms/musteri', 'https://id.invalid/realms/musteri',
    'https://kimlik/realms/musteri', 'https://10.0.0.5/realms/musteri',
  ]
  for (const issuer of fake) {
    await assert.rejects(customerSignInLink(settings({issuer}), {fetch}), /Gerçek hizmet adresi gerekli/, issuer)
  }
  for (const accountCenter of ['http://localhost:5175/', 'https://account.idpass.example/', 'https://hesap.example.com/', 'https://hesap.local/']) {
    await assert.rejects(customerSignInLink(settings({accountCenter}), {fetch}), /Gerçek hizmet adresi gerekli/, accountCenter)
  }
  // The packaged default help address is a placeholder. It is not shown in the customer area.
  await assert.rejects(customerSignInLink(settings({help: LoginHelp.DEFAULT}), {fetch}), /Gerçek hizmet adresi gerekli/)
  await assert.rejects(customerSignInLink(settings({help: undefined}), {fetch}), /Yardım bağlantısı gerekli/)
  for (const name of ['', '   ', 'A'.repeat(101), '<b>x</b>', 'a\u0000b', 42]) {
    await assert.rejects(customerSignInLink(settings({provider: name}), {fetch}), /Geçersiz sağlayıcı adı/)
  }
  // None of the refused settings reached the network.
  assert.equal(calls.length, 0)

  // A provider document for another issuer or a failed answer gives no link.
  for (const answer of [provider({issuer: 'https://kimlik.idpass-deneme.com.tr/realms/baska'}), provider({}), provider({issuer: ISSUER}, 404)]) {
    await assert.rejects(customerSignInLink(settings(), {fetch: answer.fetch}), /Sağlayıcı doğrulanamadı/)
  }
  await assert.rejects(customerSignInLink(settings(), {fetch: async () => { throw new Error('ağ yok') }}), /Sağlayıcı doğrulanamadı/)
})
