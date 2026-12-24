import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass, LoginHelp} from '../headless.mjs'

// IP-P07: two trial accounts, a right-to-left language and the sign-in help screen.
// Each example builds its own Keycloak stand-in, so the examples share no state.
const ISSUER = 'http://localhost:8080/realms/idpass-local'
const returnTo = 'http://localhost:5173/'
const help = () => LoginHelp.fromProperties(readFileSync(new URL('../theme/login/theme.properties', import.meta.url), 'utf8'))

function space(accounts) {
  const calls = []
  let issued = 0
  const adapter = {
    authServerUrl: 'http://localhost:8080', realm: 'idpass-local', clientId: 'idpass-local',
    init: async () => false,
    login: async options => {
      calls.push(options)
      const account = adapter.choose(options)
      if (!account) return
      const exp = Math.floor(Date.now() / 1000) + 300
      adapter.authenticated = true
      adapter.token = 'deneme-' + (++issued)
      adapter.tokenParsed = {
        iss: ISSUER, sub: account.subject, azp: 'idpass-local', exp, email_verified: true,
        ...(account.provider ? {identity_provider: account.provider} : {}),
        ...(account.organization ? {idp_tenant: account.organization} : {}),
      }
      adapter.idTokenParsed = undefined
    },
    choose: () => accounts[0],
  }
  return {adapter, calls}
}

test('ID-P302-A iki hesapla Arapça: seçilen hesap ve kurum doğru dilde döner', async () => {
  const kurum = {subject: 'calisan-a', provider: 'microsoft', organization: 'ornek'}
  const kisisel = {subject: 'kisi-b'}
  const {adapter, calls} = space([kurum, kisisel])
  const app = new Idpass(adapter, {
    returnTo, locale: 'ar-SA', loginHelp: help(),
    providers: ['microsoft'], organizations: {microsoft: ['ornek', 'baska']},
  })
  assert.equal(app.direction, 'rtl')
  await app.start()
  await app.loginWith('microsoft')
  assert.equal(app.identity.subject, 'calisan-a')
  assert.equal(app.identity.organization, 'ornek')

  const first = app.loginHelp()
  assert.equal(first.locale, 'ar')
  assert.equal(first.organization, 'ornek')
  assert.equal(first.organizationHelp.label, 'مساعدة تسجيل الدخول للمؤسسة')

  // The person picks the second account in Keycloak's chooser.
  adapter.choose = () => kisisel
  await app.switchAccount()
  assert.equal(calls.at(-1).prompt, 'select_account')
  assert.equal(calls.at(-1).locale, 'ar')
  assert.equal(app.identity.subject, 'kisi-b')
  assert.equal(app.direction, 'rtl')

  const second = app.loginHelp()
  assert.equal(second.locale, 'ar')
  assert.equal(second.title, 'مساعدة تسجيل الدخول')
  assert.equal(second.organization, null)
  assert.equal(second.organizationHelp, null)
  assert.deepEqual(second.links.map(link => [link.label, link.url]), [['الدعم العام', 'https://destek.idpass.local/giris']])
  app.close()
})

test('ID-P302-B hesap değişince önceki kurumun yardım bağlantısı gösterilmez', async () => {
  const kurum = {subject: 'calisan-a', provider: 'microsoft', organization: 'ornek'}
  const baska = {subject: 'calisan-b', provider: 'microsoft', organization: 'baska'}
  const {adapter} = space([kurum])
  const app = new Idpass(adapter, {
    returnTo, locale: 'ar', loginHelp: help(),
    providers: ['microsoft'], organizations: {microsoft: ['ornek', 'baska']},
  })
  await app.start()
  await app.loginWith('microsoft')
  assert.equal(app.loginHelp().organization, 'ornek')

  adapter.choose = () => baska
  await app.switchAccount()
  assert.equal(app.identity.subject, 'calisan-b')
  assert.equal(app.identity.organization, 'baska')
  const shown = app.loginHelp()
  assert.equal(shown.locale, 'ar')
  assert.equal(shown.organizationHelp, null)
  assert.doesNotMatch(JSON.stringify(shown), /ornek/)

  // A cancelled chooser keeps the current account and still hides the earlier organization.
  adapter.choose = () => undefined
  await assert.rejects(app.switchAccount(), /Hesap seçilmedi/)
  assert.equal(app.identity.subject, 'calisan-b')
  assert.doesNotMatch(JSON.stringify(app.loginHelp()), /ornek/)

  // After sign-out the help screen does not return to the earlier organization either.
  adapter.logout = async () => { adapter.authenticated = false; adapter.tokenParsed = undefined }
  adapter.clearToken = () => { adapter.authenticated = false; adapter.tokenParsed = undefined }
  await app.logout()
  assert.equal(app.identity, null)
  assert.doesNotMatch(JSON.stringify(app.loginHelp()), /ornek/)
  app.close()
})
