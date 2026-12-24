// ID-P273: examples/account-entry shows the provider, the account center and the help links on one page.
// Isolated trial values only. The provider document comes from a stand-in fetch, never from a live service.
import test from 'node:test'
import assert from 'node:assert/strict'
import {LoginHelp} from '@atonota/idpass/login-help'
import {accountEntryPage} from '../examples/account-entry/page.mjs'
import {createAccountEntryServer} from '../examples/account-entry/server.mjs'

const ISSUER = 'https://kimlik.idpass-deneme.com.tr/realms/musteri'
const CENTER = 'https://hesap.idpass-deneme.com.tr/'
const HELP_URL = 'https://destek.idpass-deneme.com.tr/giris'

function provider(document = {issuer: ISSUER}) {
  const calls = []
  return {calls, fetch: async url => { calls.push(url); return Response.json(document) }}
}

const settings = (extra = {}) => ({
  provider: 'Atonota Kimlik', issuer: ISSUER, accountCenter: CENTER,
  help: new LoginHelp({general: HELP_URL}), ...extra,
})

const anchors = html => [...html.matchAll(/<a [^>]*href="([^"]+)"/g)].map(match => match[1])

test('ID-P273-C hesap giriş sayfası sağlayıcı adını, hesap merkezini ve yardım bağlantısını gösterir', async () => {
  const {calls, fetch} = provider()
  const page = await accountEntryPage(settings(), {fetch})
  assert.equal(page.status, 200)
  assert.match(page.html, /<h1>Atonota Kimlik ile hesabınıza girin<\/h1>/)
  assert.match(page.html, /kimlik\.idpass-deneme\.com\.tr/)
  assert.deepEqual(anchors(page.html), [CENTER, HELP_URL])
  assert.match(page.html, /Giriş yardımı/)
  assert.match(page.html, /Genel destek/)
  assert.deepEqual(calls, [ISSUER + '/.well-known/openid-configuration'])

  // The provider name is text. Markup in the name never reaches the page.
  const named = await accountEntryPage(settings({provider: 'Atonota & Ortaklar'}), {fetch})
  assert.match(named.html, /Atonota &amp; Ortaklar ile/)

  // The local server serves the same page and nothing else.
  const server = createAccountEntryServer(settings(), {fetch})
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  try {
    const base = 'http://127.0.0.1:' + server.address().port
    const answer = await globalThis.fetch(base + '/')
    assert.equal(answer.status, 200)
    assert.match(answer.headers.get('content-type'), /text\/html/)
    assert.equal(answer.headers.get('referrer-policy'), 'no-referrer')
    assert.deepEqual(anchors(await answer.text()), [CENTER, HELP_URL])
    assert.equal((await globalThis.fetch(base + '/../package.json')).status, 404)
    assert.equal((await globalThis.fetch(base + '/', {method: 'POST'})).status, 404)
  } finally {
    await new Promise(done => server.close(done))
  }
})

test('ID-P273-D hesap giriş sayfası yerel, örnek veya doğrulanmamış adrese bağlantı vermez', async () => {
  const {calls, fetch} = provider()
  const refused = [
    settings({issuer: 'http://localhost:8080/realms/musteri'}),
    settings({issuer: 'https://id.example.com/realms/musteri'}),
    settings({accountCenter: 'https://hesap.local/'}),
    settings({accountCenter: 'https://127.0.0.1/'}),
    settings({help: LoginHelp.DEFAULT}),
    settings({help: new LoginHelp({general: 'https://destek.example.org/giris'})}),
  ]
  for (const entry of refused) {
    const page = await accountEntryPage(entry, {fetch})
    assert.equal(page.status, 503)
    assert.deepEqual(anchors(page.html), [])
    assert.match(page.html, /Hesap bağlantısı şu an kullanılamıyor/)
    // The refused address is not echoed to the customer.
    assert.doesNotMatch(page.html, /localhost|example|\.local|127\.0\.0\.1/)
  }
  assert.equal(calls.length, 0)

  // A provider document for another issuer gives no link either.
  const other = provider({issuer: 'https://kimlik.idpass-deneme.com.tr/realms/baska'})
  const page = await accountEntryPage(settings(), {fetch: other.fetch})
  assert.equal(page.status, 503)
  assert.deepEqual(anchors(page.html), [])

  // The server answers with the same refusal page.
  const server = createAccountEntryServer(settings({issuer: 'https://idpass.local/realms/musteri'}), {fetch})
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  try {
    const answer = await globalThis.fetch('http://127.0.0.1:' + server.address().port + '/')
    assert.equal(answer.status, 503)
    assert.deepEqual(anchors(await answer.text()), [])
  } finally {
    await new Promise(done => server.close(done))
  }
})
