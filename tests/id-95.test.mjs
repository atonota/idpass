import assert from 'node:assert/strict'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'
import {claims} from './provider.mjs'

const returnTo = 'https://portal.example.test/app'

// Each case gets its own browser address and history. Nothing is shared.
function sandbox(href) {
  const entries = []
  const location = {href}
  const history = {
    state: {page: 'app'},
    replaceState(state, unused, url) {
      entries.push({state, url})
      location.href = new URL(url, location.href).href
    },
  }
  return {location, history, entries}
}

function provider(authenticated) {
  return {
    ...(authenticated ? claims('user-95') : {}),
    authenticated,
    init: async () => authenticated,
  }
}

test('ID-95-A başarılı uygulama dönüşü: adres yalnız uygulama yolunu içerir', async () => {
  const browser = sandbox(returnTo + '?code=secret-code&state=s1&session_state=k1&iss=https%3A%2F%2Fid#state=s1&code=secret-code&session_state=k1')
  const view = new Idpass(provider(true), {returnTo, location: browser.location, history: browser.history})
  assert.equal((await view.start()).authenticated, true)
  assert.equal(browser.location.href, returnTo)
  assert.equal(browser.entries.length, 1)
  assert.deepEqual(browser.entries[0].state, {page: 'app'})
  assert.doesNotMatch(JSON.stringify(browser.entries), /secret-code|session_state|s1/)
  view.close()
})

test('ID-95-B ilgisiz sayfa parametresi: uygulama tercihi silinmez', async () => {
  const browser = sandbox(returnTo + '?theme=dark&code=secret-code&state=s1#tab=profile&error=access_denied&error_description=x')
  const view = new Idpass(provider(false), {returnTo, location: browser.location, history: browser.history})
  assert.equal((await view.start()).authenticated, false)
  assert.equal(browser.location.href, returnTo + '?theme=dark#tab=profile')

  const other = sandbox('https://portal.example.test/settings?state=open&code=print')
  const second = new Idpass(provider(false), {returnTo, location: other.location, history: other.history})
  await second.start()
  assert.equal(other.location.href, 'https://portal.example.test/settings?state=open&code=print')
  assert.equal(other.entries.length, 0)

  const clean = sandbox(returnTo + '?theme=dark')
  const third = new Idpass(provider(false), {returnTo, location: clean.location, history: clean.history})
  await third.start()
  assert.equal(clean.entries.length, 0)
  view.close(); second.close(); third.close()
})

test('ID-95 başlatma hatasında da yetki kodu adreste kalmaz', async () => {
  const browser = sandbox(returnTo + '?code=secret-code&state=s1&lang=en')
  const client = {init: async () => { throw new Error('down') }}
  const view = new Idpass(client, {returnTo, location: browser.location, history: browser.history})
  await assert.rejects(view.start())
  assert.equal(browser.location.href, returnTo + '?lang=en')
  view.close()
})
