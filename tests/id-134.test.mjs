import assert from 'node:assert/strict'
import test from 'node:test'
import {fromFrappe} from '@atonota/idpass/frappe'

for (const [label, lang, expected] of [
  ['Frappe language reaches both actions', 'en_GB', 'en'],
  ['missing preference leaves language to Keycloak', undefined, undefined],
  ['unknown language uses Turkish', 'fr-FR', 'tr'],
  ['invalid language cannot set redirect or session', 'en#x', 'tr'],
]) {
  test(label, async () => {
    const calls = []
    const provider = {
      init: async () => false,
      login: async request => calls.push(request),
      register: async request => calls.push(request),
    }
    const returnTo = 'https://portal.example.test/'
    const boot = {lang, user:'Administrator', authenticated:true, returnTo:'https://other.invalid/'}
    const view = fromFrappe(provider, boot, {returnTo})
    assert.equal((await view.start()).authenticated, false)
    await view.login()
    await view.register()
    assert.deepEqual(calls.map(({locale, redirectUri}) => [locale, redirectUri]), [[expected, returnTo],[expected, returnTo]])
    assert.deepEqual(view.state, {status:'guest', authenticated:false})
    view.close()
  })
}
