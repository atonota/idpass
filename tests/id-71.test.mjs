import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '../headless.mjs'
import {fromFrappe} from '../frappe.mjs'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const properties = text => Object.fromEntries(text.split('\n')
  .filter(line => /^[^#\s][^=]*=/.test(line))
  .map(line => [line.slice(0, line.indexOf('=')).trim(), line.slice(line.indexOf('=') + 1).trim()]))
const returnTo = 'http://localhost:5173/'

// Each example gets its own provider stand-in, so the two cases share no state.
const provider = calls => ({init: async () => false, login: p => calls.push(p.locale), register: p => calls.push(p.locale)})

test('ID-71-A Arapça giriş ekranı: etiketler sağdan sola sıralanır', async () => {
  const calls = []
  const app = new Idpass(provider(calls), {returnTo, locale: 'ar-SA'})
  assert.equal(app.direction, 'rtl')
  await app.login()
  await app.register()
  assert.deepEqual(calls, ['ar', 'ar'])

  // The Frappe boot language is display only, but it sets the same direction.
  assert.equal(fromFrappe(provider([]), {lang: 'ar'}, {returnTo}).direction, 'rtl')
  for (const locale of ['tr-TR', 'en', undefined]) {
    assert.equal(new Idpass(provider([]), {returnTo, locale}).direction, 'ltr')
  }

  // Keycloak offers Arabic and the login page takes its direction from the language.
  const realm = JSON.parse(read('keycloak.json'))
  assert.ok(realm.supportedLocales.includes('ar'))
  assert.equal(realm.internationalizationEnabled, true)
  assert.ok(properties(read('theme/login/theme.properties')).locales.split(',').includes('ar'))
  assert.match(read('theme/login/template.ftl'), /<html [^\n]*dir="\$\{\(locale\.rtl\)\?then\('rtl','ltr'\)\}"/)

  // The theme's own labels exist in Arabic.
  const en = properties(read('theme/login/messages/messages_en.properties'))
  const ar = properties(read('theme/login/messages/messages_ar.properties'))
  for (const key of Object.keys(en).filter(key => key.startsWith('at'))) {
    assert.ok(ar[key], key)
    assert.match(ar[key], /[؀-ۿ]/, key)
  }
})

test('ID-71-B sayısal doğrulama kodu: kod haneleri ters çevrilmez', () => {
  const app = new Idpass(provider([]), {returnTo, locale: 'ar'})
  assert.equal(app.direction, 'rtl')
  assert.equal(app.codeDirection, 'ltr')
  assert.equal(new Idpass(provider([]), {returnTo}).codeDirection, 'ltr')

  // The code field of the theme keeps left-to-right order on an Arabic page.
  const totp = read('theme/login/login-config-totp.ftl')
  assert.match(totp, /<input [^>]*id="totp"[^>]*dir="ltr"/s)
  const css = read('theme/login/resources/css/identity.css')
  const rule = css.match(/([^{}]*input\[autocomplete="one-time-code"\][^{}]*)\{([^}]*)\}/)
  assert.ok(rule, 'one-time-code rule')
  for (const selector of ['#kc-totp-secret-key', '#kc-recovery-codes-list']) assert.ok(rule[1].includes(selector), selector)
  assert.match(rule[2], /direction:\s*ltr/)
  assert.match(rule[2], /unicode-bidi:\s*isolate/)
})
