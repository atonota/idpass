import assert from 'node:assert/strict'
import {existsSync, readFileSync} from 'node:fs'
import test from 'node:test'

// Every email that Keycloak 26.8 can send must use the idpass layout.
// A template missing here falls back to the plain Keycloak base body.
// List source: theme/base/email in org.keycloak.keycloak-themes-26.8.2.jar, plus the idpass magic link.
const templates = {
  'email-test': ['emailTestSubject'],
  'email-update-confirmation': ['emailUpdateConfirmationSubject'],
  'email-verification': ['emailVerificationSubject'],
  'email-verification-with-code': ['emailVerificationSubject'],
  'event-login_error': ['eventLoginErrorSubject'],
  'event-remove_credential': ['eventRemoveCredentialSubject'],
  'event-remove_totp': ['eventRemoveTotpSubject'],
  'event-update_credential': ['eventUpdateCredentialSubject'],
  'event-update_password': ['eventUpdatePasswordSubject'],
  'event-update_totp': ['eventUpdateTotpSubject'],
  'event-user_disabled_by_permanent_lockout': ['eventUserDisabledByPermanentLockoutSubject'],
  'event-user_disabled_by_temporary_lockout': ['eventUserDisabledByTemporaryLockoutSubject'],
  'executeActions': ['executeActionsSubject'],
  'identity-provider-link': ['identityProviderLinkSubject'],
  'magiclink-email': ['magiclink-emailSubject'],
  'org-invite': ['orgInviteSubject'],
  'password-reset': ['passwordResetSubject'],
  'verifiable-credential-offer': ['verifiableCredentialOfferSubject'],
  'workflow-notification': [
    'accountNotificationSubject', 'accountDisableNotificationSubject', 'accountDeleteNotificationSubject',
    'accountNotificationBody', 'accountDisableNotificationBody', 'accountDeleteNotificationBody',
  ],
}

// Values that Keycloak 26.8 puts into credential_type event details. Other values show atCredential.unknown.
const credentialTypes = ['password', 'otp', 'webauthn', 'webauthn-passwordless', 'recovery-authn-codes']

const root = new URL('../theme/email/', import.meta.url)
const read = path => readFileSync(new URL(path, root), 'utf8')

function parseProperties(path) {
  return Object.fromEntries(read(path).split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]))
}

const messages = {tr: parseProperties('messages/messages_tr.properties'), en: parseProperties('messages/messages_en.properties')}
const usedKeys = source => [...source.matchAll(/msg\("([^"$]+)"/g)].map(match => match[1])

test('every Keycloak email has an idpass HTML and text template', () => {
  for (const name of Object.keys(templates)) {
    assert.ok(existsSync(new URL(`html/${name}.ftl`, root)), `html/${name}.ftl`)
    assert.ok(existsSync(new URL(`text/${name}.ftl`, root)), `text/${name}.ftl`)
  }
})

test('HTML templates use the shared layout and never the plain Keycloak body', () => {
  for (const name of Object.keys(templates)) {
    const html = read(`html/${name}.ftl`)
    assert.match(html, /<#import "template\.ftl" as layout>/, name)
    assert.match(html, /<@layout\.(actionEmail|noticeEmail|codeEmail)\b/, name)
    assert.doesNotMatch(html, /BodyHtml|kcSanitize|<html|<style|https?:\/\//, name)
  }
})

test('text templates are plain text and carry the brand line first', () => {
  for (const name of Object.keys(templates)) {
    const text = read(`text/${name}.ftl`).replace(/<#--[\s\S]*?-->\n/g, '')
    assert.match(text, /^<#ftl output_format="plainText">\n\$\{realmName\}\n/, name)
    assert.doesNotMatch(text, /<[a-z]/i, name)
  }
})

test('verification code is selectable as one value with a localized copy hint', () => {
  const layout = read('html/template.ftl')
  const codeEmail = layout.match(/<#macro codeEmail\b[\s\S]*?<\/#macro>/)[0]
  const code = codeEmail.match(/<span\b[^>]*>\$\{code\}<\/span>/)?.[0]
  assert.ok(code, 'Only the code should be in the selectable span')
  assert.match(code, /dir="ltr"/)
  assert.match(code, /-webkit-user-select:all;/)
  assert.match(code, /;user-select:all;/)
  assert.doesNotMatch(layout, /<script|onclick|<img[^>]+src=["'](?:data:|https?:|\/\/)/i)
  assert.doesNotMatch(codeEmail, /<button|<a\b/i)
  assert.match(codeEmail, /atCodeCopyHint/)
  assert.match(read('text/email-verification-with-code.ftl'), /^\$\{code\}\n+\$\{msg\("atCodeCopyHint"\)\}/m)
  assert.match(messages.tr.atCodeIntro, /doğrulama kodu/i)
  assert.match(messages.en.atCodeIntro, /verification code/i)
  assert.match(messages.tr.atCodeCopyHint, /kopyalayın/)
  assert.match(messages.en.atCodeCopyHint, /copy/i)
})

test('every message key used by a template exists in Turkish and English', () => {
  for (const name of Object.keys(templates)) {
    for (const key of [...usedKeys(read(`html/${name}.ftl`)), ...usedKeys(read(`text/${name}.ftl`)), ...templates[name]]) {
      assert.ok(messages.tr[key], `tr ${key} (${name})`)
      assert.ok(messages.en[key], `en ${key} (${name})`)
    }
  }
  for (const type of [...credentialTypes, 'unknown']) {
    assert.ok(messages.tr[`atCredential.${type}`], `tr atCredential.${type}`)
    assert.ok(messages.en[`atCredential.${type}`], `en atCredential.${type}`)
  }
  for (const key of usedKeys(read('html/template.ftl'))) assert.ok(messages.tr[key] && messages.en[key], key)
  assert.match(read('html/template.ftl'), /<#macro eventFacts event>[\s\S]*atWhen[\s\S]*atIp[\s\S]*<\/#macro>/)
})

test('Turkish and English bundles have the same keys and no apostrophes', () => {
  assert.deepEqual(Object.keys(messages.tr).sort(), Object.keys(messages.en).sort())
  for (const [lang, bundle] of Object.entries(messages)) {
    for (const [key, value] of Object.entries(bundle)) {
      assert.doesNotMatch(value, /'/, `${lang} ${key}`)
      assert.doesNotMatch(value, /<[a-z]/i, `${lang} ${key}`)
    }
  }
})

test('security notices show when and from where the change came', () => {
  for (const name of Object.keys(templates).filter(name => name.startsWith('event-'))) {
    const html = read(`html/${name}.ftl`)
    const text = read(`text/${name}.ftl`)
    assert.match(text, /atWhen/, name)
    if (name.includes('lockout')) {
      assert.match(html, /atWhen/, name)
    } else {
      assert.match(html, /<@layout\.eventFacts event=event \/>/, name)
      assert.match(text, /atIp/, name)
    }
  }
})
