import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'

function profile() {
  const [provider] = realm.components?.['org.keycloak.userprofile.UserProfileProvider'] ?? []
  assert.ok(provider, 'keycloak.json must declare the user profile')
  return JSON.parse(provider.config['kc.user.profile.config'][0])
}

function messages(lang) {
  const entries = read(`theme/login/messages/messages_${lang}.properties`).split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)])
  return Object.fromEntries(entries)
}

// Stands in for the Keycloak 26.8 registration endpoint. Rules come from keycloak.json.
// With verifyEmail on, Keycloak hides the password fields and asks for the password after verification.
class LocalKeycloak {
  users = new Map()

  submit(form) {
    const required = profile().attributes
      .filter(attribute => attribute.required?.roles?.includes('user'))
      .map(attribute => attribute.name)
      .filter(name => !(name === 'username' && realm.registrationEmailAsUsername))
    const fields = realm.verifyEmail ? required : [...required, 'password']
    const missing = fields.filter(name => !String(form[name] ?? '').trim())
    if (missing.length) return {page: 'register.ftl', errors: missing, form}
    const email = form.email.trim().toLowerCase()
    if (!realm.duplicateEmailsAllowed && [...this.users.values()].some(user => user.email === email)) {
      return {page: 'register.ftl', errors: ['email'], message: 'emailExistsMessage', form}
    }
    const user = {id: 'u' + (this.users.size + 1), email, firstName: form.firstName, lastName: form.lastName,
      emailVerified: false, requiredActions: realm.verifyEmail ? ['VERIFY_EMAIL', 'UPDATE_PASSWORD'] : []}
    this.users.set(user.id, user)
    return {page: realm.verifyEmail ? 'login-verify-email.ftl' : 'redirect'}
  }

  // keycloak-js adapter: register() leaves the app and posts the Keycloak form.
  adapter(form, replies) {
    return {
      authenticated: false,
      init: async () => false,
      register: async request => {
        assert.deepEqual(request, {redirectUri: returnTo})
        replies.push(this.submit(form))
      },
    }
  }
}

const ayse = {email: 'ayse@example.test', firstName: 'Ayşe', lastName: 'Yılmaz'}

test('Kayıt ekranı gerekli hesap alanlarını gösterir', () => {
  const attributes = Object.fromEntries(profile().attributes.map(attribute => [attribute.name, attribute]))
  for (const name of ['email', 'firstName', 'lastName']) {
    assert.deepEqual(attributes[name]?.required?.roles, ['user'], name)
    assert.ok(attributes[name].permissions.edit.includes('user'), name)
  }
  assert.ok(attributes.username, 'Keycloak needs the username attribute')
  assert.equal(realm.registrationEmailAsUsername, true)
  const page = read('theme/login/register.ftl')
  assert.match(page, /displayRequiredFields=true/)
  assert.match(page, /<@userProfileCommons\.userProfileFormFields/)
  assert.match(page, /passwordRequired\?\?/)
  assert.equal(realm.verifyEmail, true, 'the password is set after the email is verified')
  for (const lang of ['tr', 'en']) {
    const text = messages(lang)
    for (const key of ['email', 'firstName', 'lastName', 'requiredFields', 'doRegister']) {
      assert.ok(text[key], `${lang}:${key}`)
    }
  }
})

test('ID-40-A yeni adresle geçerli kayıt tek bir doğrulanmamış hesap açar', async () => {
  const keycloak = new LocalKeycloak()
  const replies = []
  const app = new Idpass(keycloak.adapter(ayse, replies), {returnTo})
  await app.register()
  assert.equal(replies[0].page, 'login-verify-email.ftl')
  assert.equal(keycloak.users.size, 1)
  const [user] = keycloak.users.values()
  assert.equal(user.email, 'ayse@example.test')
  assert.equal(user.emailVerified, false)
  assert.deepEqual(user.requiredActions, ['VERIFY_EMAIL', 'UPDATE_PASSWORD'])
  assert.equal('password' in user, false)
  assert.equal(app.state.authenticated, false)
  assert.equal(realm.duplicateEmailsAllowed, false)
})

test('ID-40-B aynı adresle ikinci kayıt hesap açmaz ve mevcut hesabı açıklamaz', async () => {
  const keycloak = new LocalKeycloak()
  const replies = []
  await new Idpass(keycloak.adapter(ayse, replies), {returnTo}).register()
  const again = {email: ' AYSE@example.test ', firstName: 'Başka', lastName: 'Kişi'}
  await new Idpass(keycloak.adapter(again, replies), {returnTo}).register()
  assert.equal(keycloak.users.size, 1)
  const [user] = keycloak.users.values()
  assert.equal(user.firstName, 'Ayşe')
  const reply = replies[1]
  assert.equal(reply.page, 'register.ftl')
  assert.deepEqual(reply.form, again)
  for (const lang of ['tr', 'en']) {
    const text = messages(lang)
    for (const key of [reply.message, 'usernameExistsMessage']) {
      const shown = text[key]
      assert.ok(shown, `${lang}:${key}`)
      for (const detail of [user.id, user.firstName, user.lastName, 'hesap var', 'account with this email address exists']) {
        assert.equal(shown.includes(detail), false, `${lang}:${key} shares "${detail}"`)
      }
    }
    assert.equal(text.emailExistsMessage, text.usernameExistsMessage)
  }
})
