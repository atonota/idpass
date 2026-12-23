import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'

// ID-63: password managers fill the sign-in screens by the standard field purposes (autocomplete).
// Keycloak renders the theme templates. This test reads the same templates and stands in for
// Keycloak's field macros and for a password manager. No live Keycloak and no real password.

const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const profile = () => JSON.parse(realm.components['org.keycloak.userprofile.UserProfileProvider'][0].config['kc.user.profile.config'][0])

// Keycloak 26.8.2 keycloak.v2/login/field.ftl: input and password default to autocomplete="off".
const macroDefault = 'off'
const args = text => Object.fromEntries([...text.matchAll(/(\w+)=("(?:[^"\\]|\\.)*"|\S+)/g)].map(([, key, value]) => [key, value]))

// Resolves the autocomplete expressions the templates use. A conditional takes the branch
// without passkeys, because the test realm has no passkey sign-in.
function purpose(raw) {
  if (raw === undefined) return macroDefault
  const value = raw.replace(/^"|"$/g, '')
  const branch = value.match(/\?then\('([^']*)',\s*'([^']*)'\)/)
  return branch ? branch[2] : value
}

// Keycloak 26.8.2 AbstractUserProfileBean.getAutocomplete() and our user-profile-commons.ftl.
function profilePurpose(attribute, template) {
  const fromAnnotation = /attribute\.annotations\.autocomplete/.test(template)
  if (fromAnnotation && attribute.annotations?.autocomplete) return attribute.annotations.autocomplete
  return ['email', 'username'].includes(attribute.name) ? attribute.name : undefined
}

// Returns the fields of one form as the browser sees them: name, type and autocomplete.
function render(page, {account} = {}) {
  const source = read('theme/login/' + page)
  const fields = []
  const tags = /<@field\.(input|password)\s([^>]*?)\/?>|<@account\.usernameField\/>|<@userProfileCommons\.userProfileFormFields/g
  for (const match of source.matchAll(tags)) {
    if (match[0] === '<@account.usernameField/>') {
      if (account) fields.push({name: '', type: 'text', autocomplete: 'username', hidden: true, value: account})
      continue
    }
    if (match[0].startsWith('<@userProfileCommons')) {
      const commons = read('theme/login/user-profile-commons.ftl')
      for (const attribute of profile().attributes) {
        if (attribute.name === 'username' && realm.registrationEmailAsUsername) continue
        // Keycloak shows a person only the attributes their role may view.
        if (!attribute.permissions?.view?.includes('user')) continue
        fields.push({name: attribute.name, type: attribute.name === 'email' ? 'email' : 'text', autocomplete: profilePurpose(attribute, commons) ?? macroDefault})
      }
      continue
    }
    const options = args(match[2])
    fields.push({name: options.name.replace(/"/g, ''), type: match[1] === 'password' ? 'password' : 'text', autocomplete: purpose(options.autocomplete)})
  }
  return fields
}

// A password manager in its own trial space. It fills only by the standard purpose tokens.
function vault(saved) {
  const space = {saved: [...saved], offered: []}
  space.fill = fields => {
    const tokens = field => field.autocomplete.split(/\s+/)
    const accountField = fields.find(field => tokens(field).some(token => token === 'username' || token === 'email'))
    const login = accountField?.value
      ? space.saved.find(item => item.username === accountField.value)
      : space.saved[0]
    const filled = {}
    for (const field of fields) {
      if (field.hidden) continue
      if (tokens(field).includes('username') || (field.autocomplete === 'email' && tokens(accountField).includes('email'))) filled[field.name] = login?.username
      else if (tokens(field).includes('current-password')) filled[field.name] = login?.password
      else if (tokens(field).includes('new-password')) {
        const value = `yeni-${space.offered.length + 1}`
        space.offered.push(value)
        filled[field.name] = value
      }
    }
    return {account: login?.username, filled}
  }
  return space
}

const savedAccount = {username: 'sakli.deneme@idpass.test', password: 'deneme-eski'}

test('id-63.test.mjs#bir: saklı deneme hesabı giriş alanlarını doğru hesapla doldurur', () => {
  const space = vault([{username: 'baska@idpass.test', password: 'baska-eski'}, savedAccount])
  const login = render('login.ftl')
  assert.deepEqual(login.map(field => [field.name, field.autocomplete]),
    [['username', 'username'], ['password', 'current-password'], ['password', 'current-password']])
  const signIn = render('login-password.ftl', {account: savedAccount.username})
  assert.deepEqual(space.fill(signIn), {account: savedAccount.username, filled: {password: savedAccount.password}})

  const usernameOnly = render('login-username.ftl')
  assert.deepEqual(usernameOnly.map(field => field.autocomplete), ['username'])

  // The forgot-password screen asks only for the account. The manager must recognise it.
  const reset = render('login-reset-password.ftl')
  assert.deepEqual(reset.map(field => [field.name, field.autocomplete]), [['username', 'username']])

  // Registration marks the personal fields with standard purposes, never the password of a saved login.
  const register = render('register.ftl')
  const purposes = Object.fromEntries(register.filter(field => field.type !== 'password').map(field => [field.name, field.autocomplete]))
  assert.deepEqual(purposes, {email: 'email', firstName: 'given-name', lastName: 'family-name', phone_number: 'off', phone_number_verified: 'off', idp_tenant: 'off'})
  assert.equal(register.some(field => field.name === 'idp_risk'), false)
  const risk = profile().attributes.find(attribute => attribute.name === 'idp_risk')
  assert.deepEqual(risk.permissions, {view: ['admin'], edit: ['admin']})
})

test('id-63.test.mjs#iki: yeni parola ekranı eski parolayı yeni değer olarak kullanmaz', () => {
  const space = vault([savedAccount])
  const update = render('login-update-password.ftl', {account: savedAccount.username})
  assert.deepEqual(update.filter(field => !field.hidden).map(field => [field.name, field.autocomplete]),
    [['password-new', 'new-password'], ['password-confirm', 'new-password']])
  const result = space.fill(update)
  assert.equal(result.account, savedAccount.username, 'the new password is saved for the right account')
  for (const value of Object.values(result.filled)) assert.notEqual(value, savedAccount.password)

  // Registration and sign-in stay separate: a new account never receives a saved password.
  const register = render('register.ftl')
  const passwords = register.filter(field => field.type === 'password')
  assert.deepEqual(passwords.map(field => field.autocomplete), ['new-password', 'new-password'])
  for (const page of ['register.ftl', 'login-update-password.ftl']) {
    assert.ok(render(page, {account: savedAccount.username}).every(field => field.autocomplete !== 'current-password'), page)
  }
  const fresh = vault([savedAccount]).fill(register)
  assert.ok(Object.values(fresh.filled).every(value => value !== savedAccount.password))
})
