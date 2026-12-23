import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'
const clientId = realm.clients[0].clientId

function parseProperties(path) {
  const entries = read(path)
    .split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)])
  return Object.fromEntries(entries)
}

const themeMessages = {
  tr: parseProperties('theme/email/messages/messages_tr.properties'),
  en: parseProperties('theme/email/messages/messages_en.properties'),
}

// Keycloak 26.8 required action ids (org.keycloak.authentication.requiredactions).
const keycloakRequiredActions = [
  'CONFIGURE_TOTP', 'TERMS_AND_CONDITIONS', 'UPDATE_PASSWORD', 'UPDATE_PROFILE', 'VERIFY_EMAIL',
  'VERIFY_PROFILE', 'UPDATE_EMAIL', 'CONFIGURE_RECOVERY_AUTHN_CODES', 'delete_account',
  'delete_credential', 'idp_link', 'update_user_locale', 'webauthn-register', 'webauthn-register-passwordless',
]

// Stands in for Keycloak 26.8. Each test gets its own instance, so mailboxes never mix.
// Locale order follows DefaultLocaleSelectorProvider: kc_locale, user profile, ui_locales, realm default.
// Message lookup follows LocaleUtil.getParentLocale: requested, realm default, English. A missing key prints the key.
class LocalKeycloak {
  mailbox = []
  users = new Map()
  #sessions = new Map()
  #tokens = new Map()
  #seq = 0

  constructor({missing = {}} = {}) {
    this.bundles = Object.fromEntries(Object.entries(themeMessages).map(([lang, messages]) => {
      const copy = {...messages}
      for (const key of missing[lang] ?? []) delete copy[key]
      return [lang, copy]
    }))
  }

  addUser(email, profileLocale) {
    const user = {subject: 'user-' + (++this.#seq), email, locale: profileLocale}
    this.users.set(email, user)
    return user
  }

  #supported(tag) {
    return tag && realm.supportedLocales.includes(tag) ? tag : undefined
  }

  openForgotCredentials(urlString) {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/forgot-credentials`)
    assert.equal(url.searchParams.get('client_id'), clientId)
    assert.equal(url.searchParams.get('redirect_uri'), returnTo)
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    const code = 'reset-' + (++this.#seq)
    this.#sessions.set(code, {
      userRequested: this.#supported(url.searchParams.get('kc_locale')),
      clientRequested: this.#supported(url.searchParams.get('ui_locales')),
    })
    return code
  }

  #resolveLocale(session, user) {
    return session.userRequested ?? this.#supported(user.locale) ?? session.clientRequested ?? realm.defaultLocale
  }

  #msg(locale, key, ...args) {
    const chain = [locale, realm.defaultLocale, 'en']
    const found = chain.map(lang => this.bundles[lang]?.[key]).find(value => value !== undefined)
    return (found ?? key).replace(/\{(\d+)\}/g, (_, index) => args[Number(index)])
  }

  // Renders theme/email/text/password-reset.ftl with the values Keycloak gives the template.
  #render(locale, link) {
    const minutes = realm.actionTokenGeneratedByUserLifespan / 60
    const values = {
      realmName: realm.realm,
      link,
      'linkExpirationFormatter(linkExpiration)': locale === 'tr' ? `${minutes} dakika` : `${minutes} minutes`,
    }
    return read('theme/email/text/password-reset.ftl')
      .replace(/^<#ftl[^>]*>\n/, '')
      .replace(/\$\{([^}]+)\}/g, (_, expression) => {
        if (expression in values) return values[expression]
        const call = expression.match(/^msg\("([^"]+)"(?:,\s*(.+))?\)$/)
        assert.ok(call, 'unsupported template expression: ' + expression)
        return this.#msg(locale, call[1], ...(call[2] ? [values[call[2].trim()]] : []))
      })
  }

  submitResetForm(code, email) {
    const session = this.#sessions.get(code)
    assert.ok(session)
    this.#sessions.delete(code)
    const user = this.users.get(email)
    if (!user) return
    const key = 'act-' + (++this.#seq)
    const link = `${origin}/realms/${realm.realm}/login-actions/action-token?key=${key}&client_id=${encodeURIComponent(clientId)}`
    this.#tokens.set(key, user.subject)
    const locale = this.#resolveLocale(session, user)
    this.mailbox.push(Object.freeze({
      to: user.email,
      locale,
      subject: this.#msg(locale, 'passwordResetSubject'),
      link,
      body: this.#render(locale, link),
    }))
  }

  openResetLink(link) {
    const subject = this.#tokens.get(new URL(link).searchParams.get('key'))
    return subject ? {status: 'ready', subject} : {status: 'expired'}
  }

  // keycloak-js 26 adapter surface: createLoginUrl turns the locale option into ui_locales.
  adapter() {
    return {
      authenticated: false,
      async init() { return false },
      async createLoginUrl(options = {}) {
        const url = new URL(`${origin}/realms/${realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('scope', 'openid')
        url.searchParams.set('state', 'state-1')
        url.searchParams.set('code_challenge', 'pkce-challenge')
        url.searchParams.set('code_challenge_method', 'S256')
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        return url.href
      },
    }
  }
}

// Runs the recovery request from the product entry point: Idpass.resetPassword().
async function requestRecovery(keycloak, email, locale) {
  const visited = []
  const app = new Idpass(keycloak.adapter(), {returnTo, locale, navigate: url => { visited.push(url) }})
  await app.resetPassword()
  assert.equal(visited.length, 1)
  keycloak.submitResetForm(keycloak.openForgotCredentials(visited[0]), email)
  app.close()
  return new URL(visited[0])
}

test('ID-72-A Türkçe kurtarma iletisinin başlığı ve metni Türkçedir', async () => {
  const keycloak = new LocalKeycloak()
  // The profile still holds English from an earlier visit. The app now runs in Turkish.
  const user = keycloak.addUser('ayse@example.test', 'en')

  const forgot = await requestRecovery(keycloak, user.email, 'tr-TR')
  assert.equal(forgot.searchParams.get('kc_locale'), 'tr')
  assert.equal(forgot.searchParams.get('ui_locales'), 'tr')
  assert.equal(forgot.searchParams.get('code_challenge'), 'pkce-challenge')
  assert.equal(forgot.searchParams.get('state'), 'state-1')

  assert.equal(keycloak.mailbox.length, 1)
  const [mail] = keycloak.mailbox
  const tr = themeMessages.tr
  assert.equal(mail.locale, 'tr')
  assert.equal(mail.subject, tr.passwordResetSubject)
  const lines = mail.body.split('\n').filter(Boolean)
  assert.equal(lines[0], realm.realm)
  assert.equal(lines[1], tr.atResetTitle)
  assert.equal(lines[2], tr.atResetIntro.replace('{0}', realm.realm))
  assert.equal(lines[3], mail.link)
  assert.equal(lines[4], tr.atExpiry.replace('{0}', '15 dakika'))
  assert.equal(lines[5], tr.atResetOnce)
  assert.equal(lines[6], tr.atResetNote)
  for (const english of Object.values(themeMessages.en)) {
    if (english.length > 12) assert.equal(mail.body.includes(english.replace('{0}', realm.realm)), false)
  }
  assert.equal(keycloak.openResetLink(mail.link).status, 'ready')
})

test('ID-72-B eksik çeviride geçerli bağlantı değişmez', async () => {
  // The English bundle lacks two lines. A second request asks for a language with no translation.
  const keycloak = new LocalKeycloak({missing: {en: ['atResetIntro', 'atResetNote']}})
  const user = keycloak.addUser('mehmet@example.test')

  await requestRecovery(keycloak, user.email, 'en-GB')
  await requestRecovery(keycloak, user.email, 'de-DE')
  assert.equal(keycloak.mailbox.length, 2)
  const [partial, untranslated] = keycloak.mailbox

  assert.equal(partial.locale, 'en')
  assert.equal(partial.subject, themeMessages.en.passwordResetSubject)
  assert.match(partial.body, new RegExp(themeMessages.en.atResetTitle))
  // Missing lines fall back to the realm default text, never to the raw key.
  assert.equal(partial.body.includes(themeMessages.tr.atResetIntro.replace('{0}', realm.realm)), true)
  assert.doesNotMatch(partial.body, /\batReset\w+/)

  assert.equal(untranslated.locale, realm.defaultLocale)
  assert.equal(untranslated.subject, themeMessages.tr.passwordResetSubject)
  assert.doesNotMatch(untranslated.body, /\bat[A-Z]\w+/)

  for (const mail of [partial, untranslated]) {
    const link = new URL(mail.link)
    assert.equal(link.pathname, `/realms/${realm.realm}/login-actions/action-token`)
    assert.deepEqual([...link.searchParams.keys()], ['key', 'client_id'])
    assert.equal(mail.body.split('\n').filter(line => line === mail.link).length, 1)
    assert.equal(keycloak.openResetLink(mail.link).status, 'ready')
  }
  assert.notEqual(partial.link, untranslated.link)
})

test('Gerekli işlem e-postası her Keycloak işlemini iki dilde adlandırır', () => {
  for (const lang of ['tr', 'en']) {
    for (const action of keycloakRequiredActions) {
      const label = themeMessages[lang]['requiredAction.' + action]
      assert.ok(label, `${lang}: requiredAction.${action} is missing`)
      assert.equal(label.includes("'"), false)
    }
  }
  for (const path of ['theme/email/html/executeActions.ftl', 'theme/email/text/executeActions.ftl']) {
    assert.match(read(path), /msg\("requiredAction\.\$\{item\}"\)/)
  }
})

test('Dil verilmezse parola sıfırlama adresine dil seçimi eklenmez', async () => {
  const keycloak = new LocalKeycloak()
  const user = keycloak.addUser('zeynep@example.test', 'en')
  const forgot = await requestRecovery(keycloak, user.email, undefined)
  assert.equal(forgot.searchParams.has('kc_locale'), false)
  assert.equal(keycloak.mailbox[0].locale, 'en')
})
