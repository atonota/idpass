import assert from 'node:assert/strict'
import test from 'node:test'
import {loginMessages, themeProperties} from './id-67-fixtures.mjs'
import {Id67TrialSpace} from './id-67-trial.mjs'

test('id-67.test.mjs#bir: ID-67-A göster ve gizle eylemi metin değerini korur ve erişilebilir adı günceller', async () => {
  assert.ok(
    themeProperties.scripts.split(/\s+/).includes('js/passwordVisibility.js'),
    'theme/login/theme.properties must register js/passwordVisibility.js'
  )

  const showHideTrial = new Id67TrialSpace('goster-ve-gizle-eylemi')
  assert.equal(showHideTrial.scope, 'id-67')
  assert.equal(showHideTrial.example, 'goster-ve-gizle-eylemi')

  await showHideTrial.app.login()
  assert.deepEqual(showHideTrial.app.state, {status: 'guest', authenticated: false})
  assert.equal(showHideTrial.app.identity, null)

  const {document: loginDoc} = showHideTrial.browser.current
  assert.equal(showHideTrial.browser.current.templateName, 'login.ftl')

  const passwordInput = loginDoc.getElementById('password')
  const toggleButton = loginDoc.getElementById('password-show-password')
  const toggleIcon = toggleButton.querySelector('i')

  assert.ok(passwordInput && toggleButton && toggleIcon)
  assert.equal(passwordInput.type, 'password')
  assert.equal(toggleButton.type, 'button')
  assert.equal(toggleButton.getAttribute('aria-controls'), 'password')
  assert.equal(toggleButton.getAttribute('aria-label'), loginMessages.tr.showPassword)
  assert.equal(toggleIcon.getAttribute('aria-hidden'), 'true')
  assert.equal(toggleIcon.className, themeProperties.kcFormPasswordVisibilityIconShow)

  const sampleValue = '  Gecici!Parola_67-ğüşıöç  '
  passwordInput.focus()
  passwordInput.value = sampleValue

  // Show action preserves exact text value and updates accessible name to hidePassword.
  toggleButton.click()
  assert.equal(passwordInput.type, 'text')
  assert.equal(passwordInput.value, sampleValue)
  assert.equal(toggleButton.getAttribute('aria-label'), loginMessages.tr.hidePassword)
  assert.equal(toggleIcon.className, themeProperties.kcFormPasswordVisibilityIconHide)

  // Editing while visible, moving focus within the same screen, and clicking hide preserves updated value.
  passwordInput.focus()
  const editedValue = sampleValue + '+duzenlendi'
  passwordInput.value = editedValue
  toggleButton.focus()
  assert.equal(passwordInput.type, 'text', 'in-page focus movement must not prematurely toggle visibility')

  // Clicking the inner icon element also delegates to the toggle button and hides the password.
  toggleIcon.click()
  assert.equal(passwordInput.type, 'password')
  assert.equal(passwordInput.value, editedValue)
  assert.equal(toggleButton.getAttribute('aria-label'), loginMessages.tr.showPassword)
  assert.equal(toggleIcon.className, themeProperties.kcFormPasswordVisibilityIconShow)

  // Multi-field password page (login-update-password.ftl) toggles fields independently and preserves both values.
  const updateScreen = showHideTrial.browser.openTemplate('login-update-password.ftl', 'tr')
  const newInput = updateScreen.document.getElementById('password-new')
  const confirmInput = updateScreen.document.getElementById('password-confirm')
  const newToggle = updateScreen.document.getElementById('password-new-show-password')
  const confirmToggle = updateScreen.document.getElementById('password-confirm-show-password')

  newInput.value = 'Yeni!Deger_67A'
  confirmInput.value = 'Yeni!Deger_67B'
  newToggle.click()
  assert.equal(newInput.type, 'text')
  assert.equal(confirmInput.type, 'password')
  assert.equal(newInput.value, 'Yeni!Deger_67A')
  assert.equal(confirmInput.value, 'Yeni!Deger_67B')
  assert.equal(newToggle.getAttribute('aria-label'), loginMessages.tr.hidePassword)
  assert.equal(confirmToggle.getAttribute('aria-label'), loginMessages.tr.showPassword)

  newToggle.click()
  assert.equal(newInput.type, 'password')
  assert.equal(newInput.value, 'Yeni!Deger_67A')

  // English locale via Frappe adapter and fallback accessible name assignment when initial aria-label is absent.
  const englishTrial = new Id67TrialSpace('goster-ve-gizle-en', {frappeBoot: {lang: 'en_GB'}})
  await englishTrial.app.login()
  const enPage = englishTrial.browser.openTemplate('login-password.ftl', 'en', {omitInitialAriaLabel: true})
  const enToggle = enPage.document.getElementById('password-show-password')
  const enInput = enPage.document.getElementById('password')
  assert.equal(enToggle.getAttribute('aria-label'), loginMessages.en.showPassword)
  enInput.value = 'KeepText#67'
  enToggle.click()
  assert.equal(enInput.type, 'text')
  assert.equal(enInput.value, 'KeepText#67')
  assert.equal(enToggle.getAttribute('aria-label'), loginMessages.en.hidePassword)
  enToggle.click()
  assert.equal(enInput.type, 'password')
  assert.equal(enInput.value, 'KeepText#67')
  assert.equal(enToggle.getAttribute('aria-label'), loginMessages.en.showPassword)

  // Controller keeps no second copy of any password and writes nothing to logs.
  assert.deepEqual(Object.keys(loginDoc.__atPasswordVisibility), ['doc', 'win', 'observing'])
  assert.deepEqual(showHideTrial.logs, [])
  assert.deepEqual(englishTrial.logs, [])
  showHideTrial.close()
  englishTrial.close()
})

test('id-67.test.mjs#iki: ID-67-B ekrandan ayrılma ve sayfa değişiminde parola açık kalmaz', async () => {
  const leaveTrial = new Id67TrialSpace('ekrandan-ayrilma')
  assert.equal(leaveTrial.scope, 'id-67')
  assert.equal(leaveTrial.example, 'ekrandan-ayrilma')

  // Isolated from ID-67-A: starts clean with no prior history, submissions, or exposed input.
  assert.equal(leaveTrial.browser.history.length, 0)
  assert.equal(leaveTrial.browser.submissions.length, 0)

  await leaveTrial.app.login()
  const firstLogin = leaveTrial.browser.current
  const loginInput = firstLogin.document.getElementById('password')
  const loginToggle = firstLogin.document.getElementById('password-show-password')
  assert.equal(loginInput.value, '')
  assert.equal(loginInput.type, 'password')

  // 1. Navigating to another page via link resets visibility immediately and keeps it closed on bfcache back.
  const secretValue = 'AcikKalmasin!67'
  loginInput.value = secretValue
  loginToggle.click()
  assert.equal(loginInput.type, 'text')
  assert.equal(loginToggle.getAttribute('aria-label'), loginMessages.tr.hidePassword)

  firstLogin.document.getElementById('at-forgot-password').click()
  assert.equal(leaveTrial.browser.current.templateName, 'login-reset-password.ftl')
  assert.equal(loginInput.type, 'password', 'departed screen must immediately mask the password')
  assert.equal(loginToggle.getAttribute('aria-label'), loginMessages.tr.showPassword)

  const restoredLogin = leaveTrial.browser.back()
  assert.equal(restoredLogin, firstLogin)
  assert.equal(restoredLogin.document.getElementById('password').type, 'password')
  assert.equal(
    restoredLogin.document.getElementById('password-show-password').getAttribute('aria-label'),
    loginMessages.tr.showPassword
  )

  // 2. Switching language / page link resets visibility before leaving.
  loginToggle.click()
  assert.equal(loginInput.type, 'text')
  firstLogin.document.getElementById('at-locale-en').click()
  assert.equal(loginInput.type, 'password')
  assert.equal(leaveTrial.browser.current.locale, 'en')
  assert.equal(leaveTrial.browser.current.document.getElementById('password').type, 'password')

  // 3. Leaving the tab/screen (visibilitychange), losing window focus (window blur), pagehide, popstate, and page-id change.
  const activeDoc = leaveTrial.browser.current.document
  const activeWin = leaveTrial.browser.current.window
  const activeInput = activeDoc.getElementById('password')
  const activeToggle = activeDoc.getElementById('password-show-password')
  activeInput.value = secretValue

  for (const leaveAction of [
    () => {
      activeDoc.visibilityState = 'hidden'
      activeDoc.hidden = true
      activeDoc.dispatchDocumentEvent('visibilitychange')
      activeDoc.visibilityState = 'visible'
      activeDoc.hidden = false
    },
    () => activeWin.dispatchWindowEvent('blur'),
    () => activeWin.dispatchWindowEvent('pagehide', {persisted: true}),
    () => activeWin.dispatchWindowEvent('beforeunload'),
    () => activeWin.dispatchWindowEvent('popstate'),
    () => activeWin.dispatchWindowEvent('hashchange'),
    () => activeDoc.body.setAttribute('data-page-id', 'login-login-password'),
  ]) {
    activeToggle.click()
    assert.equal(activeInput.type, 'text')
    leaveAction()
    assert.equal(activeInput.type, 'password')
    assert.equal(activeToggle.getAttribute('aria-label'), loginMessages.en.showPassword)
  }

  // 4. Form submission on multi-field password update page resets all visible password fields while delivering values to Keycloak.
  const updatePage = leaveTrial.browser.openTemplate('login-update-password.ftl', 'tr')
  const newInput = updatePage.document.getElementById('password-new')
  const confirmInput = updatePage.document.getElementById('password-confirm')
  const newToggle = updatePage.document.getElementById('password-new-show-password')
  const confirmToggle = updatePage.document.getElementById('password-confirm-show-password')

  newInput.value = 'SunucuDogrular!67'
  confirmInput.value = 'SunucuDogrular!67'
  newToggle.click()
  confirmToggle.click()
  assert.equal(newInput.type, 'text')
  assert.equal(confirmInput.type, 'text')

  updatePage.document.getElementById('kc-submit').click()
  assert.equal(newInput.type, 'password')
  assert.equal(confirmInput.type, 'password')
  assert.equal(newToggle.getAttribute('aria-label'), loginMessages.tr.showPassword)
  assert.equal(confirmToggle.getAttribute('aria-label'), loginMessages.tr.showPassword)
  assert.equal(leaveTrial.browser.submissions.length, 1)
  assert.deepEqual(leaveTrial.browser.submissions[0].payload, {
    'password-new': 'SunucuDogrular!67',
    'password-confirm': 'SunucuDogrular!67',
  })

  // Headless UI state and logs never hold any password.
  assert.equal(JSON.stringify(leaveTrial.app.state).includes('67'), false)
  assert.deepEqual(leaveTrial.logs, [])
  leaveTrial.close()
})
