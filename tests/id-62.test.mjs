import assert from 'node:assert/strict'
import {readdirSync} from 'node:fs'
import test from 'node:test'
import vm from 'node:vm'
import {TestEvent} from './support/id-62-dom.mjs'
import {issuer, loginMessages, read, themeProperties} from './support/id-62-fixtures.mjs'
import {createId62Sandbox} from './support/id-62-keycloak.mjs'
import {buildLoginDocument} from './support/id-62-login-screen.mjs'

test('ID-62-A yalnız klavyeli giriş ile tüm denetimlere doğal sırayla ulaşılır ve gönderim tamamlanır', async () => {
  const sandboxA = createId62Sandbox('id-62-a')
  const secret = 'Gecerli-Parola-62!'
  const account = sandboxA.keycloak.registerVerifiedUser('klavye-a@example.test', secret)
  const states = []
  sandboxA.app.subscribe(state => states.push(state))

  const pendingLogin = sandboxA.app.login()
  await sandboxA.browser.waitUntilOpened()

  const {browser} = sandboxA
  assert.ok(browser.document, 'Idpass.login() must open the Keycloak login screen')
  assert.equal(browser.document.documentElement.hasAttribute('data-at-js'), true)
  assert.equal(browser.document.documentElement.getAttribute('data-at-focus'), null)
  assert.equal(browser.activeId, 'username', 'initial focus must start on the first input')

  // Expected Tab cycle from the first input. The language links open the card, so Tab reaches them after the last control and before the first input again.
  const expectedSequence = [
    'username',
    'password',
    'password-show-password',
    'rememberMe',
    'at-login',
    'at-forgot-password',
    'authenticateWebAuthnButton',
    'social-kurumsal',
    'at-register-link',
    'at-locale-tr',
    'at-locale-en',
  ]

  const visitedForward = [browser.activeId]
  for (let i = 1; i < expectedSequence.length; i += 1) {
    visitedForward.push(browser.pressTab())
  }
  assert.deepEqual(visitedForward, expectedSequence)
  assert.equal(browser.document.documentElement.getAttribute('data-at-focus'), 'keyboard')

  // Next Tab wraps naturally back to the first interactive control without visiting hidden fields.
  assert.equal(browser.pressTab(), 'username')

  // Shift+Tab walks the exact reverse natural order, ending back on 'username'.
  const visitedBackward = []
  for (let i = expectedSequence.length - 1; i >= 0; i -= 1) {
    visitedBackward.push(browser.pressTab({shift: true}))
  }
  assert.deepEqual(visitedBackward, [...expectedSequence.slice(1).reverse(), 'username'])
  assert.equal(browser.activeId, 'username')

  // Operate controls and complete login using ONLY the keyboard.
  browser.typeText(account.email)
  assert.equal(browser.pressTab(), 'password')
  browser.typeText(secret)

  // Toggle password visibility via keyboard Space without submitting the form.
  assert.equal(browser.pressTab(), 'password-show-password')
  browser.pressSpace()
  assert.equal(browser.document.getElementById('password').type, 'text')
  browser.pressEnter()
  assert.equal(browser.document.getElementById('password').type, 'password')
  assert.equal(sandboxA.keycloak.postCount, 0)

  // Toggle Remember me via Space, then submit directly from the keyboard with Enter.
  assert.equal(browser.pressTab(), 'rememberMe')
  browser.pressSpace()
  assert.equal(browser.document.getElementById('rememberMe').checked, true)
  browser.pressEnter()

  await pendingLogin

  assert.equal(sandboxA.keycloak.postCount, 1)
  assert.deepEqual(sandboxA.app.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(sandboxA.app.identity, {issuer, subject: account.subject})
  assert.equal(JSON.stringify(states).includes(secret), false)
  assert.equal(JSON.stringify(sandboxA.keycloak.events).includes(secret), false)
  sandboxA.app.close()
})

test('ID-62-B hata sonrasında odak değişimi belge başına kaçmaz', async () => {
  const sandboxB = createId62Sandbox('id-62-b')
  const rightSecret = 'Dogru-Parola-62!'
  const wrongSecret = 'Yanlis-Parola-62!'
  const account = sandboxB.keycloak.registerVerifiedUser('klavye-b@example.test', rightSecret)

  // Confirm isolation from ID-62-A.
  assert.equal(sandboxB.keycloak.users.has('klavye-a@example.test'), false)
  assert.equal(sandboxB.keycloak.postCount, 0)

  const pendingLogin = sandboxB.app.login()
  await sandboxB.browser.waitUntilOpened()

  const {browser} = sandboxB
  assert.equal(browser.activeId, 'username')

  // 1) Client-side empty submission from #at-login via keyboard Enter: focus moves to #username, never BODY.
  while (browser.activeId !== 'at-login') browser.pressTab()
  browser.pressEnter()
  assert.equal(sandboxB.keycloak.postCount, 0)
  assert.notEqual(browser.activeId, 'BODY')
  assert.notEqual(browser.activeId, 'HTML')
  assert.equal(browser.activeId, 'username')
  assert.equal(browser.document.getElementById('username').getAttribute('aria-invalid'), 'true')
  assert.equal(browser.document.getElementById('username').getAttribute('aria-describedby'), 'input-error-username')
  assert.equal(browser.document.getElementById('at-login').disabled, false)

  // 2) Fill username right where focus landed and press Enter with empty password: focus moves to #password, never BODY.
  browser.typeText(account.email)
  browser.pressEnter()
  assert.equal(sandboxB.keycloak.postCount, 0)
  assert.notEqual(browser.activeId, 'BODY')
  assert.equal(browser.activeId, 'password')
  assert.equal(browser.document.getElementById('username').getAttribute('aria-invalid'), null)
  assert.equal(browser.document.getElementById('password').getAttribute('aria-invalid'), 'true')
  assert.equal(browser.document.getElementById('password').getAttribute('aria-describedby'), 'input-error-password')

  // 3) Server-side password verification failure via Space on #at-login:
  //    During submit #at-login stays focusable (aria-disabled="true", disabled=false), and on the returned error page
  //    focus lands on the errored field instead of escaping to document.body.
  browser.typeText(wrongSecret)
  while (browser.activeId !== 'at-login') browser.pressTab()
  browser.pressSpace()

  assert.equal(sandboxB.keycloak.postCount, 1)
  assert.equal(browser.lastSubmitSnapshot.submitterDisabled, false)
  assert.equal(browser.lastSubmitSnapshot.submitterAriaDisabled, 'true')
  assert.equal(browser.lastSubmitSnapshot.activeAtSubmitId, 'at-login')
  assert.notEqual(browser.activeId, 'BODY')
  assert.notEqual(browser.activeId, 'HTML')
  assert.equal(browser.activeId, 'username')
  assert.equal(browser.document.getElementById('username').getAttribute('aria-invalid'), 'true')
  assert.equal(browser.document.getElementById('username').getAttribute('aria-describedby'), 'input-error-username')
  assert.equal(browser.document.getElementById('password').value, '')

  // 4) Second-step (usernameHidden) server error & global error alert also never drop focus to document.body.
  const hiddenDoc = buildLoginDocument({
    locale: 'tr',
    usernameHidden: true,
    attemptedUsername: account.email,
    fieldErrors: {username: loginMessages.tr.invalidUserMessage},
  })
  assert.equal(hiddenDoc.activeElement?.id, 'password')
  assert.equal(hiddenDoc.getElementById('password').getAttribute('aria-invalid'), 'true')

  const alertDoc = buildLoginDocument({
    locale: 'tr',
    globalError: loginMessages.tr.expiredActionMessage,
  })
  assert.notEqual(alertDoc.activeElement, alertDoc.body)
  assert.equal(alertDoc.activeElement?.id, 'username')

  // 5) Button-styled links (social provider) and passkey button activate with keyboard Space without losing focus to BODY.
  const actionDoc = buildLoginDocument({locale: 'tr'})
  const navigated = []
  actionDoc.onNavigate = href => navigated.push(href)
  const passkeyBtn = actionDoc.getElementById('authenticateWebAuthnButton')
  passkeyBtn.focus()
  passkeyBtn.click()
  assert.equal(passkeyBtn.getAttribute('data-passkey-triggered'), 'true')
  assert.equal(actionDoc.activeElement, passkeyBtn)

  const socialBtn = actionDoc.getElementById('social-kurumsal')
  socialBtn.focus()
  socialBtn.dispatchEvent(new TestEvent('keydown', {bubbles: true, cancelable: true, key: ' '}))
  assert.equal(navigated.length, 1)
  assert.equal(actionDoc.activeElement, socialBtn)

  // 6) Retry right from the post-error focused flow using only the keyboard and succeed.
  assert.equal(browser.pressTab(), 'password')
  browser.typeText(rightSecret)
  while (browser.activeId !== 'at-login') browser.pressTab()
  browser.pressEnter()

  await pendingLogin

  assert.equal(sandboxB.keycloak.postCount, 2)
  assert.deepEqual(sandboxB.app.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(sandboxB.app.identity, {issuer, subject: account.subject})
  assert.equal(JSON.stringify(sandboxB.keycloak.events).includes(wrongSecret), false)
  assert.equal(JSON.stringify(sandboxB.keycloak.events).includes(rightSecret), false)
  sandboxB.app.close()
})

test('Giriş teması şablonları doğal odak sırasını ve görsel katman ayrımını korur', () => {
  assert.equal(themeProperties.scripts, 'js/identity-focus.js js/identity-form.js js/passwordVisibility.js js/identity-announce.js')

  const ftlFiles = readdirSync(new URL('../theme/login/', import.meta.url)).filter(name => name.endsWith('.ftl'))
  assert.ok(ftlFiles.includes('login.ftl'))
  assert.ok(ftlFiles.includes('passkeys.ftl'))
  assert.ok(ftlFiles.includes('login-otp.ftl'))
  assert.ok(ftlFiles.includes('login-passkeys-conditional-authenticate.ftl'))

  const stripComments = text => text.replace(/<#--[\s\S]*?-->/g, '')

  for (const file of ftlFiles) {
    const content = stripComments(read(`theme/login/${file}`))
    assert.doesNotMatch(content, /tabindex="\s*[1-9]\d*\s*"/, `${file} must not declare a positive tabindex`)
    assert.doesNotMatch(content, /onsubmit="[^"]*\.disabled\s*=\s*true/, `${file} must not disable the focused submitter`)
  }

  const passkeysMarkup = stripComments(read('theme/login/passkeys.ftl'))
  assert.match(passkeysMarkup, /<button id="authenticateWebAuthnButton" type="button"/)
  assert.doesNotMatch(passkeysMarkup, /href="#"/)

  const otpMarkup = stripComments(read('theme/login/login-otp.ftl'))
  assert.match(otpMarkup, /<button type="button" id="kc-otp-credential-/)
  assert.doesNotMatch(otpMarkup, /<div id="kc-otp-credential-[^>]*onclick=/)

  const headlessSource = read('headless.mjs')
  assert.doesNotMatch(headlessSource, /document\.|querySelector|at-c-login/)
})

test('Kullanıcı alanı yoksa geçiş anahtarı düğmesi açılır', () => {
  const page = read('theme/login/login-passkeys-conditional-authenticate.ftl')
  const start = page.indexOf('(available) => {')
  const callback = page.slice(start, page.indexOf('}));', start) + 1)
  for (const form of [null, {querySelector: () => null}]) {
    const panel = {style: {display:'none'}}
    let focused = false
    const document = {getElementById: id => id === 'at-form-login' ? form : panel}
    const authButton = {focus() { focused = true }}
    vm.runInNewContext('(' + callback + ')(true)', {document, authButton})
    assert.equal(panel.style.display, 'block')
    assert.ok(focused)
  }
})
