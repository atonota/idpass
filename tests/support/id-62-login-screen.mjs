// Renders the Keycloak login screen from the theme sources and computes the browser Tab order.
import vm from 'node:vm'
import {EventTargetNode, TestDocument, TestElement, TestEvent} from './id-62-dom.mjs'
import {loginMessages, origin, read, realm, themeProperties} from './id-62-fixtures.mjs'

// Renders the real structure of theme/login/template.ftl + theme/login/login.ftl and runs theme.properties scripts.
export function buildLoginDocument({
  locale = 'tr',
  usernameValue = '',
  usernameHidden = false,
  attemptedUsername = '',
  fieldErrors = {},
  globalError = null,
  rememberMe = true,
  passkeyConditional = true,
  socialProviders = [{alias: 'kurumsal', displayName: 'Kurumsal SSO', loginUrl: `${origin}/broker/kurumsal/login`}],
  registrationAllowed = true,
  resetPasswordAllowed = true,
} = {}) {
  const msg = loginMessages[locale]
  const doc = new TestDocument(locale)
  doc.body.setAttribute('data-page-id', 'login-login')

  const outer = new TestElement(doc, 'div', {class: themeProperties.kcLogin})
  const container = new TestElement(doc, 'div', {class: themeProperties.kcLoginContainer})
  const main = new TestElement(doc, 'main', {class: themeProperties.kcLoginMain})
  outer.appendChild(container)
  container.appendChild(main)
  doc.body.appendChild(outer)

  const header = new TestElement(doc, 'div', {class: themeProperties.kcLoginMainHeader})
  const h1 = new TestElement(doc, 'h1', {id: 'at-page-title', class: themeProperties.kcLoginMainTitle})
  h1.textContent = msg.loginAccountTitle
  header.appendChild(h1)
  main.appendChild(header)

  const mainBody = new TestElement(doc, 'div', {class: themeProperties.kcLoginMainBody})
  main.appendChild(mainBody)

  if (usernameHidden && attemptedUsername) {
    const attempted = new TestElement(doc, 'div', {class: 'at-attempted'})
    const restart = new TestElement(doc, 'a', {
      id: 'reset-login',
      class: 'at-attempted__restart',
      href: `${origin}/realms/${realm.realm}/login-actions/restart`,
      'data-at-standalone': '',
    })
    restart.textContent = msg.restartLoginTooltip
    attempted.appendChild(restart)
    mainBody.appendChild(attempted)
  }

  const hasFieldError = Boolean(fieldErrors.username || fieldErrors.password)
  if (!hasFieldError && globalError) {
    const alert = new TestElement(doc, 'div', {
      id: 'at-global-alert',
      class: `${themeProperties.kcAlertClass} at-m-danger`,
      role: 'alert',
    })
    const summary = new TestElement(doc, 'span', {class: `${themeProperties.kcAlertTitleClass} at-feedback-text`})
    summary.textContent = globalError
    alert.appendChild(summary)
    mainBody.appendChild(alert)
  }

  // Matches login.ftl empty-username remapping and error routing.
  let atLoginError = fieldErrors.username || fieldErrors.password || ''
  if (atLoginError && !usernameValue && !usernameHidden) {
    atLoginError = msg.atEmptyEmail
  }

  const form = new TestElement(doc, 'form', {
    id: 'at-form-login',
    class: themeProperties.kcFormClass,
    action: `${origin}/realms/${realm.realm}/login-actions/authenticate`,
    method: 'post',
    novalidate: 'novalidate',
    'data-at-required': 'username password',
    'data-at-empty-username': msg.atEmptyEmail,
    'data-at-empty-password': msg.atEmptyPassword,
  })
  mainBody.appendChild(form)

  if (!usernameHidden) {
    form.appendChild(
      createFieldInput(doc, {
        name: 'username',
        label: msg.email,
        value: usernameValue,
        error: atLoginError,
        autofocus: true,
        autocomplete: passkeyConditional ? 'username webauthn' : 'username',
      })
    )
    form.appendChild(
      createFieldPassword(doc, {
        name: 'password',
        label: msg.password,
        error: '',
        autofocus: false,
        msg,
        rememberMe,
      })
    )
  } else {
    // Matches account-field.ftl: hidden wrapper + tabindex="-1" so keyboard Tab never enters it.
    if (attemptedUsername) {
      const hiddenAccount = new TestElement(doc, 'div', {
        class: 'at-account-username',
        hidden: true,
        'aria-hidden': 'true',
      })
      hiddenAccount.appendChild(
        new TestElement(doc, 'input', {
          type: 'text',
          id: 'at-account-username',
          value: attemptedUsername,
          autocomplete: 'username',
          tabindex: '-1',
        })
      )
      form.appendChild(hiddenAccount)
    }
    form.appendChild(
      createFieldPassword(doc, {
        name: 'password',
        label: msg.password,
        error: atLoginError,
        autofocus: true,
        msg,
        rememberMe: false,
      })
    )
  }

  form.appendChild(new TestElement(doc, 'input', {type: 'hidden', id: 'id-hidden-input', name: 'credentialId'}))

  const actionsGroup = new TestElement(doc, 'div', {class: themeProperties.kcFormGroupClass})
  const loginButton = new TestElement(doc, 'button', {
    id: 'at-login',
    name: 'login',
    type: 'submit',
    class: `${themeProperties.kcButtonPrimaryClass} ${themeProperties.kcButtonBlockClass}`,
  })
  loginButton.textContent = msg.doLogIn
  actionsGroup.appendChild(loginButton)
  form.appendChild(actionsGroup)

  if (resetPasswordAllowed) {
    const forgotP = new TestElement(doc, 'p', {class: 'at-forgot'})
    const forgotLink = new TestElement(doc, 'a', {
      id: 'at-forgot-password',
      href: `${origin}/realms/${realm.realm}/login-actions/reset-credentials`,
      'data-at-standalone': '',
    })
    forgotLink.textContent = msg.doForgotPassword
    forgotP.appendChild(forgotLink)
    form.appendChild(forgotP)
  }

  if (passkeyConditional) {
    const passkeyButton = new TestElement(doc, 'button', {
      id: 'authenticateWebAuthnButton',
      type: 'button',
      class: `${themeProperties.kcButtonSecondaryClass} ${themeProperties.kcButtonBlockClass} ${themeProperties.kcMarginTopClass}`,
    })
    passkeyButton.textContent = msg['webauthn-doAuthenticate']
    passkeyButton.addEventListener('click', () => {
      passkeyButton.setAttribute('data-passkey-triggered', 'true')
    })
    mainBody.appendChild(passkeyButton)
  }

  const footer = new TestElement(doc, 'div', {class: themeProperties.kcLoginMainFooter})
  mainBody.appendChild(footer)

  if (socialProviders.length) {
    const socialWrap = new TestElement(doc, 'div', {id: 'at-social-providers'})
    for (const provider of socialProviders) {
      const socialLink = new TestElement(doc, 'a', {
        id: `social-${provider.alias}`,
        'data-once-link': '',
        'data-disabled-class': themeProperties.kcFormSocialAccountListButtonDisabledClass,
        class: themeProperties.kcFormSocialAccountListButtonClass,
        href: provider.loginUrl,
      })
      socialLink.textContent = msg.signInWithProvider.replace('{0}', provider.displayName)
      socialWrap.appendChild(socialLink)
    }
    footer.appendChild(socialWrap)
  }

  if (registrationAllowed) {
    const regWrap = new TestElement(doc, 'div', {id: 'at-registration'})
    const regLink = new TestElement(doc, 'a', {
      id: 'at-register-link',
      href: `${origin}/realms/${realm.realm}/login-actions/registration`,
    })
    regLink.textContent = msg.doRegister
    regWrap.appendChild(regLink)
    footer.appendChild(regWrap)
  }

  const localeNav = new TestElement(doc, 'nav', {class: 'at-locale', 'aria-label': msg.atLocaleLabel})
  const orderedLocales = locale === 'tr' ? ['tr', 'en'] : ['en', 'tr']
  for (const tag of orderedLocales) {
    const localeLink = new TestElement(doc, 'a', {
      id: `at-locale-${tag}`,
      class: 'at-locale__link',
      href: `${origin}/realms/${realm.realm}/login-actions/authenticate?kc_locale=${tag}`,
      lang: tag,
      hreflang: tag,
      ...(tag === locale ? {'aria-current': 'true'} : {}),
    })
    localeLink.textContent = tag === 'tr' ? 'Türkçe' : 'English'
    localeNav.appendChild(localeLink)
  }
  // template.ftl opens the card with the language choice, before the title.
  main.prepend(localeNav)

  // Wire passwordVisibility.js and data-once-link behavior from template.ftl, plus all scripts in theme.properties.
  for (const toggleButton of doc.querySelectorAll('[data-password-toggle]')) {
    toggleButton.onclick = () => {
      const target = doc.getElementById(toggleButton.getAttribute('aria-controls'))
      if (target.type === 'password') {
        target.type = 'text'
        toggleButton.setAttribute('aria-label', toggleButton.dataset.labelHide)
      } else {
        target.type = 'password'
        toggleButton.setAttribute('aria-label', toggleButton.dataset.labelShow)
      }
    }
  }

  doc.addEventListener('click', event => {
    const link = event.target?.closest?.('a[data-once-link]')
    if (!link) return
    if (link.getAttribute('aria-disabled') === 'true') {
      event.preventDefault()
      return
    }
    link.setAttribute('role', 'link')
    link.setAttribute('aria-disabled', 'true')
  })

  const win = new EventTargetNode()
  win.document = doc
  win.requestAnimationFrame = fn => fn()
  win.getComputedStyle = el => ({
    display: el.style?.display || 'block',
    visibility: el.style?.visibility || 'visible',
  })

  const scriptPaths = themeProperties.scripts.split(/\s+/).filter(Boolean)
  const sandbox = vm.createContext({
    setTimeout: fn => fn(),
    window: win,
    document: doc,
    Event: TestEvent,
    requestAnimationFrame: win.requestAnimationFrame,
  })
  for (const relPath of scriptPaths) {
    const code = read(`theme/login/resources/${relPath}`)
    vm.runInContext(code, sandbox, {filename: relPath})
  }

  return doc
}

function createFieldInput(doc, {name, label, value, error, autofocus, autocomplete}) {
  const group = new TestElement(doc, 'div', {class: themeProperties.kcFormGroupClass})
  const labelEl = new TestElement(doc, 'label', {for: name, class: themeProperties.kcFormLabelClass})
  labelEl.textContent = label
  group.appendChild(labelEl)

  const control = new TestElement(doc, 'span', {
    class: `${themeProperties.kcInputClass}${error ? ' ' + themeProperties.kcError : ''}`,
  })
  const input = new TestElement(doc, 'input', {
    id: name,
    name,
    value,
    type: 'text',
    autocomplete,
    ...(autofocus ? {autofocus: true} : {}),
    ...(error ? {'aria-invalid': 'true'} : {}),
  })
  control.appendChild(input)
  group.appendChild(control)
  group.appendChild(createErrorContainer(doc, name, error))
  return group
}

function createFieldPassword(doc, {name, label, error, autofocus, msg, rememberMe}) {
  const group = new TestElement(doc, 'div', {class: themeProperties.kcFormGroupClass})
  const labelEl = new TestElement(doc, 'label', {for: name, class: themeProperties.kcFormLabelClass})
  labelEl.textContent = label
  group.appendChild(labelEl)

  const inputGroup = new TestElement(doc, 'div', {class: themeProperties.kcInputGroup})
  const control = new TestElement(doc, 'span', {
    class: `${themeProperties.kcInputClass}${error ? ' ' + themeProperties.kcError : ''}`,
  })
  const input = new TestElement(doc, 'input', {
    id: name,
    name,
    value: '',
    type: 'password',
    autocomplete: 'current-password',
    ...(autofocus ? {autofocus: true} : {}),
    ...(error ? {'aria-invalid': 'true'} : {}),
  })
  control.appendChild(input)
  inputGroup.appendChild(control)

  const toggle = new TestElement(doc, 'button', {
    id: `${name}-show-password`,
    type: 'button',
    class: themeProperties.kcFormPasswordVisibilityButtonClass,
    'aria-label': msg.showPassword,
    'aria-controls': name,
    'data-password-toggle': '',
    'data-label-show': msg.showPassword,
    'data-label-hide': msg.hidePassword,
  })
  const icon = new TestElement(doc, 'i', {'aria-hidden': 'true'})
  toggle.appendChild(icon)
  inputGroup.appendChild(toggle)
  group.appendChild(inputGroup)

  if (rememberMe) {
    const checkWrap = new TestElement(doc, 'div', {class: themeProperties.kcCheckboxClass})
    const checkLabel = new TestElement(doc, 'label', {for: 'rememberMe', class: themeProperties.kcCheckboxClass})
    checkLabel.appendChild(
      new TestElement(doc, 'input', {
        id: 'rememberMe',
        name: 'rememberMe',
        type: 'checkbox',
        class: themeProperties.kcCheckboxInputClass,
      })
    )
    const span = new TestElement(doc, 'span', {class: themeProperties.kcCheckboxLabelClass})
    span.textContent = msg.rememberMe
    checkLabel.appendChild(span)
    checkWrap.appendChild(checkLabel)
    group.appendChild(checkWrap)
  }

  group.appendChild(createErrorContainer(doc, name, error))
  return group
}

function createErrorContainer(doc, name, error) {
  const container = new TestElement(doc, 'div', {id: `input-error-container-${name}`})
  if (error) {
    const helper = new TestElement(doc, 'div', {class: themeProperties.kcFormHelperTextClass, 'aria-live': 'polite'})
    const list = new TestElement(doc, 'div', {class: themeProperties.kcInputHelperTextClass})
    const item = new TestElement(doc, 'div', {
      id: `input-error-${name}`,
      class: `${themeProperties.kcInputHelperTextItemClass} ${themeProperties.kcError}`,
    })
    const span = new TestElement(doc, 'span', {class: themeProperties.kcInputErrorMessageClass})
    span.textContent = error
    item.appendChild(span)
    list.appendChild(item)
    helper.appendChild(list)
    container.appendChild(helper)
  }
  return container
}

// Browser-standard sequential keyboard navigation order (honoring positive tabindex first if any existed).
export function computeTabSequence(doc) {
  const candidates = doc.querySelectorAll('input, select, textarea, button, a[href], [tabindex]')
  const positive = []
  const natural = []
  for (const el of candidates) {
    if (el.disabled || el.type === 'hidden') continue
    if (el.closest('[hidden], [aria-hidden="true"]')) continue
    let hiddenStyle = false
    let node = el
    while (node) {
      if (node.style?.display === 'none' || node.style?.visibility === 'hidden') {
        hiddenStyle = true
        break
      }
      node = node.parentElement
    }
    if (hiddenStyle) continue
    const rawTab = el.getAttribute('tabindex')
    const tabVal = rawTab === null ? 0 : Number.parseInt(rawTab, 10)
    if (Number.isNaN(tabVal) || tabVal < 0) continue
    if (tabVal > 0) positive.push({tabVal, el})
    else natural.push(el)
  }
  positive.sort((a, b) => a.tabVal - b.tabVal)
  return [...positive.map(entry => entry.el), ...natural]
}
