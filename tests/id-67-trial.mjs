// ID-67 trial space: local Keycloak theme server, browser history, and Idpass entry point.
import assert from 'node:assert/strict'
import vm from 'node:vm'
import {Idpass} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'
import {loginMessages, origin, read, realm, returnTo, themeProperties} from './id-67-fixtures.mjs'
import {
  HTMLFormElement,
  HTMLInputElement,
  TrialDocument,
  TrialElement,
  TrialEvent,
  TrialMutationObserver,
  TrialWindow,
} from './id-67-dom.mjs'

// Parses `<@field.password ...>` macro calls directly from theme/login/*.ftl templates.
function extractPasswordFieldsFromTemplate(templateName, locale) {
  const source = read(`theme/login/${templateName}`)
  const msg = loginMessages[locale]
  const seen = new Set()
  const fields = []
  for (const match of source.matchAll(/<@field\.password\s+([^>]*?)\/?>/g)) {
    const raw = match[1]
    const name = raw.match(/\bname="([^"]+)"/)?.[1]
    if (!name || seen.has(name)) continue
    seen.add(name)
    const labelKey = raw.match(/\blabel=msg\("([^"]+)"\)/)?.[1] ?? 'password'
    const autocomplete = raw.match(/\bautocomplete="([^"]+)"/)?.[1] ?? 'off'
    fields.push({
      name,
      label: msg[labelKey] ?? labelKey,
      autocomplete,
    })
  }
  return fields
}

// Renders Keycloak 26.8 login theme screens from theme/login/ files in an isolated VM context.
class LocalKeycloakThemeServer {
  #logs

  constructor(logs) {
    this.#logs = logs
  }

  resolveLocale(requested) {
    return requested && realm.supportedLocales.includes(requested) ? requested : realm.defaultLocale
  }

  // Matches keycloak.v2/login/field.ftl <#macro password>.
  appendPasswordField(doc, parent, {name, label, autocomplete, msg, omitInitialAriaLabel = false}) {
    const group = new TrialElement(doc, 'div', {class: themeProperties.kcFormGroupClass})
    const labelEl = new TrialElement(doc, 'label', {for: name, class: themeProperties.kcFormLabelClass})
    labelEl.textContent = label
    group.appendChild(labelEl)

    const inputGroup = new TrialElement(doc, 'div', {class: themeProperties.kcInputGroup})
    const fillItem = new TrialElement(doc, 'div', {
      class: `${themeProperties.kcInputGroupItemClass} ${themeProperties.kcFill}`,
    })
    const control = new TrialElement(doc, 'span', {class: themeProperties.kcInputClass})
    const input = new HTMLInputElement(doc, {
      id: name,
      name,
      value: '',
      type: 'password',
      autocomplete,
    })
    control.appendChild(input)
    fillItem.appendChild(control)
    inputGroup.appendChild(fillItem)

    const toggleItem = new TrialElement(doc, 'div', {class: themeProperties.kcInputGroupItemClass})
    const buttonAttrs = {
      id: `${name}-show-password`,
      type: 'button',
      class: themeProperties.kcFormPasswordVisibilityButtonClass,
      'aria-controls': name,
      'data-password-toggle': '',
      'data-icon-show': themeProperties.kcFormPasswordVisibilityIconShow,
      'data-icon-hide': themeProperties.kcFormPasswordVisibilityIconHide,
      'data-label-show': msg.showPassword,
      'data-label-hide': msg.hidePassword,
    }
    if (!omitInitialAriaLabel) {
      buttonAttrs['aria-label'] = msg.showPassword
    }
    const button = new TrialElement(doc, 'button', buttonAttrs)
    const icon = new TrialElement(doc, 'i', {
      class: themeProperties.kcFormPasswordVisibilityIconShow,
      'aria-hidden': 'true',
    })
    button.appendChild(icon)
    toggleItem.appendChild(button)
    inputGroup.appendChild(toggleItem)

    group.appendChild(inputGroup)
    group.appendChild(new TrialElement(doc, 'div', {id: `input-error-container-${name}`}))
    parent.appendChild(group)
  }

  renderScreen(templateName, locale = 'tr', options = {}) {
    const lang = this.resolveLocale(locale)
    const msg = loginMessages[lang]
    const pageId = templateName.replace(/\.ftl$/, '')
    const doc = new TrialDocument(lang, pageId)
    const win = new TrialWindow(doc)

    const main = new TrialElement(doc, 'main', {class: themeProperties.kcLoginMain})
    doc.body.appendChild(main)

    const formId =
      templateName === 'register.ftl'
        ? 'kc-register-form'
        : templateName === 'login-update-password.ftl'
          ? 'kc-passwd-update-form'
          : templateName === 'login-reset-password.ftl'
            ? 'at-reset-password-form'
            : 'at-form-login'

    const formAttrs = {
      id: formId,
      class: themeProperties.kcFormClass,
      action: `${origin}/realms/${realm.realm}/login-actions/authenticate?page=${encodeURIComponent(templateName)}`,
      method: 'post',
      novalidate: 'novalidate',
    }
    if (templateName === 'login.ftl') {
      formAttrs['data-at-required'] = 'username password'
      formAttrs['data-at-empty-username'] = msg.atEmptyEmail
      formAttrs['data-at-empty-password'] = msg.atEmptyPassword
    }

    const form = new HTMLFormElement(doc, formAttrs)
    main.appendChild(form)

    if (templateName === 'login.ftl' || templateName === 'login-reset-password.ftl') {
      const userGroup = new TrialElement(doc, 'div', {class: themeProperties.kcFormGroupClass})
      const control = new TrialElement(doc, 'span', {class: themeProperties.kcInputClass})
      const usernameInput = new HTMLInputElement(doc, {
        id: 'username',
        name: 'username',
        type: 'text',
        value: options.usernameValue ?? '',
        autocomplete: 'username',
      })
      control.appendChild(usernameInput)
      userGroup.appendChild(control)
      userGroup.appendChild(new TrialElement(doc, 'div', {id: 'input-error-container-username'}))
      form.appendChild(userGroup)
    } else if (templateName === 'register.ftl') {
      for (const fieldName of ['email', 'firstName', 'lastName']) {
        form.appendChild(
          new HTMLInputElement(doc, {
            id: fieldName,
            name: fieldName,
            type: fieldName === 'email' ? 'email' : 'text',
            value: options[fieldName] ?? '',
          })
        )
      }
    }

    const passwordFields = extractPasswordFieldsFromTemplate(templateName, lang)
    for (const field of passwordFields) {
      this.appendPasswordField(doc, form, {
        ...field,
        msg,
        omitInitialAriaLabel: Boolean(options.omitInitialAriaLabel),
      })
    }

    const submitButton = new TrialElement(doc, 'button', {
      id: templateName === 'login.ftl' ? 'at-login' : 'kc-submit',
      name: 'login',
      type: 'submit',
      class: `${themeProperties.kcButtonPrimaryClass} ${themeProperties.kcButtonBlockClass}`,
    })
    submitButton.textContent = msg.doLogIn
    form.appendChild(submitButton)

    if (templateName === 'login.ftl') {
      if (realm.resetPasswordAllowed) {
        const forgotLink = new TrialElement(doc, 'a', {
          id: 'at-forgot-password',
          href: `${origin}/realms/${realm.realm}/login-actions/reset-credentials?ui_locales=${lang}`,
        })
        forgotLink.textContent = msg.doForgotPassword
        form.appendChild(forgotLink)
      }
      if (realm.registrationAllowed) {
        const registerLink = new TrialElement(doc, 'a', {
          id: 'at-register-link',
          href: `${origin}/realms/${realm.realm}/login-actions/registration?ui_locales=${lang}`,
        })
        registerLink.textContent = msg.doRegister
        main.appendChild(registerLink)
      }
    } else {
      const backLink = new TrialElement(doc, 'a', {
        id: 'at-back-to-login',
        href: `${origin}/realms/${realm.realm}/protocol/openid-connect/auth?client_id=${realm.clients[0].clientId}&redirect_uri=${encodeURIComponent(returnTo)}&ui_locales=${lang}`,
      })
      backLink.textContent = msg.backToLogin
      form.appendChild(backLink)
    }

    const otherLocale = lang === 'tr' ? 'en' : 'tr'
    const localeLink = new TrialElement(doc, 'a', {
      id: `at-locale-${otherLocale}`,
      class: 'at-locale__link',
      href: `${origin}/realms/${realm.realm}/login-actions/authenticate?page=${encodeURIComponent(templateName)}&ui_locales=${otherLocale}`,
    })
    localeLink.textContent = otherLocale === 'en' ? 'English' : 'Türkçe'
    main.appendChild(localeLink)

    const logs = this.#logs
    const safeConsole = {
      log: (...args) => logs.push(args.join(' ')),
      info: (...args) => logs.push(args.join(' ')),
      warn: (...args) => logs.push(args.join(' ')),
      error: (...args) => logs.push(args.join(' ')),
    }

    const context = vm.createContext({
      window: win,
      document: doc,
      console: safeConsole,
      Event: TrialEvent,
      MutationObserver: TrialMutationObserver,
      HTMLFormElement,
      HTMLInputElement,
      requestAnimationFrame: win.requestAnimationFrame,
    })

    // Runs scripts declared in theme/login/theme.properties AND the module script in template.ftl.
    const declaredScripts = themeProperties.scripts.split(/\s+/).filter(Boolean)
    for (const scriptPath of declaredScripts) {
      vm.runInContext(read(`theme/login/resources/${scriptPath}`), context, {filename: scriptPath})
    }
    const templateSource = read('theme/login/template.ftl')
    if (templateSource.includes('/js/passwordVisibility.js')) {
      vm.runInContext(read('theme/login/resources/js/passwordVisibility.js'), context, {
        filename: 'js/passwordVisibility.js',
      })
    }

    return {templateName, locale: lang, document: doc, window: win}
  }
}

class TrialBrowser {
  #server
  current = null
  history = []
  submissions = []

  constructor(server) {
    this.#server = server
  }

  visit = (urlString, renderOptions = {}) => {
    if (this.current) {
      this.current.window.dispatchWindowEvent('beforeunload')
      this.current.window.dispatchWindowEvent('pagehide', {persisted: true})
      this.history.push(this.current)
    }

    const url = new URL(urlString)
    const locale = url.searchParams.get('ui_locales') ?? 'tr'
    let templateName = url.searchParams.get('page')
    if (!templateName) {
      if (url.pathname.includes('reset-credentials') || url.pathname.endsWith('/forgot-credentials')) {
        templateName = 'login-reset-password.ftl'
      } else if (url.pathname.includes('registration')) {
        templateName = 'register.ftl'
      } else {
        templateName = 'login.ftl'
      }
    }

    const page = this.#server.renderScreen(templateName, locale, renderOptions)
    this.#attachPageHandlers(page)
    this.current = page
    page.window.dispatchWindowEvent('pageshow', {persisted: false})
    return page
  }

  openTemplate(templateName, locale = 'tr', renderOptions = {}) {
    const url = `${origin}/realms/${realm.realm}/login-actions/authenticate?page=${encodeURIComponent(templateName)}&ui_locales=${encodeURIComponent(locale)}`
    return this.visit(url, renderOptions)
  }

  back() {
    assert.ok(this.history.length > 0, 'navigation history must have a previous screen')
    if (this.current) {
      this.current.window.dispatchWindowEvent('pagehide', {persisted: true})
    }
    const restored = this.history.pop()
    this.#attachPageHandlers(restored)
    this.current = restored
    restored.window.dispatchWindowEvent('pageshow', {persisted: true})
    return restored
  }

  #attachPageHandlers(page) {
    page.document.onNavigate = href => this.visit(href)
    page.document.onFormSubmit = submission => {
      this.submissions.push(submission)
    }
  }
}

// Isolated trial space for ID-67 ("id-67"). Each trial owns separate server, browser, VM, logs, and Idpass instance.
export class Id67TrialSpace {
  scope = 'id-67'
  example
  logs = []
  server
  browser
  app

  constructor(example, settings = {}) {
    this.example = example
    this.server = new LocalKeycloakThemeServer(this.logs)
    this.browser = new TrialBrowser(this.server)
    const adapter = this.#createKeycloakAdapter()
    this.app = settings.frappeBoot
      ? fromFrappe(adapter, settings.frappeBoot, {returnTo, navigate: this.browser.visit})
      : new Idpass(adapter, {returnTo, navigate: this.browser.visit, locale: settings.locale})
  }

  #createKeycloakAdapter() {
    let initialized = false
    const browser = this.browser
    return {
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, returnTo)
        initialized = true
        return false
      },
      async createLoginUrl(options = {}) {
        assert.equal(initialized, true)
        const url = new URL(`${origin}/realms/${realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', realm.clients[0].clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('code_challenge_method', 'S256')
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        return url.href
      },
      async login(options = {}) {
        browser.visit(await this.createLoginUrl(options))
      },
      async register(options = {}) {
        const url = new URL(`${origin}/realms/${realm.realm}/login-actions/registration`)
        url.searchParams.set('client_id', realm.clients[0].clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        browser.visit(url.href)
      },
    }
  }

  close() {
    this.app.close()
  }
}
