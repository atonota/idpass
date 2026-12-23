import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import vm from 'node:vm'
import {Idpass} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'

function parseProperties(path) {
  return Object.fromEntries(
    read(path)
      .split('\n')
      .filter(line => line && !line.startsWith('#') && line.includes('='))
      .map(line => [line.slice(0, line.indexOf('=')).trim(), line.slice(line.indexOf('=') + 1).trim()])
  )
}

const themeProperties = parseProperties('theme/login/theme.properties')
const loginMessages = {
  tr: parseProperties('theme/login/messages/messages_tr.properties'),
  en: parseProperties('theme/login/messages/messages_en.properties'),
}

class TrialClassList {
  #owner
  #tokens = new Set()

  constructor(owner, initial = '') {
    this.#owner = owner
    this.setFromString(initial)
  }

  setFromString(value) {
    this.#tokens = new Set(String(value || '').split(/\s+/).filter(Boolean))
  }

  toString() {
    return [...this.#tokens].join(' ')
  }

  add(...items) {
    for (const item of items) {
      if (item) this.#tokens.add(item)
    }
    this.#owner.syncClassAttribute()
  }

  remove(...items) {
    for (const item of items) this.#tokens.delete(item)
    this.#owner.syncClassAttribute()
  }

  contains(item) {
    return this.#tokens.has(item)
  }
}

class TrialEvent {
  type
  bubbles
  cancelable
  defaultPrevented = false
  propagationStopped = false
  immediatePropagationStopped = false
  target = null
  currentTarget = null

  constructor(type, init = {}) {
    this.type = type
    this.bubbles = Boolean(init.bubbles)
    this.cancelable = Boolean(init.cancelable)
    for (const [key, value] of Object.entries(init)) {
      if (!(key in this)) this[key] = value
    }
  }

  preventDefault() {
    if (this.cancelable) this.defaultPrevented = true
  }

  stopPropagation() {
    this.propagationStopped = true
  }

  stopImmediatePropagation() {
    this.immediatePropagationStopped = true
    this.propagationStopped = true
  }
}

function matchesToken(element, token) {
  if (!element || element.nodeType !== 1) return false
  if (token === '*') return true

  let rest = token
  const tagMatch = rest.match(/^[a-zA-Z0-9-]+/)
  if (tagMatch) {
    if (element.tagName !== tagMatch[0].toUpperCase()) return false
    rest = rest.slice(tagMatch[0].length)
  }

  for (const [, id] of rest.matchAll(/#([a-zA-Z0-9_-]+)/g)) {
    if (element.id !== id) return false
  }
  rest = rest.replace(/#[a-zA-Z0-9_-]+/g, '')

  for (const [, cls] of rest.matchAll(/\.([a-zA-Z0-9_-]+)/g)) {
    if (!element.classList.contains(cls)) return false
  }
  rest = rest.replace(/\.[a-zA-Z0-9_-]+/g, '')

  for (const [, attr, op, quoted, raw] of rest.matchAll(/\[([a-zA-Z0-9_:-]+)(?:([*^$]?=)"([^"]*)"|=([^\]]+))?\]/g)) {
    if (!op && raw === undefined) {
      if (!element.hasAttribute(attr)) return false
      continue
    }
    const actual = element.getAttribute(attr) ?? ''
    const expected = quoted ?? raw ?? ''
    if ((!op || op === '=') && actual !== expected) return false
    if (op === '*=' && !actual.includes(expected)) return false
    if (op === '^=' && !actual.startsWith(expected)) return false
    if (op === '$=' && !actual.endsWith(expected)) return false
  }
  return true
}

function matchesSingle(element, selector) {
  const parts = selector.trim().split(/\s+/).filter(Boolean)
  if (!parts.length) return false
  if (!matchesToken(element, parts[parts.length - 1])) return false
  let cursor = element.parentElement
  for (let i = parts.length - 2; i >= 0; i -= 1) {
    while (cursor && !matchesToken(cursor, parts[i])) cursor = cursor.parentElement
    if (!cursor) return false
    cursor = cursor.parentElement
  }
  return true
}

function matchesSelector(element, selectorGroup) {
  return selectorGroup
    .split(',')
    .map(part => part.trim())
    .filter(Boolean)
    .some(sel => matchesSingle(element, sel))
}

class EventNode {
  #listeners = new Map()

  addEventListener(type, listener, options = false) {
    const capture = typeof options === 'boolean' ? options : Boolean(options?.capture)
    const once = typeof options === 'object' && Boolean(options?.once)
    if (!this.#listeners.has(type)) this.#listeners.set(type, [])
    this.#listeners.get(type).push({listener, capture, once})
  }

  removeEventListener(type, listener, options = false) {
    const capture = typeof options === 'boolean' ? options : Boolean(options?.capture)
    const list = this.#listeners.get(type)
    if (!list) return
    this.#listeners.set(
      type,
      list.filter(item => !(item.listener === listener && item.capture === capture))
    )
  }

  invokeListeners(event, capturePhase) {
    const list = [...(this.#listeners.get(event.type) ?? [])]
    for (const entry of list) {
      if (entry.capture !== capturePhase) continue
      if (entry.once) this.removeEventListener(event.type, entry.listener, entry.capture)
      event.currentTarget = this
      entry.listener.call(this, event)
      if (event.immediatePropagationStopped) break
    }
  }
}

class TrialMutationObserver {
  static #observers = new WeakMap()

  static notify(target, attributeName) {
    const list = TrialMutationObserver.#observers.get(target) ?? []
    for (const entry of list) {
      if (!entry.filter || entry.filter.includes(attributeName)) {
        entry.callback([{type: 'attributes', target, attributeName}])
      }
    }
  }

  #callback

  constructor(callback) {
    this.#callback = callback
  }

  observe(target, options = {}) {
    if (!target || !options.attributes) return
    const list = TrialMutationObserver.#observers.get(target) ?? []
    list.push({callback: this.#callback, filter: options.attributeFilter ?? null})
    TrialMutationObserver.#observers.set(target, list)
  }
}

class TrialElement extends EventNode {
  nodeType = 1
  tagName
  ownerDocument
  parentElement = null
  children = []
  #attrs = new Map()
  #text = ''
  value = ''
  checked = false
  classList
  onclick = null

  constructor(ownerDocument, tagName, attrs = {}) {
    super()
    this.ownerDocument = ownerDocument
    this.tagName = tagName.toUpperCase()
    this.classList = new TrialClassList(this, attrs.class || '')
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === null || val === false) continue
      this.setAttribute(key, val === true ? '' : String(val))
    }
  }

  syncClassAttribute() {
    const cls = this.classList.toString()
    if (cls) this.#attrs.set('class', cls)
    else this.#attrs.delete('class')
  }

  get id() { return this.#attrs.get('id') ?? '' }
  set id(val) { this.setAttribute('id', String(val)) }

  get className() { return this.classList.toString() }
  set className(val) { this.setAttribute('class', String(val)) }

  get name() { return this.#attrs.get('name') ?? '' }

  get type() {
    if (this.tagName === 'INPUT') return (this.#attrs.get('type') ?? 'text').toLowerCase()
    if (this.tagName === 'BUTTON') return (this.#attrs.get('type') ?? 'submit').toLowerCase()
    return this.#attrs.get('type') ?? ''
  }

  set type(val) {
    this.setAttribute('type', String(val))
  }

  get disabled() { return this.#attrs.has('disabled') }
  set disabled(val) {
    if (val) this.#attrs.set('disabled', '')
    else this.#attrs.delete('disabled')
  }

  get offsetParent() {
    if (this.type === 'hidden' || this.#attrs.has('hidden')) return null
    return this.ownerDocument?.body ?? null
  }

  get dataset() {
    const data = {}
    for (const [key, val] of this.#attrs.entries()) {
      if (key.startsWith('data-')) {
        const prop = key.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase())
        data[prop] = val
      }
    }
    return data
  }

  get form() { return this.closest('form') }

  get textContent() {
    if (!this.children.length) return this.#text
    return this.#text + this.children.map(child => child.textContent).join('')
  }

  set textContent(val) {
    this.#text = String(val ?? '')
    for (const child of this.children) child.parentElement = null
    this.children = []
  }

  setAttribute(name, value) {
    const str = String(value)
    this.#attrs.set(name, str)
    if (name === 'class') this.classList.setFromString(str)
    if (name === 'value' && this.tagName === 'INPUT') this.value = str
    if (name === 'checked' && this.tagName === 'INPUT') this.checked = true
    TrialMutationObserver.notify(this, name)
  }

  getAttribute(name) {
    return this.#attrs.has(name) ? this.#attrs.get(name) : null
  }

  hasAttribute(name) {
    return this.#attrs.has(name)
  }

  removeAttribute(name) {
    this.#attrs.delete(name)
    if (name === 'class') this.classList.setFromString('')
    TrialMutationObserver.notify(this, name)
  }

  appendChild(child) {
    if (child.parentElement) {
      child.parentElement.children = child.parentElement.children.filter(c => c !== child)
    }
    child.parentElement = this
    this.children.push(child)
    return child
  }

  focus() {
    if (this.disabled || this.type === 'hidden') return
    const previous = this.ownerDocument.activeElement
    if (previous && previous !== this && previous !== this.ownerDocument.body) {
      previous.dispatchEvent(new TrialEvent('blur', {bubbles: false}))
      previous.dispatchEvent(new TrialEvent('focusout', {bubbles: true}))
    }
    this.ownerDocument.activeElement = this
    this.dispatchEvent(new TrialEvent('focus', {bubbles: false}))
  }

  blur() {
    if (this.ownerDocument.activeElement === this) {
      this.ownerDocument.activeElement = this.ownerDocument.body
      this.dispatchEvent(new TrialEvent('blur', {bubbles: false}))
      this.dispatchEvent(new TrialEvent('focusout', {bubbles: true}))
    }
  }

  click() {
    if (this.disabled) return
    const targetButton = this.closest('button, input, a')
    if (targetButton && typeof targetButton.focus === 'function') targetButton.focus()
    const event = new TrialEvent('click', {bubbles: true, cancelable: true})
    const allowed = this.dispatchEvent(event)
    if (typeof this.onclick === 'function') this.onclick(event)
    if (!allowed) return

    if ((this.tagName === 'BUTTON' || this.tagName === 'INPUT') && this.type === 'submit') {
      this.form?.requestSubmit(this)
      return
    }
    const anchor = this.closest('a[href]')
    if (anchor) {
      this.ownerDocument.onNavigate?.(anchor.getAttribute('href'))
    }
  }

  requestSubmit(submitter = null) {
    assert.equal(this.tagName, 'FORM')
    const event = new TrialEvent('submit', {bubbles: true, cancelable: true, submitter})
    if (this.dispatchEvent(event)) {
      const payload = {}
      for (const field of this.querySelectorAll('input')) {
        if (!field.disabled && field.name) payload[field.name] = field.value
      }
      this.ownerDocument.onFormSubmit?.({
        action: this.getAttribute('action'),
        payload,
      })
    }
  }

  dispatchEvent(event) {
    event.target ??= this
    const chain = []
    let cursor = this.parentElement
    while (cursor) {
      chain.unshift(cursor)
      cursor = cursor.parentElement
    }
    const captureChain = [this.ownerDocument, ...chain]
    for (const node of captureChain) {
      node.invokeListeners(event, true)
      if (event.propagationStopped) return !event.defaultPrevented
    }
    this.invokeListeners(event, true)
    if (!event.immediatePropagationStopped) this.invokeListeners(event, false)
    if (event.propagationStopped || !event.bubbles) return !event.defaultPrevented

    for (let i = chain.length - 1; i >= 0; i -= 1) {
      chain[i].invokeListeners(event, false)
      if (event.propagationStopped) return !event.defaultPrevented
    }
    this.ownerDocument.invokeListeners(event, false)
    return !event.defaultPrevented
  }

  closest(selector) {
    let cursor = this
    while (cursor && cursor.nodeType === 1) {
      if (matchesSelector(cursor, selector)) return cursor
      cursor = cursor.parentElement
    }
    return null
  }

  querySelectorAll(selector) {
    const out = []
    const visit = node => {
      for (const child of node.children) {
        if (matchesSelector(child, selector)) out.push(child)
        visit(child)
      }
    }
    visit(this)
    return out
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null
  }
}

class HTMLFormElement extends TrialElement {
  constructor(ownerDocument, attrs = {}) {
    super(ownerDocument, 'form', attrs)
  }
}

class HTMLInputElement extends TrialElement {
  constructor(ownerDocument, attrs = {}) {
    super(ownerDocument, 'input', attrs)
  }
}

class TrialWindow extends EventNode {
  document
  MutationObserver = TrialMutationObserver

  constructor(document) {
    super()
    this.document = document
  }

  requestAnimationFrame = fn => fn()

  dispatchWindowEvent(type, extra = {}) {
    const event = new TrialEvent(type, {bubbles: false, cancelable: false, ...extra})
    event.target = this
    this.invokeListeners(event, true)
    if (!event.immediatePropagationStopped) this.invokeListeners(event, false)
    return event
  }
}

class TrialDocument extends EventNode {
  readyState = 'complete'
  visibilityState = 'visible'
  hidden = false
  documentElement
  head
  body
  activeElement
  onNavigate = null
  onFormSubmit = null

  constructor(locale = 'tr', pageId = 'login') {
    super()
    this.documentElement = new TrialElement(this, 'html', {class: themeProperties.kcHtmlClass, lang: locale})
    this.head = new TrialElement(this, 'head')
    this.body = new TrialElement(this, 'body', {id: 'at-page', 'data-page-id': `login-${pageId}`})
    this.documentElement.appendChild(this.head)
    this.documentElement.appendChild(this.body)
    this.activeElement = this.body
  }

  createElement(tag) {
    if (tag.toLowerCase() === 'form') return new HTMLFormElement(this)
    if (tag.toLowerCase() === 'input') return new HTMLInputElement(this)
    return new TrialElement(this, tag)
  }

  getElementById(id) {
    return this.documentElement.querySelector(`#${id}`)
  }

  querySelectorAll(selector) {
    const out = []
    if (matchesSelector(this.documentElement, selector)) out.push(this.documentElement)
    out.push(...this.documentElement.querySelectorAll(selector))
    return out
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null
  }

  dispatchDocumentEvent(type, extra = {}) {
    const event = new TrialEvent(type, {bubbles: false, cancelable: false, ...extra})
    event.target = this
    this.invokeListeners(event, true)
    if (!event.immediatePropagationStopped) this.invokeListeners(event, false)
    return event
  }
}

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
class Id67TrialSpace {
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
