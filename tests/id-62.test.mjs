import assert from 'node:assert/strict'
import {readdirSync, readFileSync} from 'node:fs'
import test from 'node:test'
import vm from 'node:vm'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`

function parseProperties(path) {
  return Object.fromEntries(
    read(path)
      .split('\n')
      .filter(line => line && !line.startsWith('#') && line.includes('='))
      .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)])
  )
}

const themeProperties = parseProperties('theme/login/theme.properties')
const loginMessages = {
  tr: parseProperties('theme/login/messages/messages_tr.properties'),
  en: parseProperties('theme/login/messages/messages_en.properties'),
}

class TestClassList {
  #owner
  #set = new Set()

  constructor(owner, initial = '') {
    this.#owner = owner
    this.setFromString(initial)
  }

  setFromString(value) {
    this.#set = new Set(String(value || '').split(/\s+/).filter(Boolean))
  }

  toString() {
    return [...this.#set].join(' ')
  }

  add(...tokens) {
    for (const token of tokens) {
      if (token) this.#set.add(token)
    }
    this.#owner.syncClassAttr()
  }

  remove(...tokens) {
    for (const token of tokens) this.#set.delete(token)
    this.#owner.syncClassAttr()
  }

  contains(token) {
    return this.#set.has(token)
  }
}

class TestEvent {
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

function matchesSimpleToken(element, token) {
  if (!element || element.nodeType !== 1) return false
  if (token === '*') return true

  let rest = token
  let tag = null
  const tagMatch = rest.match(/^[a-zA-Z0-9-]+/)
  if (tagMatch) {
    tag = tagMatch[0].toUpperCase()
    rest = rest.slice(tagMatch[0].length)
  }
  if (tag && element.tagName !== tag) return false

  const idMatches = [...rest.matchAll(/#([a-zA-Z0-9_-]+)/g)]
  for (const [, id] of idMatches) {
    if (element.id !== id) return false
  }
  rest = rest.replace(/#[a-zA-Z0-9_-]+/g, '')

  const classMatches = [...rest.matchAll(/\.([a-zA-Z0-9_-]+)/g)]
  for (const [, cls] of classMatches) {
    if (!element.classList.contains(cls)) return false
  }
  rest = rest.replace(/\.[a-zA-Z0-9_-]+/g, '')

  if (rest.includes(':not(')) {
    const notMatches = [...rest.matchAll(/:not\(([^)]+)\)/g)]
    for (const [, inner] of notMatches) {
      if (matchesSingleSelector(element, inner.trim())) return false
    }
    rest = rest.replace(/:not\([^)]+\)/g, '')
  }

  const attrMatches = [...rest.matchAll(/\[([a-zA-Z0-9_:-]+)(?:([*^$]?=)"([^"]*)"|=([^\]]+))?\]/g)]
  for (const [, attrName, op, quoted, unquoted] of attrMatches) {
    const has = element.hasAttribute(attrName)
    if (!op && unquoted === undefined) {
      if (!has) return false
      continue
    }
    const actual = element.getAttribute(attrName) ?? ''
    const expected = quoted ?? unquoted ?? ''
    if ((op === '=' || !op) && actual !== expected) return false
    if (op === '*=' && !actual.includes(expected)) return false
    if (op === '^=' && !actual.startsWith(expected)) return false
    if (op === '$=' && !actual.endsWith(expected)) return false
  }
  return true
}

function matchesSingleSelector(element, selector) {
  const parts = selector.trim().split(/\s+/).filter(Boolean)
  if (!parts.length) return false
  if (!matchesSimpleToken(element, parts[parts.length - 1])) return false
  let cursor = element.parentElement
  for (let i = parts.length - 2; i >= 0; i -= 1) {
    while (cursor && !matchesSimpleToken(cursor, parts[i])) {
      cursor = cursor.parentElement
    }
    if (!cursor) return false
    cursor = cursor.parentElement
  }
  return true
}

function splitTopLevelCommas(selectorGroup) {
  const parts = []
  let depth = 0
  let start = 0
  for (let i = 0; i < selectorGroup.length; i += 1) {
    const ch = selectorGroup[i]
    if (ch === '(' || ch === '[') depth += 1
    else if (ch === ')' || ch === ']') depth -= 1
    else if (ch === ',' && depth === 0) {
      parts.push(selectorGroup.slice(start, i).trim())
      start = i + 1
    }
  }
  const tail = selectorGroup.slice(start).trim()
  if (tail) parts.push(tail)
  return parts
}

function matchesSelector(element, selectorGroup) {
  return splitTopLevelCommas(selectorGroup).some(sel => matchesSingleSelector(element, sel))
}

class EventTargetNode {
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
      list.filter(entry => !(entry.listener === listener && entry.capture === capture))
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

class TestElement extends EventTargetNode {
  nodeType = 1
  tagName
  ownerDocument
  parentElement = null
  children = []
  style = {display: '', visibility: ''}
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
    this.classList = new TestClassList(this, attrs.class || '')
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === null || val === false) continue
      this.setAttribute(key, val === true ? '' : String(val))
    }
  }

  syncClassAttr() {
    const str = this.classList.toString()
    if (str) this.#attrs.set('class', str)
    else this.#attrs.delete('class')
  }

  get id() {
    return this.#attrs.get('id') ?? ''
  }

  set id(val) {
    this.setAttribute('id', String(val))
  }

  get className() {
    return this.classList.toString()
  }

  set className(val) {
    this.setAttribute('class', String(val))
  }

  get name() {
    return this.#attrs.get('name') ?? ''
  }

  get type() {
    if (this.tagName === 'INPUT') return (this.#attrs.get('type') ?? 'text').toLowerCase()
    if (this.tagName === 'BUTTON') return (this.#attrs.get('type') ?? 'submit').toLowerCase()
    return this.#attrs.get('type') ?? ''
  }

  set type(val) {
    this.setAttribute('type', String(val))
  }

  get disabled() {
    return this.#attrs.has('disabled')
  }

  set disabled(val) {
    if (val) {
      this.#attrs.set('disabled', '')
      if (this.ownerDocument.activeElement === this) {
        this.ownerDocument.activeElement = this.ownerDocument.body
      }
    } else {
      this.#attrs.delete('disabled')
    }
  }

  get hidden() {
    return this.#attrs.has('hidden')
  }

  set hidden(val) {
    if (val) this.#attrs.set('hidden', '')
    else this.#attrs.delete('hidden')
  }

  get dataset() {
    const proxy = {}
    for (const [key, val] of this.#attrs.entries()) {
      if (key.startsWith('data-')) {
        const camel = key.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase())
        proxy[camel] = val
      }
    }
    return proxy
  }

  get form() {
    return this.closest('form')
  }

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
    if (name === 'disabled' && this.ownerDocument?.activeElement === this) {
      this.ownerDocument.activeElement = this.ownerDocument.body
    }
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
  }

  appendChild(child) {
    if (child.parentElement) {
      child.parentElement.children = child.parentElement.children.filter(c => c !== child)
    }
    child.parentElement = this
    this.children.push(child)
    return child
  }

  prepend(child) {
    this.appendChild(child)
    this.children.unshift(this.children.pop())
    return child
  }

  focus() {
    if (this.disabled || this.type === 'hidden') return
    if (this.closest('[hidden]')) return
    this.ownerDocument.activeElement = this
  }

  blur() {
    if (this.ownerDocument.activeElement === this) {
      this.ownerDocument.activeElement = this.ownerDocument.body
    }
  }

  click() {
    if (this.disabled) return
    const clickEvent = new TestEvent('click', {bubbles: true, cancelable: true})
    const allowed = this.dispatchEvent(clickEvent)
    if (typeof this.onclick === 'function') this.onclick(clickEvent)
    if (!allowed) return

    if (this.tagName === 'INPUT' && this.type === 'checkbox') {
      this.checked = !this.checked
      return
    }
    if ((this.tagName === 'BUTTON' || this.tagName === 'INPUT') && this.type === 'submit') {
      const form = this.form
      if (form) form.requestSubmit(this)
      return
    }
    if (this.tagName === 'A' && this.hasAttribute('href')) {
      this.ownerDocument.onNavigate?.(this.getAttribute('href'))
    }
  }

  requestSubmit(submitter = null) {
    assert.equal(this.tagName, 'FORM')
    const ev = new TestEvent('submit', {bubbles: true, cancelable: true, submitter})
    if (this.dispatchEvent(ev)) {
      this.submit(submitter)
    }
  }

  submit(submitter = null) {
    assert.equal(this.tagName, 'FORM')
    const payload = {}
    for (const field of this.querySelectorAll('input, select, textarea')) {
      if (field.disabled || !field.name) continue
      if (field.type === 'checkbox' || field.type === 'radio') {
        if (field.checked) payload[field.name] = field.value || 'on'
        continue
      }
      payload[field.name] = field.value
    }
    if (submitter && submitter.name && !submitter.disabled) {
      payload[submitter.name] = submitter.value || ''
    }
    this.ownerDocument.onFormSubmit?.({
      action: this.getAttribute('action'),
      method: (this.getAttribute('method') || 'get').toUpperCase(),
      payload,
      activeAtSubmitId: this.ownerDocument.activeElement?.id || this.ownerDocument.activeElement?.tagName,
      submitterDisabled: Boolean(submitter?.disabled),
      submitterAriaDisabled: submitter?.getAttribute('aria-disabled') ?? null,
    })
  }

  dispatchEvent(event) {
    event.target ??= this
    const chain = []
    let cursor = this.parentElement
    while (cursor) {
      chain.unshift(cursor)
      cursor = cursor.parentElement
    }
    const captureTargets = [this.ownerDocument, ...chain]
    for (const node of captureTargets) {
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
    const found = []
    const walk = node => {
      for (const child of node.children) {
        if (matchesSelector(child, selector)) found.push(child)
        walk(child)
      }
    }
    walk(this)
    return found
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null
  }
}

class TestDocument extends EventTargetNode {
  readyState = 'complete'
  documentElement
  head
  body
  activeElement
  onFormSubmit = null
  onNavigate = null

  constructor(lang = 'tr') {
    super()
    this.documentElement = new TestElement(this, 'html', {class: themeProperties.kcHtmlClass, lang})
    this.head = new TestElement(this, 'head')
    this.body = new TestElement(this, 'body', {id: 'at-page'})
    this.documentElement.appendChild(this.head)
    this.documentElement.appendChild(this.body)
    // Simulates a fresh page load before any script runs (including POST reloads where autofocus is not applied by browser).
    this.activeElement = this.body
  }

  createElement(tagName) {
    return new TestElement(this, tagName)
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
}

// Renders the real structure of theme/login/template.ftl + theme/login/login.ftl and runs theme.properties scripts.
function buildLoginDocument({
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
function computeTabSequence(doc) {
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

class KeyboardOnlyBrowser {
  #keycloak
  document = null
  sessionCode = null
  lastSubmitSnapshot = null
  navigatedUrls = []
  #resolveAuthRedirect = null

  #openedPromise
  #resolveOpened

  constructor(keycloak) {
    this.#keycloak = keycloak
    this.#openedPromise = new Promise(resolve => {
      this.#resolveOpened = resolve
    })
  }

  waitUntilOpened() {
    return this.#openedPromise
  }

  openOidcLogin(loginUrl, onAuthenticated) {
    this.navigatedUrls.push(loginUrl)
    this.#resolveAuthRedirect = onAuthenticated
    const {sessionCode, screenOptions} = this.#keycloak.beginLogin(loginUrl)
    this.sessionCode = sessionCode
    this.#mount(screenOptions)
    this.#resolveOpened()
  }

  #mount(screenOptions) {
    this.document = buildLoginDocument(screenOptions)
    this.document.onNavigate = href => {
      this.navigatedUrls.push(href)
    }
    this.document.onFormSubmit = submission => {
      this.lastSubmitSnapshot = submission
      const reply = this.#keycloak.authenticate(this.sessionCode, submission.payload)
      if (reply.status === 'authenticated') {
        this.#resolveAuthRedirect?.(reply.tokens)
        return
      }
      this.#mount(reply.screenOptions)
    }
  }

  get activeId() {
    const active = this.document?.activeElement
    if (!active) return null
    if (active === this.document.body) return 'BODY'
    if (active === this.document.documentElement) return 'HTML'
    return active.id || active.tagName
  }

  pressTab({shift = false} = {}) {
    const target = this.document.activeElement ?? this.document.body
    const ev = new TestEvent('keydown', {
      bubbles: true,
      cancelable: true,
      key: 'Tab',
      shiftKey: shift,
      ctrlKey: false,
      metaKey: false,
    })
    if (!target.dispatchEvent(ev)) return this.activeId

    const order = computeTabSequence(this.document)
    assert.ok(order.length > 0, 'login screen must expose keyboard-focusable controls')
    const currentIndex = order.indexOf(this.document.activeElement)
    let nextIndex
    if (currentIndex === -1) {
      nextIndex = shift ? order.length - 1 : 0
    } else if (shift) {
      nextIndex = (currentIndex - 1 + order.length) % order.length
    } else {
      nextIndex = (currentIndex + 1) % order.length
    }
    order[nextIndex].focus()
    return this.activeId
  }

  typeText(text) {
    const active = this.document.activeElement
    assert.ok(
      active && active.tagName === 'INPUT' && !['checkbox', 'radio', 'hidden', 'submit', 'button'].includes(active.type),
      `cannot type text while focus is on ${this.activeId}`
    )
    for (const ch of String(text)) {
      const ev = new TestEvent('keydown', {bubbles: true, cancelable: true, key: ch})
      if (active.dispatchEvent(ev)) active.value += ch
    }
  }

  pressSpace() {
    const active = this.document.activeElement
    assert.ok(active && active !== this.document.body, 'Space requires a focused control, not document.body')
    const ev = new TestEvent('keydown', {bubbles: true, cancelable: true, key: ' '})
    if (!active.dispatchEvent(ev)) return
    if (active.tagName === 'BUTTON' || (active.tagName === 'INPUT' && ['checkbox', 'button', 'submit'].includes(active.type))) {
      active.click()
    }
  }

  pressEnter() {
    const active = this.document.activeElement
    assert.ok(active && active !== this.document.body, 'Enter requires a focused control, not document.body')
    const ev = new TestEvent('keydown', {bubbles: true, cancelable: true, key: 'Enter'})
    // For <input>, identity-form.js's own keydown handler must trigger form submission via requestSubmit.
    if (!active.dispatchEvent(ev)) return
    if (active.tagName === 'BUTTON' || active.tagName === 'A' || (active.tagName === 'INPUT' && ['button', 'submit'].includes(active.type))) {
      active.click()
    }
  }
}

// Isolated Keycloak 26.8 test double. Only the server checks passwords; secrets never enter logs.
class LocalKeycloak {
  label
  users = new Map()
  events = []
  postCount = 0
  #sessions = new Map()
  #seq = 0

  constructor(label) {
    this.label = label
  }

  registerVerifiedUser(email, password) {
    const normalized = email.trim().toLowerCase()
    const subject = `${this.label}-user-${++this.#seq}`
    this.users.set(normalized, {subject, email: normalized, password})
    return Object.freeze({issuer, subject, email: normalized})
  }

  beginLogin(urlString) {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/auth`)
    assert.equal(url.searchParams.get('client_id'), realm.clients[0].clientId)
    assert.equal(url.searchParams.get('redirect_uri'), returnTo)
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    const requested = url.searchParams.get('ui_locales')
    const locale = realm.supportedLocales.includes(requested) ? requested : realm.defaultLocale
    const sessionCode = `${this.label}-session-${++this.#seq}`
    this.#sessions.set(sessionCode, {locale, usernameHidden: false, attemptedUsername: ''})
    return {
      sessionCode,
      screenOptions: {locale, usernameValue: '', usernameHidden: false},
    }
  }

  setSecondStepPasswordOnly(sessionCode, email) {
    const session = this.#sessions.get(sessionCode)
    assert.ok(session)
    session.usernameHidden = true
    session.attemptedUsername = email
    return {
      locale: session.locale,
      usernameHidden: true,
      attemptedUsername: email,
    }
  }

  authenticate(sessionCode, payload) {
    const session = this.#sessions.get(sessionCode)
    assert.ok(session, 'active authentication session is required')
    this.postCount += 1

    const submittedEmail = session.usernameHidden ? session.attemptedUsername : String(payload.username ?? '')
    const normalized = submittedEmail.trim().toLowerCase()
    const submittedPassword = String(payload.password ?? '')
    const record = this.users.get(normalized)

    if (!record || record.password !== submittedPassword) {
      this.events.push(Object.freeze({type: 'LOGIN_ERROR', sessionCode}))
      return {
        status: 'error',
        screenOptions: {
          locale: session.locale,
          usernameValue: session.usernameHidden ? '' : submittedEmail,
          usernameHidden: session.usernameHidden,
          attemptedUsername: session.attemptedUsername,
          // Keycloak UsernamePasswordForm attaches invalidUserMessage to 'username'.
          fieldErrors: {username: loginMessages[session.locale].invalidUserMessage},
        },
      }
    }

    this.#sessions.delete(sessionCode)
    this.events.push(Object.freeze({type: 'LOGIN', subject: record.subject}))
    const exp = Math.floor(Date.now() / 1000) + 300
    return {
      status: 'authenticated',
      tokens: {
        token: `opaque-access-${record.subject}`,
        tokenParsed: {
          iss: issuer,
          sub: record.subject,
          azp: realm.clients[0].clientId,
          exp,
          email_verified: true,
        },
        idTokenParsed: {
          iss: issuer,
          sub: record.subject,
          aud: realm.clients[0].clientId,
          exp,
        },
      },
    }
  }

  adapter(browser) {
    const provider = {
      authServerUrl: origin,
      realm: realm.realm,
      clientId: realm.clients[0].clientId,
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, returnTo)
        return false
      },
      async login(options = {}) {
        const url = new URL(`${origin}/realms/${realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', realm.clients[0].clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('code_challenge_method', 'S256')
        url.searchParams.set('code_challenge', 'pkce-challenge')
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        await new Promise(resolve => {
          browser.openOidcLogin(url.href, tokens => {
            provider.authenticated = true
            provider.token = tokens.token
            provider.tokenParsed = tokens.tokenParsed
            provider.idTokenParsed = tokens.idTokenParsed
            resolve()
          })
        })
      },
      clearToken() {
        provider.authenticated = false
        provider.token = provider.tokenParsed = provider.idTokenParsed = undefined
      },
    }
    return provider
  }
}

// Isolated id-62 sandbox factory: each call owns a dedicated Keycloak instance, browser DOM, and Idpass client.
function createId62Sandbox(label, settings = {}) {
  const keycloak = new LocalKeycloak(label)
  const browser = new KeyboardOnlyBrowser(keycloak)
  const adapter = keycloak.adapter(browser)
  const app = new Idpass(adapter, {returnTo, ...settings})
  return {label, keycloak, browser, adapter, app}
}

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
