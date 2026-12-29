// Minimal DOM used by ID-67 to run login theme scripts without a browser.
import assert from 'node:assert/strict'
import {themeProperties} from './id-67-fixtures.mjs'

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

export class TrialEvent {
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

export class TrialMutationObserver {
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

export class TrialElement extends EventNode {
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

export class HTMLFormElement extends TrialElement {
  constructor(ownerDocument, attrs = {}) {
    super(ownerDocument, 'form', attrs)
  }
}

export class HTMLInputElement extends TrialElement {
  constructor(ownerDocument, attrs = {}) {
    super(ownerDocument, 'input', attrs)
  }
}

export class TrialWindow extends EventNode {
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

export class TrialDocument extends EventNode {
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
