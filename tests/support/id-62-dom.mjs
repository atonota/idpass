// Minimal DOM test double (elements, events, selectors) used to run the real login theme scripts.
import assert from 'node:assert/strict'
import {themeProperties} from './id-62-fixtures.mjs'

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

export class TestEvent {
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

export class EventTargetNode {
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

export class TestElement extends EventTargetNode {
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

export class TestDocument extends EventTargetNode {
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
