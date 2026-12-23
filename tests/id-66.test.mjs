import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import vm from 'node:vm'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')

function properties(name) {
  return Object.fromEntries(read(name).split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]))
}

const theme = properties('theme/login/theme.properties')
const tr = properties('theme/login/messages/messages_tr.properties')

// A small DOM. It holds only what the theme scripts use.
// The screen reader stand-in reads a live region when its text changes after the page is loaded.
class Element {
  constructor(doc, tag, attrs = {}, children = []) {
    this.ownerDocument = doc
    this.tagName = tag.toUpperCase()
    this.attrs = {...attrs}
    this.children = []
    this.parentNode = null
    this.text = ''
    this.type = attrs.type ?? ''
    this.value = attrs.value ?? ''
    this.focused = false
    for (const child of children) typeof child === 'string' ? (this.text += child) : this.appendChild(child)
  }
  get id() { return this.attrs.id ?? '' }
  set id(value) { this.attrs.id = value }
  get className() { return this.attrs.class ?? '' }
  set className(value) { this.attrs.class = value }
  get classList() {
    const element = this
    const list = () => element.className.split(/\s+/).filter(Boolean)
    return {
      contains: name => list().includes(name),
      add: name => { if (!list().includes(name)) element.className = [...list(), name].join(' ') },
      remove: name => { element.className = list().filter(item => item !== name).join(' ') },
    }
  }
  get offsetParent() { return this.attrs.hidden === undefined ? this.parentNode : null }
  getAttribute(name) { return name in this.attrs ? this.attrs[name] : null }
  hasAttribute(name) { return name in this.attrs }
  setAttribute(name, value) { this.attrs[name] = String(value) }
  removeAttribute(name) { delete this.attrs[name] }
  appendChild(child) { child.parentNode = this; this.children.push(child); return child }
  get textContent() { return this.text + this.children.map(child => child.textContent).join('') }
  set textContent(value) {
    this.children = []
    this.text = String(value)
    this.ownerDocument.changed(this)
  }
  *descendants() { for (const child of this.children) { yield child; yield* child.descendants() } }
  matches(selector) { return matches(this, selector) }
  closest(selector) {
    for (let node = this; node instanceof Element; node = node.parentNode) if (node.matches(selector)) return node
    return null
  }
  querySelectorAll(selector) { return [...this.descendants()].filter(node => node.matches(selector)) }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null }
  focus() { this.focused = true }
}

function compound(element, part) {
  const pattern = /^([a-z]+)?((?:#[\w-]+|\.[\w-]+|\[[\w-]+(?:\^?="[^"]*")?\])*)$/i
  const [, tag, rest] = part.match(pattern) ?? assert.fail('unsupported selector ' + part)
  if (tag && element.tagName !== tag.toUpperCase()) return false
  for (const [token] of rest.matchAll(/#[\w-]+|\.[\w-]+|\[[^\]]+\]/g)) {
    if (token[0] === '#' && element.id !== token.slice(1)) return false
    if (token[0] === '.' && !element.classList.contains(token.slice(1))) return false
    if (token[0] === '[') {
      const [, name, op, value] = token.match(/^\[([\w-]+)(\^?=)?(?:"([^"]*)")?\]$/)
      const actual = element.getAttribute(name)
      if (actual === null) return false
      if (op === '=' && actual !== value) return false
      if (op === '^=' && !actual.startsWith(value)) return false
    }
  }
  return true
}

function matches(element, selector) {
  const parts = selector.trim().split(/\s+/)
  if (!compound(element, parts.pop())) return false
  let node = element.parentNode
  while (parts.length && node instanceof Element) {
    if (compound(node, parts.at(-1))) parts.pop()
    node = node.parentNode
  }
  return parts.length === 0
}

// A browser tab. Its history survives a reload of the same screen. A new form post adds a new entry.
function browserTab() {
  const entries = [{state: null}]
  let index = 0
  return {
    history: {
      get state() { return entries[index].state },
      replaceState(state) { entries[index].state = structuredClone(state) },
    },
    navigate() { entries.splice(index + 1); entries.push({state: null}); index = entries.length - 1 },
    get length() { return entries.length },
  }
}

// Builds the sign-in screen as Keycloak 26.8 renders login.ftl after a wrong password.
// template.ftl gives the empty #at-announce region. keycloak.v2 field.ftl gives the error under the username field.
function renderLogin(tab, error) {
  const announcements = []
  const listeners = {}
  const document = {
    readyState: 'loading',
    loaded: false,
    changed(node) {
      if (!document.loaded || !node.textContent.trim()) return
      const live = node.closest('[aria-live]') ?? node.closest('[role="alert"]') ?? node.closest('[role="status"]')
      if (live) announcements.push(node.textContent.trim())
    },
    addEventListener(type, listener) { (listeners[type] ??= []).push(listener) },
    dispatch(type) { for (const listener of listeners[type] ?? []) listener({type, target: document}) },
    createElement: tag => new Element(document, tag),
    getElementById: id => [...document.documentElement.descendants()].find(node => node.id === id) ?? null,
    querySelectorAll: selector => document.documentElement.querySelectorAll(selector),
    querySelector: selector => document.documentElement.querySelector(selector),
  }
  const h = (tag, attrs, ...children) => new Element(document, tag, attrs, children)
  const helper = text => h('div', {class: 'at-c-form__helper-text', 'aria-live': 'polite'},
    h('div', {class: 'at-c-helper-text'},
      h('div', {class: 'at-c-helper-text__item at-m-error', id: 'input-error-username'},
        h('span', {class: 'at-c-helper-text__item-text at-m-error at-feedback-text'}, text))))
  const body = h('body', {id: 'at-page', 'data-page-id': 'login-login'},
    h('div', {id: 'at-announce', class: 'at-announce', role: 'alert', 'aria-atomic': 'true'}),
    h('main', {class: 'at-c-login__main'},
      h('form', {id: 'at-form-login', 'data-at-required': 'username password'},
        h('div', {class: 'at-c-form-control at-m-error'},
          h('input', {id: 'username', name: 'username', type: 'text', value: 'ayse@example.test', 'aria-invalid': 'true'})),
        h('div', {id: 'input-error-container-username'}, ...(error ? [helper(error)] : [])),
        h('div', {class: 'at-c-form-control'},
          h('input', {id: 'password', name: 'password', type: 'password', value: ''})),
        h('div', {id: 'input-error-container-password'}))))
  document.documentElement = h('html', {class: 'at-html'}, body)
  document.body = body
  const window = {
    document, history: tab.history, HTMLFormElement: class {},
    addEventListener() {}, requestAnimationFrame() {},
    setTimeout: (fn, ms) => setTimeout(fn, ms), structuredClone,
  }
  window.window = window
  return {window, document, announcements, username: () => document.getElementById('username')}
}

// Loads the scripts in the order theme.properties lists them, like the server's page head does.
async function load(page) {
  const context = vm.createContext(page.window)
  for (const script of theme.scripts.split(/\s+/)) {
    vm.runInContext(read('theme/login/resources/' + script), context, {filename: script})
  }
  page.document.readyState = 'interactive'
  page.document.loaded = true
  page.document.dispatch('DOMContentLoaded')
  await new Promise(resolve => setTimeout(resolve, 400))
  return page.announcements
}

test('ID-66 tema duyuru betiğini ve boş duyuru bölgesini yükler', () => {
  assert.ok(theme.scripts.split(/\s+/).includes('js/identity-announce.js'))
  const template = read('theme/login/template.ftl')
  assert.match(template, /<div id="at-announce" class="at-announce" role="alert" aria-atomic="true"><\/div>/)
  const login = read('theme/login/login.ftl')
  // Wrong password: Keycloak puts the error on the username field and hides the general box.
  assert.match(login, /displayMessage=!messagesPerField\.existsError\('username','password'\)/)
  assert.match(login, /@field\.input name="username" label=label error=atLoginError/)
  assert.match(read('theme/login/resources/css/identity.css'), /\.at-announce \{[^}]*clip-path: inset\(50%\)/)
})

test('id-66.test.mjs#bir: ID-66-A yanlış parolada genel hata bir kez okunur', async () => {
  const tab = browserTab()
  const page = renderLogin(tab, tr.invalidUserMessage)
  const heard = await load(page)
  assert.deepEqual(heard, ['E-posta ya da parola yanlış.'])
  const username = page.username()
  assert.equal(username.getAttribute('aria-describedby'), 'input-error-username')
  assert.equal(username.getAttribute('aria-invalid'), 'true')
  assert.equal(page.document.getElementById('input-error-username').textContent, tr.invalidUserMessage)
  // The page keeps no password or user name in the browser history.
  assert.deepEqual(tab.history.state, {atAnnounced: tr.invalidUserMessage})
})

test('id-66.test.mjs#iki: ID-66-B aynı ekran yeniden çizilince duyuru yinelenmez', async () => {
  const tab = browserTab()
  assert.deepEqual(await load(renderLogin(tab, tr.invalidUserMessage)), [tr.invalidUserMessage])
  // The same screen is drawn again: a reload keeps the same history entry.
  const again = renderLogin(tab, tr.invalidUserMessage)
  assert.deepEqual(await load(again), [])
  // The error stays linked to the field for a user who moves to it.
  assert.equal(again.username().getAttribute('aria-describedby'), 'input-error-username')
  // A screen without an error announces nothing.
  assert.deepEqual(await load(renderLogin(browserTab(), '')), [])
  // A new wrong password is a new form post. It is read once again.
  tab.navigate()
  assert.deepEqual(await load(renderLogin(tab, tr.invalidUserMessage)), [tr.invalidUserMessage])
})
