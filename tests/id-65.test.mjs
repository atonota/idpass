import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import vm from 'node:vm'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))

function properties(text) {
  return Object.fromEntries(text.split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')).trim(), line.slice(line.indexOf('=') + 1).trim()]))
}

const theme = properties(read('theme/login/theme.properties'))
const messages = {tr: properties(read('theme/login/messages/messages_tr.properties'))}
const page = read('theme/login/login-otp.ftl')

// Keycloak MessageFormat stand-in for ${msg("key", arg)}.
const msg = (key, ...args) => (messages.tr[key] ?? key).replace(/\{(\d+)\}/g, (_, i) => String(args[i]))

// Renders the attributes of one tag in login-otp.ftl. Only the expressions this page uses are resolved.
function attributes(pattern) {
  const tag = page.match(pattern)?.[0]
  assert.ok(tag, `login-otp.ftl: ${pattern}`)
  const resolved = tag
    .replace(/\$\{msg\("(\w+)"(?:,\s*properties\.(\w+))?\)\}/g, (_, key, prop) => msg(key, ...(prop ? [theme[prop]] : [])))
    .replace(/\$\{properties\.(\w+)!?\}/g, (_, prop) => theme[prop] ?? '')
  const result = {}
  for (const [, name, value] of resolved.matchAll(/([\w-]+)="([^"]*)"/g)) result[name] = value
  for (const [, name] of resolved.matchAll(/\s([\w-]+)(?=[\s/>])(?!=)/g)) if (!(name in result)) result[name] = ''
  return result
}

// A small DOM stand-in. It holds only what identity-form.js touches.
class Node {
  constructor(tag, attrs = {}) { this.tagName = tag.toUpperCase(); this.attrs = {...attrs}; this.children = []; this.ownText = ''; this.className = attrs.class ?? ''; this.id = attrs.id ?? '' }
  // As in the DOM, setting textContent replaces the children.
  get textContent() { return this.text() }
  set textContent(value) { this.children = []; this.ownText = String(value) }
  getAttribute(name) { return name in this.attrs ? this.attrs[name] : null }
  setAttribute(name, value) { this.attrs[name] = String(value) }
  removeAttribute(name) { delete this.attrs[name] }
  hasAttribute(name) { return name in this.attrs }
  appendChild(child) { this.children.push(child); child.parent = this; return child }
  get classList() {
    const node = this
    return {
      add: name => { if (!node.className.split(' ').includes(name)) node.className = (node.className + ' ' + name).trim() },
      remove: name => { node.className = node.className.split(' ').filter(value => value !== name).join(' ') },
    }
  }
  text() { return [this.ownText, ...this.children.map(child => child.text())].join('') }
}

class HTMLFormElement extends Node { querySelectorAll() { return [] } }
class HTMLInputElement extends Node {}

function loginOtpPage() {
  const form = new HTMLFormElement('form', attributes(/<form id="kc-otp-login-form"[^>]*>/))
  const control = new Node('span', {class: theme.kcInputClass})
  const input = new HTMLInputElement('input', attributes(/<input id="otp"[^>]*>/))
  input.type = input.attrs.type
  input.value = ''
  input.offsetParent = form
  input.form = form
  input.closest = selector => (selector === '.' + theme.kcInputClass ? control : null)
  input.focused = false
  input.focus = () => { input.focused = true }
  input.dispatchEvent = event => { input.events.push(event.type); return true }
  input.events = []
  const container = new Node('div', {id: 'input-error-container-otp'})
  form.querySelector = selector => (selector === '[name="otp"]' ? input : null)
  form.posted = []

  const listeners = {}
  const document = {
    readyState: 'complete', querySelector: () => null,
    documentElement: new Node('html'),
    addEventListener: (type, fn) => { (listeners[type] ??= []).push(fn) },
    querySelectorAll: selector => (selector === 'form[data-at-required]' && form.hasAttribute('data-at-required') ? [form] : []),
    getElementById: id => [container, ...container.children.flatMap(function all(node) { return [node, ...node.children.flatMap(all)] })].find(node => node.id === id) ?? null,
    createElement: tag => new Node(tag),
  }
  class Event { constructor(type, init = {}) { this.type = type; this.bubbles = !!init.bubbles } }
  const context = vm.createContext({document, setTimeout: fn => fn(), HTMLFormElement, HTMLInputElement, Event, requestAnimationFrame: fn => fn()})
  for (const file of theme.scripts.split(/\s+/)) {
    vm.runInContext(read('theme/login/resources/' + file), context, {filename: file})
  }

  const dispatch = (type, target, extra = {}) => {
    const event = {type, target, defaultPrevented: false, stopped: false, ...extra,
      preventDefault() { this.defaultPrevented = true }, stopImmediatePropagation() { this.stopped = true }}
    for (const fn of listeners[type] ?? []) { if (event.stopped) break; fn(event) }
    return event
  }
  return {
    form, input, container,
    // The user pastes the clipboard text into the code field.
    paste(text) {
      const event = dispatch('paste', input, {clipboardData: {getData: kind => (kind === 'text' || kind === 'text/plain' ? text : '')}})
      // Without a handler the browser inserts the text itself.
      if (!event.defaultPrevented) input.value += text
      return event
    },
    // The user presses the sign-in button. Keycloak's own onsubmit runs only if no handler stopped the event.
    submit() {
      const event = dispatch('submit', form)
      if (!event.defaultPrevented && !event.stopped) form.posted.push({otp: input.value})
      return event
    },
  }
}

test('id-65: tek kullanımlık kod alanı etiketli ve tek değer olarak tanımlı', () => {
  const digits = Number(theme.otpDigits)
  assert.equal(digits, realm.otpPolicyDigits ?? 6, 'the theme length follows the realm OTP policy')
  assert.match(page, /<@field\.group name="otp" label=msg\("loginOtpOneTime"\)/, 'field.group writes <label for="otp">')
  const input = attributes(/<input id="otp"[^>]*>/)
  assert.equal(input.name, 'otp')
  assert.equal(input.type, 'text', 'a number field would drop the leading zero')
  assert.equal(input.autocomplete, 'one-time-code')
  assert.equal(input.inputmode, 'numeric')
  assert.equal(input.maxlength, String(digits))
  assert.equal(input['data-at-code-length'], String(digits))
  assert.ok(msg('loginOtpOneTime').trim())
  assert.match(msg('atShortOtp', digits), /6/)
})

test('id-65.test.mjs#bir: baştaki sıfırı olan altı hane sırası değişmeden iletilir', () => {
  for (const clipboard of ['012345', ' 012 345\n', '012-345', 'Kodunuz: 012345']) {
    const screen = loginOtpPage()
    const pasted = screen.paste(clipboard)
    assert.equal(pasted.defaultPrevented, true, 'the pasted text is read as one value')
    assert.equal(screen.input.value, '012345', JSON.stringify(clipboard))
    assert.ok(screen.input.events.includes('input'))
    const sent = screen.submit()
    assert.equal(sent.defaultPrevented, false)
    assert.deepEqual(screen.form.posted, [{otp: '012345'}])
    assert.equal(screen.container.text(), '')
  }
  // A second paste replaces the old value. The digits are not added to it.
  const screen = loginOtpPage()
  screen.paste('999999')
  screen.paste('000123')
  assert.equal(screen.input.value, '000123')
})

test('id-65.test.mjs#iki: eksik kodla erken gönderim yapılmaz', () => {
  const screen = loginOtpPage()
  screen.paste('0123')
  assert.equal(screen.input.value, '0123')
  const sent = screen.submit()
  assert.equal(sent.defaultPrevented, true)
  assert.deepEqual(screen.form.posted, [])
  assert.equal(screen.container.text(), msg('atShortOtp', theme.otpDigits))
  assert.equal(screen.input.getAttribute('aria-invalid'), 'true')
  assert.match(screen.input.getAttribute('aria-describedby'), /input-error-otp/)
  assert.equal(screen.input.focused, true)

  const empty = loginOtpPage()
  assert.equal(empty.submit().defaultPrevented, true)
  assert.deepEqual(empty.form.posted, [])
  assert.equal(empty.container.text(), msg('missingTotpMessage'))

  // The user completes the code. Then the form goes and the error is gone.
  screen.paste('012345')
  assert.equal(screen.submit().defaultPrevented, false)
  assert.deepEqual(screen.form.posted, [{otp: '012345'}])
  assert.equal(screen.container.text(), '')
})

test('Birden fazla kodu veya uzun bir sayıyı kısaltarak göndermez', () => {
  for (const text of ['01234567', '123456 ve 654321']) {
    const screen = loginOtpPage()
    screen.paste(text)
    assert.equal(screen.submit().defaultPrevented, true)
    assert.deepEqual(screen.form.posted, [])
  }
})
