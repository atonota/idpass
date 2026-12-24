import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {createLoginButton, LOGIN_BUTTON_LABEL} from '../sdk/button.mjs'

// A small stand-in for the browser DOM. A native <button> turns Enter and Space into a click.
// This follows the activation behavior of the HTML standard for button elements.
class FakeElement {
  constructor(tag) {
    this.tagName = tag.toUpperCase()
    this.attributes = new Map()
    this.listeners = new Map()
    this.textContent = ''
  }
  setAttribute(name, value) { this.attributes.set(name, String(value)) }
  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null }
  removeAttribute(name) { this.attributes.delete(name) }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set())
    this.listeners.get(type).add(fn)
  }
  removeEventListener(type, fn) { this.listeners.get(type)?.delete(fn) }
  dispatch(type, extra = {}) {
    let prevented = false
    const event = {type, ...extra, preventDefault() { prevented = true }}
    for (const fn of [...(this.listeners.get(type) ?? [])]) fn(event)
    return !prevented
  }
  click() { this.dispatch('click') }
  pressKey(key) {
    const proceed = this.dispatch('keydown', {key})
    if (proceed && this.tagName === 'BUTTON' && (key === 'Enter' || key === ' ')) this.click()
  }
}
const fakeDocument = () => ({createElement: tag => new FakeElement(tag)})

const tick = () => new Promise(resolve => setImmediate(resolve))

// Each example builds its own provider, so the two cases share no state.
function sandbox({failFirst = false} = {}) {
  const calls = []
  let attempts = 0
  let finish
  const provider = {
    authenticated: false,
    init() { return Promise.resolve(false) },
    // Like keycloak-js: the browser leaves for Keycloak, so the promise stays open.
    login(options) {
      calls.push(options)
      if (failFirst && ++attempts === 1) return Promise.reject(new Error('provider-private'))
      return new Promise(resolve => { finish = resolve })
    },
  }
  const app = new Idpass(provider, {returnTo: 'https://app.example/'})
  return {app, calls, finish: () => finish?.()}
}

test('ID-140-A örnek istemcide Enter tuşu bir giriş başlatır ve düğme adı doğrudur', async () => {
  const {app, calls} = sandbox()
  const button = createLoginButton(app, {document: fakeDocument()})
  const element = button.element
  assert.equal(element.tagName, 'BUTTON')
  assert.equal(element.getAttribute('type'), 'button')
  assert.equal(element.textContent, 'idpass ile oturum aç')
  assert.equal(element.getAttribute('aria-label'), 'idpass ile oturum aç')
  assert.equal(LOGIN_BUTTON_LABEL, 'idpass ile oturum aç')

  element.pressKey('Enter')
  await tick()
  assert.equal(calls.length, 1)
  assert.deepEqual(calls[0], {redirectUri: 'https://app.example/'})
  assert.equal('password' in calls[0], false)
  assert.equal(app.state.status, 'login')
  assert.equal(button.pending, true)
  assert.equal(element.getAttribute('aria-busy'), 'true')
  // The button stays focusable while it waits.
  assert.equal(element.getAttribute('disabled'), null)
})

test('ID-140-B giriş beklerken ikinci tıklama yeni giriş başlatmaz, hatadan sonra yeniden denenir', async () => {
  const {app, calls} = sandbox({failFirst: true})
  const errors = []
  const button = createLoginButton(app, {document: fakeDocument(), onError: error => errors.push(error)})
  const element = button.element

  element.click()
  element.click()
  element.pressKey('Enter')
  assert.equal(button.start(), undefined)
  await tick()
  assert.equal(calls.length, 1)

  // The first attempt fails. The private provider text does not reach the page.
  for (let i = 0; i < 50 && errors.length === 0; i++) await tick()
  assert.equal(errors.length, 1)
  assert.equal(errors[0].message.includes('provider-private'), false)
  assert.equal(button.pending, false)
  assert.equal(element.getAttribute('aria-busy'), null)
  assert.equal(element.getAttribute('aria-disabled'), null)

  // After the failure the same button starts a new sign-in.
  element.click()
  await tick()
  assert.equal(calls.length, 2)
  element.click()
  await tick()
  assert.equal(calls.length, 2)
})

test('ID-140 geçersiz istemci ile düğme kurulmaz', () => {
  assert.throws(() => createLoginButton({}, {document: fakeDocument()}), /Geçersiz kimlik istemcisi/)
  assert.throws(() => createLoginButton({login() {}}, {document: null}), /Geçersiz belge/)
})
