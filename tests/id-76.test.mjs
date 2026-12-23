import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'
import {mount} from '../theme/login/resources/js/identity-password-rules.js'
import {claims} from './provider.mjs'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const template = read('theme/login/password-validation.ftl')

function messages(lang) {
  const entries = read(`theme/login/messages/messages_${lang}.properties`).split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)])
  return Object.fromEntries(entries)
}

// Keycloak's msg() runs MessageFormat. Without arguments "{0}" stays and '' becomes '.
const msg = (lang, key) => (messages(lang)[key] ?? key).replace(/''/g, "'")

// Small stand-in for the browser DOM. It covers only what the theme script uses.
class Node {
  #attributes = new Map()
  #listeners = new Map()
  children = []
  parentNode = null
  textContent = ''
  className = ''
  id = ''
  value = ''
  constructor(doc, tag) { this.ownerDocument = doc; this.tagName = tag }
  getAttribute(name) { return this.#attributes.get(name.toLowerCase()) ?? null }
  setAttribute(name, value) { this.#attributes.set(name.toLowerCase(), String(value)) }
  removeAttribute(name) { this.#attributes.delete(name.toLowerCase()) }
  appendChild(child) { child.parentNode = this; this.children.push(child); return child }
  insertBefore(child, before) {
    child.parentNode = this
    this.children.splice(this.children.indexOf(before), 0, child)
    return child
  }
  closest(selector) {
    const name = selector.slice(1)
    for (let node = this; node; node = node.parentNode) if (node.className.split(' ').includes(name)) return node
    return null
  }
  addEventListener(type, listener) { this.#listeners.set(type, [...(this.#listeners.get(type) ?? []), listener]) }
  type(text) {
    this.value = text
    for (const listener of this.#listeners.get('input') ?? []) listener({target: this})
  }
}

class Page {
  body = new Node(this, 'body')
  createElement(tag) { return new Node(this, tag) }
  getElementById(id) {
    const walk = node => node.id === id ? node : node.children.map(walk).find(Boolean) ?? null
    return walk(this.body)
  }
  text(node = this.body) { return [node.textContent, ...node.children.map(child => this.text(child))].join(' ') }
}

// Stands in for Keycloak 26.8. It reads the realm password policy from keycloak.json and renders
// login-update-password.ftl through the theme's password-validation.ftl data attributes.
class LocalKeycloak {
  users = new Map()
  policies = new Map()
  constructor() {
    for (const part of String(realm.passwordPolicy ?? '').split(/\s+and\s+/).filter(Boolean)) {
      const [, name, value] = part.match(/^(\w+)(?:\((.*)\))?$/)
      this.policies.set(name, value === undefined ? null : Number(value))
    }
  }

  register(form) {
    const user = {id: 'u' + (this.users.size + 1), email: form.email.trim().toLowerCase(), emailVerified: false,
      requiredActions: ['VERIFY_EMAIL', 'UPDATE_PASSWORD']}
    this.users.set(user.id, user)
    return user
  }

  verifyEmail(user) {
    user.emailVerified = true
    user.requiredActions = user.requiredActions.filter(action => action !== 'VERIFY_EMAIL')
  }

  // Keycloak's PasswordPolicyManager returns the first broken policy.
  #check(user, password) {
    const value = (name, fallback) => this.policies.has(name) ? this.policies.get(name) : fallback
    if (password.length < value('length', 0)) return ['invalidPasswordMinLengthMessage', value('length')]
    if (password.length > value('maxLength', Infinity)) return ['invalidPasswordMaxLengthMessage', value('maxLength')]
    if (this.policies.has('notUsername') && password === user.email) return ['invalidPasswordNotUsernameMessage']
    if (this.policies.has('notEmail') && password.toLowerCase() === user.email) return ['invalidPasswordNotEmailMessage']
    return null
  }

  updatePassword(user, password, confirm) {
    if (password !== confirm) return {page: 'login-update-password.ftl', error: msg('tr', 'notMatchPasswordMessage')}
    const broken = this.#check(user, password)
    if (broken) {
      const [key, arg] = broken
      return {page: 'login-update-password.ftl', error: msg('tr', key).replace('{0}', String(arg))}
    }
    user.requiredActions = user.requiredActions.filter(action => action !== 'UPDATE_PASSWORD')
    return {page: 'redirect'}
  }

  // The theme template names each attribute and its message key. The test reads them from the template.
  render(user, error = '') {
    const page = new Page()
    const form = page.body.appendChild(page.createElement('form'))
    const hidden = form.appendChild(page.createElement('input'))
    hidden.id = 'at-account-username'
    hidden.value = user.email
    const group = form.appendChild(page.createElement('div'))
    group.className = 'at-c-form__group'
    const input = group.appendChild(page.createElement('input'))
    input.id = 'password-new'
    if (error) {
      const shown = group.appendChild(page.createElement('div'))
      shown.id = 'input-error-password'
      shown.textContent = error
    }
    const data = form.appendChild(page.createElement('div'))
    data.id = 'at-password-rules-password-new'
    data.setAttribute('data-at-field', 'password-new')
    data.setAttribute('data-at-policies', [...this.policies].map(([name, value]) => value === null ? name : `${name}=${value}`).join(' '))
    for (const [, name, key] of template.matchAll(/(data-at-[a-z-]+)="\$\{msg\("(\w+)"\)\}"/g)) {
      data.setAttribute(name, msg('tr', key))
    }
    return {page, input, mounted: mount(page, 'password-new')}
  }
}

// One sandbox per example. Nothing is shared between "kurala uyan örnek parola" and "kısa parola".
function sandbox(password) {
  const keycloak = new LocalKeycloak()
  const screens = []
  let authenticated = false
  const adapter = {
    get authenticated() { return authenticated },
    ...claims('kc-user-1'),
    init: async () => false,
    // keycloak-js leaves the app. The person signs up, verifies the email and sets a password on Keycloak's pages.
    register: async request => {
      assert.deepEqual(request, {redirectUri: returnTo})
      const user = keycloak.register({email: 'ayse@example.test'})
      keycloak.verifyEmail(user)
      const screen = keycloak.render(user)
      screens.push(screen)
      screen.input.type(password)
      const reply = keycloak.updatePassword(user, password, password)
      if (reply.page === 'redirect') authenticated = true
      else screens.push(keycloak.render(user, reply.error))
      return reply
    },
  }
  return {keycloak, screens, app: new Idpass(adapter, {returnTo})}
}

const states = mounted => Object.fromEntries([...mounted.list.children].map(item => [item.getAttribute('data-at-rule'), item.getAttribute('data-at-state')]))

test('Kayıt ve parola ekranı etkin kuralları sağlayıcıdan alır', () => {
  assert.match(realm.passwordPolicy, /length\(\d+\)/)
  for (const page of ['theme/login/register.ftl', 'theme/login/login-update-password.ftl']) {
    assert.match(read(page), /<#import "password-validation\.ftl" as validator>/, page)
    assert.match(read(page), /<@validator\.script field="[\w-]+"\/>/, page)
  }
  assert.match(template, /passwordPolicies/)
  assert.match(template, /identity-password-rules\.js/)
  for (const lang of ['tr', 'en']) {
    for (const [, key] of template.matchAll(/\$\{msg\("(\w+)"\)\}/g)) assert.ok(messages(lang)[key], `${lang}:${key}`)
  }
  const {mounted, input} = new LocalKeycloak().render({email: 'ayse@example.test'})
  assert.deepEqual(mounted.rules.map(rule => rule.name), ['length', 'maxLength', 'notEmail'])
  assert.deepEqual(mounted.rules.map(rule => rule.text), ['En az 12 karakter', 'En çok 64 karakter', 'E-posta adresinizden farklı olmalı'])
  assert.match(input.getAttribute('aria-describedby'), /at-password-rules-list-password-new/)
  assert.deepEqual(states(mounted), {length: null, maxLength: null, notEmail: null})
})

test('ID-76-A kurala uyan örnek parola ile işlem sonraki adıma geçer', async () => {
  const {app, keycloak, screens} = sandbox('deniz-kenari-2026')
  await app.register()
  assert.equal(screens.length, 1)
  assert.deepEqual(states(screens[0].mounted), {length: 'met', maxLength: 'met', notEmail: 'met'})
  assert.equal(screens[0].page.text().includes('Eksik'), false)
  const [user] = keycloak.users.values()
  assert.deepEqual(user.requiredActions, [])
  assert.equal(app.state.status, 'authenticated')
  assert.equal('password' in user, false)
  assert.equal(JSON.stringify(app.state).includes('deniz'), false)
})

test('ID-76-B kısa parola eksik koşulu açıkça gösterir', async () => {
  const {app, keycloak, screens} = sandbox('kisa-1')
  await app.register()
  // Yazarken eksik kural görünür.
  assert.deepEqual(states(screens[0].mounted), {length: 'missing', maxLength: 'met', notEmail: 'met'})
  // Keycloak parolayı reddeder. Alan hatası uzunluk kuralına eşlenir.
  const again = screens[1]
  assert.equal(again.page.getElementById('input-error-password').textContent, 'Parola en az 12 karakter olmalı.')
  assert.deepEqual(again.mounted.failed, ['length'])
  const item = again.mounted.list.children.find(node => node.getAttribute('data-at-rule') === 'length')
  assert.equal(item.getAttribute('data-at-state'), 'missing')
  assert.match(again.page.text(), /En az 12 karakter\s+Eksik/)
  const [user] = keycloak.users.values()
  assert.deepEqual(user.requiredActions, ['UPDATE_PASSWORD'])
  assert.equal(app.state.authenticated, false)
})

test('E-posta adresiyle aynı parola e-posta kuralına eşlenir', () => {
  const keycloak = new LocalKeycloak()
  const user = keycloak.register({email: 'uzun.adres.ornegi@example.test'})
  const {mounted, input} = keycloak.render(user, keycloak.updatePassword(user, user.email, user.email).error)
  assert.deepEqual(mounted.failed, ['notEmail'])
  input.type('UZUN.ADRES.ORNEGI@example.test')
  assert.deepEqual(states(mounted), {length: 'met', maxLength: 'met', notEmail: 'missing'})
  input.type('')
  assert.deepEqual(states(mounted), {length: null, maxLength: null, notEmail: null})
})
