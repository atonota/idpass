import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import vm from 'node:vm'

const read = path => readFileSync(new URL('../theme/login/' + path, import.meta.url), 'utf8')

function element(attrs = {}) {
  return {
    getAttribute: key => attrs[key] ?? null,
    setAttribute: (key, value) => { attrs[key] = value },
    hasAttribute: key => Object.hasOwn(attrs, key),
    removeAttribute: key => { delete attrs[key] },
    children: [],
    appendChild(child) { this.children.push(child) },
    get firstChild() { return this.children[0] },
    get lastChild() { return this.children.at(-1) },
    set textContent(value) { this.children = []; this.text = value },
    get textContent() { return (this.text ?? '') + this.children.map(child => child.textContent).join('') },
  }
}

function registration() {
  const template = read('register.ftl')
  const names = JSON.parse(template.match(/atRequired = (\[.*\])/)[1])
  const form = Object.assign(element({
    'data-at-required': names.join(' '),
    'data-at-empty-email': read('messages/messages_tr.properties').match(/^missingEmailMessage=(.+)$/m)[1],
  }), {tagName: 'FORM', id: template.match(/<form id="([^"]+)"/)[1]})
  const listeners = {}
  const nodes = {}
  const document = {
    readyState: 'complete',
    querySelector: () => null,
    querySelectorAll: selector => selector === 'form[data-at-required]' ? [form] : [],
    getElementById: id => nodes[id] ?? null,
    createElement: () => element(),
    addEventListener: (type, listener) => { listeners[type] = listener },
  }
  for (const name of names) {
    nodes[name] = Object.assign(element({name, 'aria-describedby': 'help'}), {
      name, form, value: '', type: 'text', tagName: 'INPUT', nodeType: 1,
      focus() { document.activeElement = this },
    })
    nodes['input-error-container-' + name] = element()
  }
  form.querySelector = selector => nodes[selector.match(/name="([^"]+)"/)[1]]
  form.querySelectorAll = () => []
  vm.runInNewContext(read('resources/js/identity-form.js'), {document, setTimeout: fn => fn()})
  const submit = () => {
    const event = {target: form, preventDefault() { this.defaultPrevented = true }, stopImmediatePropagation() {}}
    listeners.submit(event)
    return !event.defaultPrevented
  }
  const edit = (target, value) => {
    target.value = value
    listeners.input?.({target})
  }
  return {document, submit, edit, ...nodes}
}

test('ID-P241 boşluk girilirse uyarı kalır ve form gönderilmez', () => {
  const page = registration()
  assert.equal(page.submit(), false)
  page.edit(page.email, '  ')
  assert.equal(page.document.activeElement, page.email)
  assert.equal(page.email.getAttribute('aria-invalid'), 'true')
  assert.equal(page.email.getAttribute('aria-describedby'), 'help input-error-email')
  assert.equal(page['input-error-container-email'].textContent, 'E-posta adresinizi yazın.')
  assert.equal(page.submit(), false)
})

test('ID-P241 aynı alana eklenen başka bir hata silinmez', () => {
  const page = registration()
  assert.equal(page.submit(), false)
  const container = page['input-error-container-email']
  container.appendChild({textContent: 'Adres geçersiz.'})
  page.edit(page.email, 'deneme')
  assert.match(container.textContent, /Adres geçersiz\./)
  assert.equal(page.email.getAttribute('aria-invalid'), 'true')
})

test('ID-P241 düzeltme odağı korur ve yalnız ilgili boş alan uyarısını kaldırır', () => {
  const page = registration()
  assert.equal(page.submit(), false)
  page.edit(page.email, 'deneme@example.test')
  assert.equal(page.email.getAttribute('aria-invalid'), null)
  assert.equal(page.email.getAttribute('aria-describedby'), 'help')
  assert.equal(page['input-error-container-email'].textContent, '')
  assert.equal(page.document.activeElement, page.email)
  assert.equal(page.firstName.getAttribute('aria-invalid'), 'true')
  assert.equal(page.submit(), false)
  assert.equal(page.document.activeElement, page.firstName)
  page.edit(page.firstName, 'Deneme')
  page.edit(page.lastName, 'Test')
  assert.equal(page.submit(), true)
})
