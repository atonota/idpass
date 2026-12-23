import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'

// ID-64: the register form stays usable on a narrow screen.
// Keycloak renders theme/login/register.ftl with theme.properties and identity.css. The test reads
// those files as the server loads them. A browser check of the same page is in the pull request notes.
const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const properties = path => Object.fromEntries(read(path).split('\n')
  .filter(line => line && !line.startsWith('#') && line.includes('='))
  .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1).trim()]))

const theme = properties('theme/login/theme.properties')
const page = read('theme/login/register.ftl')
const css = read('theme/login/resources/css/identity.css').replace(/\/\*[\s\S]*?\*\//g, '')

// Declarations of every rule whose selector list contains the selector, in file order.
function declarations(selector) {
  const result = {}
  for (const [, selectors, body] of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    if (!selectors.split(',').map(s => s.trim()).includes(selector)) continue
    for (const part of body.split(';')) {
      const at = part.indexOf(':')
      if (at > 0) result[part.slice(0, at).trim()] = part.slice(at + 1).trim()
    }
  }
  return result
}

// Fills ${properties.x} and ${msg("x")} the way Keycloak does for the parts this test needs.
const render = (text, messages) => text
  .replace(/\$\{properties\.(\w+)!?\}/g, (_, key) => theme[key] ?? '')
  .replace(/\$\{msg\("(\w+)"\)\}/g, (_, key) => messages[key] ?? key)

const formTag = page.match(/<form id="kc-register-form"[^>]*>/)[0]
// The submit block Keycloak uses when no invisible captcha is configured.
const submitBlock = [...page.matchAll(/<div id="kc-form-buttons"[\s\S]*?<\/div>/g)]
  .map(match => match[0]).find(block => !block.includes('recaptcha'))
const formClasses = render(formTag.match(/class="([^"]*)"/)[1], {}).split(/\s+/)

test('id-64.test.mjs#bir: ID-64-A 320 piksel genişlikte alanlar alt alta dizilir, eylemler ekrana sığar', () => {
  // Fields one under another, in a single column that may shrink below its content.
  assert.ok(formClasses.includes('at-register'), 'register form carries the narrow-screen layout class')
  const form = declarations('.at-html .at-register')
  assert.equal(form.display, 'grid')
  assert.equal(form['grid-template-columns'], 'minmax(0, 1fr)')
  assert.ok(form.gap, 'fields are separated by space')
  for (const child of ['.at-html .at-c-form > *', '.at-html .at-c-form__group > *']) {
    assert.equal(declarations(child)['min-inline-size'], '0', child)
    assert.equal(declarations(child)['max-inline-size'], '100%', child)
  }
  // The card has room at 320 px: page and card padding come from tokens and shrink on narrow screens.
  assert.match(css, /@media \(max-width: 30rem\)\s*\{\s*:root\s*\{[^}]*--at-card-padding-inline: var\(--at-space-md\)/)

  // Every action fits: the register button spans the card width, never more.
  const button = render(submitBlock, {doRegister: 'Hesap açın'})
  const classes = button.match(/class="([^"]*)"/g)[1].slice(7, -1).split(/\s+/)
  assert.ok(classes.includes('at-m-block'), 'register button takes the full card width')
  assert.equal(declarations('.at-html .at-c-button.at-m-block')['inline-size'], '100%')
  assert.equal(declarations('.at-html .at-c-button')['max-inline-size'], '100%')
  // The "back to sign-in" link keeps a full touch target.
  assert.equal(declarations('.at-html .at-register #kc-form-options a')['min-block-size'], 'var(--at-hit-target)')

  // Warnings sit under their field. Keycloak writes server errors into input-error-container-<name>,
  // after the input. identity-form.js writes empty-field warnings into the same container.
  const required = page.match(/atRequired = \[([^\]]*)\]/)[1].match(/"(\w+)"/g).map(name => name.slice(1, -1))
  assert.deepEqual(required, ['email', 'firstName', 'lastName'])
  assert.match(formTag, /data-at-required="\$\{atRequired\?join\(' '\)\}"/)
  for (const lang of ['tr', 'en']) {
    const messages = properties(`theme/login/messages/messages_${lang}.properties`)
    for (const name of required) {
      const key = formTag.match(new RegExp(`data-at-empty-${name}="\\$\\{msg\\("(\\w+)"\\)\\}"`))?.[1]
      assert.ok(key && messages[key], `${lang}: empty ${name} warning`)
    }
  }
  assert.ok(theme.scripts.split(/\s+/).includes('js/identity-form.js'), 'the theme loads the field warning script')
  const script = read('theme/login/resources/js/identity-form.js')
  assert.match(script, /getElementById\('input-error-container-' \+ name\)/)
  assert.doesNotMatch(page, /name="password"[^\n]*data-at|data-at-empty-password/, 'password checks stay on the server')
})

test('id-64.test.mjs#iki: ID-64-B yüzde iki yüz büyütmede kayıt düğmesi kesilmez', () => {
  // An <input type="submit"> never wraps its label, so a long label is cut off when the text grows.
  // A <button> wraps its label inside the card instead.
  assert.doesNotMatch(submitBlock, /<input[^>]*type="submit"/)
  const button = render(submitBlock, {doRegister: 'Hesap açın'})
  assert.match(button, /<button [^>]*type="submit"[^>]*id="at-register"[^>]*>Hesap açın<\/button>/)
  for (const lang of ['tr', 'en']) assert.ok(properties(`theme/login/messages/messages_${lang}.properties`).doRegister, lang)

  const base = declarations('.at-html .at-c-button')
  assert.equal(base['white-space'], 'normal', 'label may break onto a second line')
  assert.equal(base['min-block-size'], 'var(--at-hit-target)')
  assert.equal(base['font-size'], 'var(--at-font-body)', 'label scales with the user font size')
  const register = declarations('.at-html .at-register #kc-form-buttons .at-c-button')
  assert.equal(register['block-size'], 'auto', 'button grows with a wrapped label')
  assert.ok(register['padding-block'], 'wrapped label keeps space above and below')
  for (const selector of ['.at-html .at-c-button', '.at-html .at-c-button.at-m-block', '.at-html .at-register #kc-form-buttons .at-c-button']) {
    const rule = declarations(selector)
    assert.notEqual(rule['white-space'], 'nowrap', selector)
    assert.ok(!['hidden', 'clip'].includes(rule.overflow), selector)
    assert.ok(!/px/.test(rule.height ?? '') && !/px/.test(rule['block-size'] ?? ''), `${selector} has no fixed height`)
  }
  // The text size floor stays: zoom grows the text, the theme never shrinks it.
  assert.match(css, /--at-font-body: 1rem;/)
  assert.match(css, /--at-font-min: 0\.875rem;/)
})
