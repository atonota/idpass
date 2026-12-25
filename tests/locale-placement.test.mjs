import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'

// On iPhone Safari the browser bar sits over the bottom of the page.
// A language link at the bottom of the card landed in that band and a tap did not open it.
// The language choice therefore opens the card, above the brand and the page title.

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')

test('the language choice is the first block of the login card', () => {
  const template = read('theme/login/template.ftl')
  const mainStart = template.indexOf('<main class="${properties.kcLoginMain!}">')
  const locale = template.indexOf('<nav class="at-locale"')
  const brand = template.indexOf('id="at-header-wrapper"')
  const footer = template.indexOf('<@loginFooter.content/>')
  const mainEnd = template.indexOf('</main>')

  assert.ok(mainStart > -1 && locale > -1 && brand > -1 && footer > -1 && mainEnd > -1)
  assert.equal(template.indexOf('<nav class="at-locale"', locale + 1), -1, 'one language choice only')
  assert.ok(mainStart < locale, 'the language choice stays inside the main region')
  assert.ok(locale < brand, 'the language choice comes before the brand')
  assert.ok(locale < footer && footer < mainEnd, 'nothing interactive follows the footer in its old place')
})

test('the language choice keeps space below it and not above it', () => {
  const css = read('theme/login/resources/css/identity.css')
  const rule = css.match(/\.at-html \.at-c-login__main > \.at-locale \{([^}]*)\}/)?.[1]
  assert.ok(rule, 'the language block has its own spacing rule')
  assert.match(rule, /padding:\s*0 0 var\(--at-space-lg\);/)
})
