import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync, sign} from 'node:crypto'
import {PlanVerifier, brandingFor, mountBrandedLogin, BRAND_TEXT} from '../cloud/badge.mjs'

const ISSUER = 'https://cloud.idpass.example'
const NOW = 1_800_000_000_000
const {publicKey, privateKey} = generateKeyPairSync('ed25519')
const other = generateKeyPairSync('ed25519')

function planToken(payload, key = privateKey) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return body + '.' + sign(null, Buffer.from(body), key).toString('base64url')
}

const freePlan = {iss: ISSUER, tenant: 'portal', plan: 'free', features: [], exp: NOW / 1000 + 600}
const paidPlan = {iss: ISSUER, tenant: 'portal', plan: 'business', features: ['remove-branding'], exp: NOW / 1000 + 600}

// A small stand-in for the page document. It keeps element order and attributes like the DOM.
function createLoginButton(auth, {document}) {
  const element = document.createElement('button')
  element.setAttribute('type', 'button')
  element.addEventListener('click', () => auth.login())
  return {element}
}

function fakeDocument() {
  const make = tag => {
    const attributes = new Map()
    const listeners = new Map()
    return {
      tagName: tag.toUpperCase(), children: [], textContent: '',
      setAttribute(name, value) { attributes.set(name, String(value)) },
      getAttribute(name) { return attributes.has(name) ? attributes.get(name) : null },
      hasAttribute(name) { return attributes.has(name) },
      removeAttribute(name) { attributes.delete(name) },
      appendChild(child) { this.children.push(child); return child },
      addEventListener(type, fn) { listeners.set(type, fn) },
      removeEventListener(type) { listeners.delete(type) },
      dispatch(type) { listeners.get(type)?.({preventDefault() {}}) },
    }
  }
  return {createElement: make}
}

const verifier = new PlanVerifier({publicKey, issuer: ISSUER, now: () => NOW})

test('ID-165-A ücretsiz Portal girişinde marka görünür ve klavye ile giriş yapılabilir', async () => {
  const decision = await brandingFor({verifier, planToken: planToken(freePlan), tenant: 'portal'})
  assert.equal(decision.showBrand, true)
  assert.equal(decision.plan, 'free')

  let logins = 0
  const auth = {login: async () => { logins += 1 }}
  const view = mountBrandedLogin({createLoginButton, document: fakeDocument(), auth, decision})
  // The sign-in button comes first in the tab order. The badge is plain text after it.
  assert.equal(view.element.children[0], view.button.element)
  assert.equal(view.element.children[1], view.badge)
  assert.equal(view.button.element.tagName, 'BUTTON')
  assert.equal(view.button.element.getAttribute('type'), 'button')
  assert.equal(view.badge.textContent, BRAND_TEXT)
  assert.equal(BRAND_TEXT, 'Secured by idpass')
  // The badge is not a link, not focusable and loads nothing, so it cannot trap focus or track anyone.
  assert.equal(view.badge.tagName, 'P')
  assert.equal(view.badge.hasAttribute('tabindex'), false)
  assert.equal(view.badge.hasAttribute('href'), false)
  assert.equal(view.badge.hasAttribute('src'), false)
  assert.equal(view.badge.children.length, 0)

  // Enter and Space on a native button fire click. The click starts the sign-in.
  view.button.element.dispatch('click')
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(logins, 1)
})

test('ID-165-B istemci tek başına marka gizleme istediğinde doğrulanmış izin olmadan marka kaybolmaz', async () => {
  const cases = [
    planToken(freePlan),
    // The client edits the plan, but the signature no longer matches.
    planToken(freePlan).replace(/^[^.]+/, Buffer.from(JSON.stringify(paidPlan)).toString('base64url')),
    planToken(paidPlan, other.privateKey),
    planToken({...paidPlan, exp: NOW / 1000 - 1}),
    planToken({...paidPlan, tenant: 'someone-else'}),
    planToken({...paidPlan, iss: 'https://evil.example'}),
    undefined, '', 'garbage', 'a.b.c',
  ]
  for (const token of cases) {
    const decision = await brandingFor({verifier, planToken: token, tenant: 'portal', request: {hideBrand: true, plan: 'business'}})
    assert.equal(decision.showBrand, true)
  }

  // Only the signed server answer can hide the brand.
  const paid = await brandingFor({verifier, planToken: planToken(paidPlan), tenant: 'portal', request: {hideBrand: true}})
  assert.equal(paid.showBrand, false)
  const view = mountBrandedLogin({createLoginButton, document: fakeDocument(), auth: {login: async () => {}}, decision: paid})
  assert.equal(view.badge, null)
  assert.equal(view.element.children.length, 1)
})

test('ID-165 elde yazılmış karar nesnesi markayı gizleyemez', () => {
  assert.throws(() => mountBrandedLogin({createLoginButton, document: fakeDocument(), auth: {login: async () => {}}, decision: {showBrand: false}}),
    /Geçersiz marka kararı/)
  assert.throws(() => new PlanVerifier({publicKey: 'not a key', issuer: ISSUER}), /Geçersiz plan anahtarı/)
})

test('ID-165 tarayıcı sabit açık anahtarla imzalı planı kendi doğrular', async () => {
  const key = publicKey.export({format: 'jwk'})
  const verifier = new PlanVerifier({publicKey: key, issuer: ISSUER, now: () => NOW})
  const options = {verifier, tenant: 'portal', planToken: planToken(paidPlan)}
  const decision = await brandingFor(options)
  assert.equal(decision.showBrand, false)
  assert.throws(() => mountBrandedLogin({decision: structuredClone(decision)}), /Geçersiz marka kararı/)
  assert.equal((await brandingFor({...options, planToken: planToken({...paidPlan, plan: 'free'})})).showBrand, true)
  assert.equal((await brandingFor({...options, planToken: planToken({...paidPlan, features: []})})).showBrand, true)
  assert.throws(() => new PlanVerifier({publicKey: privateKey.export({format: 'jwk'}), issuer: ISSUER}), /Geçersiz plan anahtarı/)
})
