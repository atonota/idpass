// Keyboard-only browser and isolated Keycloak test double that drive Idpass through the login screen.
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {TestEvent} from './id-62-dom.mjs'
import {issuer, loginMessages, origin, realm, returnTo} from './id-62-fixtures.mjs'
import {buildLoginDocument, computeTabSequence} from './id-62-login-screen.mjs'

class KeyboardOnlyBrowser {
  #keycloak
  document = null
  sessionCode = null
  lastSubmitSnapshot = null
  navigatedUrls = []
  #resolveAuthRedirect = null

  #openedPromise
  #resolveOpened

  constructor(keycloak) {
    this.#keycloak = keycloak
    this.#openedPromise = new Promise(resolve => {
      this.#resolveOpened = resolve
    })
  }

  waitUntilOpened() {
    return this.#openedPromise
  }

  openOidcLogin(loginUrl, onAuthenticated) {
    this.navigatedUrls.push(loginUrl)
    this.#resolveAuthRedirect = onAuthenticated
    const {sessionCode, screenOptions} = this.#keycloak.beginLogin(loginUrl)
    this.sessionCode = sessionCode
    this.#mount(screenOptions)
    this.#resolveOpened()
  }

  #mount(screenOptions) {
    this.document = buildLoginDocument(screenOptions)
    this.document.onNavigate = href => {
      this.navigatedUrls.push(href)
    }
    this.document.onFormSubmit = submission => {
      this.lastSubmitSnapshot = submission
      const reply = this.#keycloak.authenticate(this.sessionCode, submission.payload)
      if (reply.status === 'authenticated') {
        this.#resolveAuthRedirect?.(reply.tokens)
        return
      }
      this.#mount(reply.screenOptions)
    }
  }

  get activeId() {
    const active = this.document?.activeElement
    if (!active) return null
    if (active === this.document.body) return 'BODY'
    if (active === this.document.documentElement) return 'HTML'
    return active.id || active.tagName
  }

  pressTab({shift = false} = {}) {
    const target = this.document.activeElement ?? this.document.body
    const ev = new TestEvent('keydown', {
      bubbles: true,
      cancelable: true,
      key: 'Tab',
      shiftKey: shift,
      ctrlKey: false,
      metaKey: false,
    })
    if (!target.dispatchEvent(ev)) return this.activeId

    const order = computeTabSequence(this.document)
    assert.ok(order.length > 0, 'login screen must expose keyboard-focusable controls')
    const currentIndex = order.indexOf(this.document.activeElement)
    let nextIndex
    if (currentIndex === -1) {
      nextIndex = shift ? order.length - 1 : 0
    } else if (shift) {
      nextIndex = (currentIndex - 1 + order.length) % order.length
    } else {
      nextIndex = (currentIndex + 1) % order.length
    }
    order[nextIndex].focus()
    return this.activeId
  }

  typeText(text) {
    const active = this.document.activeElement
    assert.ok(
      active && active.tagName === 'INPUT' && !['checkbox', 'radio', 'hidden', 'submit', 'button'].includes(active.type),
      `cannot type text while focus is on ${this.activeId}`
    )
    for (const ch of String(text)) {
      const ev = new TestEvent('keydown', {bubbles: true, cancelable: true, key: ch})
      if (active.dispatchEvent(ev)) active.value += ch
    }
  }

  pressSpace() {
    const active = this.document.activeElement
    assert.ok(active && active !== this.document.body, 'Space requires a focused control, not document.body')
    const ev = new TestEvent('keydown', {bubbles: true, cancelable: true, key: ' '})
    if (!active.dispatchEvent(ev)) return
    if (active.tagName === 'BUTTON' || (active.tagName === 'INPUT' && ['checkbox', 'button', 'submit'].includes(active.type))) {
      active.click()
    }
  }

  pressEnter() {
    const active = this.document.activeElement
    assert.ok(active && active !== this.document.body, 'Enter requires a focused control, not document.body')
    const ev = new TestEvent('keydown', {bubbles: true, cancelable: true, key: 'Enter'})
    // For <input>, identity-form.js's own keydown handler must trigger form submission via requestSubmit.
    if (!active.dispatchEvent(ev)) return
    if (active.tagName === 'BUTTON' || active.tagName === 'A' || (active.tagName === 'INPUT' && ['button', 'submit'].includes(active.type))) {
      active.click()
    }
  }
}

// Isolated Keycloak 26.8 test double. Only the server checks passwords; secrets never enter logs.
class LocalKeycloak {
  label
  users = new Map()
  events = []
  postCount = 0
  #sessions = new Map()
  #seq = 0

  constructor(label) {
    this.label = label
  }

  registerVerifiedUser(email, password) {
    const normalized = email.trim().toLowerCase()
    const subject = `${this.label}-user-${++this.#seq}`
    this.users.set(normalized, {subject, email: normalized, password})
    return Object.freeze({issuer, subject, email: normalized})
  }

  beginLogin(urlString) {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/auth`)
    assert.equal(url.searchParams.get('client_id'), realm.clients[0].clientId)
    assert.equal(url.searchParams.get('redirect_uri'), returnTo)
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    const requested = url.searchParams.get('ui_locales')
    const locale = realm.supportedLocales.includes(requested) ? requested : realm.defaultLocale
    const sessionCode = `${this.label}-session-${++this.#seq}`
    this.#sessions.set(sessionCode, {locale, usernameHidden: false, attemptedUsername: ''})
    return {
      sessionCode,
      screenOptions: {locale, usernameValue: '', usernameHidden: false},
    }
  }

  setSecondStepPasswordOnly(sessionCode, email) {
    const session = this.#sessions.get(sessionCode)
    assert.ok(session)
    session.usernameHidden = true
    session.attemptedUsername = email
    return {
      locale: session.locale,
      usernameHidden: true,
      attemptedUsername: email,
    }
  }

  authenticate(sessionCode, payload) {
    const session = this.#sessions.get(sessionCode)
    assert.ok(session, 'active authentication session is required')
    this.postCount += 1

    const submittedEmail = session.usernameHidden ? session.attemptedUsername : String(payload.username ?? '')
    const normalized = submittedEmail.trim().toLowerCase()
    const submittedPassword = String(payload.password ?? '')
    const record = this.users.get(normalized)

    if (!record || record.password !== submittedPassword) {
      this.events.push(Object.freeze({type: 'LOGIN_ERROR', sessionCode}))
      return {
        status: 'error',
        screenOptions: {
          locale: session.locale,
          usernameValue: session.usernameHidden ? '' : submittedEmail,
          usernameHidden: session.usernameHidden,
          attemptedUsername: session.attemptedUsername,
          // Keycloak UsernamePasswordForm attaches invalidUserMessage to 'username'.
          fieldErrors: {username: loginMessages[session.locale].invalidUserMessage},
        },
      }
    }

    this.#sessions.delete(sessionCode)
    this.events.push(Object.freeze({type: 'LOGIN', subject: record.subject}))
    const exp = Math.floor(Date.now() / 1000) + 300
    return {
      status: 'authenticated',
      tokens: {
        token: `opaque-access-${record.subject}`,
        tokenParsed: {
          iss: issuer,
          sub: record.subject,
          azp: realm.clients[0].clientId,
          exp,
          email_verified: true,
        },
        idTokenParsed: {
          iss: issuer,
          sub: record.subject,
          aud: realm.clients[0].clientId,
          exp,
        },
      },
    }
  }

  adapter(browser) {
    const provider = {
      authServerUrl: origin,
      realm: realm.realm,
      clientId: realm.clients[0].clientId,
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, returnTo)
        return false
      },
      async login(options = {}) {
        const url = new URL(`${origin}/realms/${realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', realm.clients[0].clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('code_challenge_method', 'S256')
        url.searchParams.set('code_challenge', 'pkce-challenge')
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        await new Promise(resolve => {
          browser.openOidcLogin(url.href, tokens => {
            provider.authenticated = true
            provider.token = tokens.token
            provider.tokenParsed = tokens.tokenParsed
            provider.idTokenParsed = tokens.idTokenParsed
            resolve()
          })
        })
      },
      clearToken() {
        provider.authenticated = false
        provider.token = provider.tokenParsed = provider.idTokenParsed = undefined
      },
    }
    return provider
  }
}

// Isolated id-62 sandbox factory: each call owns a dedicated Keycloak instance, browser DOM, and Idpass client.
export function createId62Sandbox(label, settings = {}) {
  const keycloak = new LocalKeycloak(label)
  const browser = new KeyboardOnlyBrowser(keycloak)
  const adapter = keycloak.adapter(browser)
  const app = new Idpass(adapter, {returnTo, ...settings})
  return {label, keycloak, browser, adapter, app}
}
