// The "idpass ile oturum aç" button. It starts the sign-in of an existing Idpass instance.
// The button never asks for a password. Keycloak shows its own sign-in page.
// A native <button> is used, so Enter and Space start the sign-in the same way a click does.

export const LOGIN_BUTTON_LABEL = 'idpass ile oturum aç'

// auth is an Idpass instance from headless.mjs, or anything with the same login() method.
// document is the page document. Tests may give a small stand-in with the same methods.
// onError(error) receives a failed sign-in. The button can be used again after it.
export function createLoginButton(auth, {document = globalThis.document, onError} = {}) {
  if (!auth || typeof auth.login !== 'function') throw new TypeError('Geçersiz kimlik istemcisi')
  if (!document || typeof document.createElement !== 'function') throw new TypeError('Geçersiz belge')
  if (onError !== undefined && typeof onError !== 'function') throw new TypeError('Geçersiz hata işleyici')

  const button = document.createElement('button')
  // type=button keeps a surrounding form from being sent.
  button.setAttribute('type', 'button')
  button.textContent = LOGIN_BUTTON_LABEL
  button.setAttribute('aria-label', LOGIN_BUTTON_LABEL)

  let pending = false
  let destroyed = false

  // aria-disabled keeps the button focusable while it waits. A disabled button would drop the keyboard focus.
  const setBusy = busy => {
    pending = busy
    if (busy) {
      button.setAttribute('aria-busy', 'true')
      button.setAttribute('aria-disabled', 'true')
    } else {
      button.removeAttribute('aria-busy')
      button.removeAttribute('aria-disabled')
    }
  }

  const start = () => {
    if (pending || destroyed) return undefined
    setBusy(true)
    let result
    try {
      // No argument is passed. Nothing from the page reaches the sign-in options.
      result = Promise.resolve(auth.login())
    } catch (error) {
      result = Promise.reject(error)
    }
    return result.then(
      state => { if (!destroyed) setBusy(false); return state },
      error => {
        if (!destroyed) setBusy(false)
        if (onError) {
          try { onError(error) } catch { /* a broken handler must not keep the button busy */ }
        }
        return undefined
      },
    )
  }

  const onClick = event => {
    event?.preventDefault?.()
    start()
  }
  button.addEventListener('click', onClick)

  return Object.freeze({
    element: button,
    get pending() { return pending },
    // Same as a click. Returns undefined while a sign-in is already waiting.
    start,
    destroy() {
      destroyed = true
      button.removeEventListener('click', onClick)
    },
  })
}
