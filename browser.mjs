import {RedirectUnavailable} from './headless.mjs'

// Browser-only redirect provider. Import it only where a window exists.
export class BrowserNavigator {
  #location

  constructor(location = globalThis.location) {
    if (typeof location?.assign !== 'function') throw new RedirectUnavailable()
    this.#location = location
  }

  // Pass as Idpass's `navigate` option. Only Keycloak addresses reach it.
  navigate = url => { this.#location.assign(url) }
}
