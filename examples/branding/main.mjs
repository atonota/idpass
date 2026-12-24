// Browser entry. The sign-in starts only after a press, so keycloak-js loads only then.
import {mountBrandingPage} from './page.mjs'

mountBrandingPage({
  startLogin: async clientId => {
    const {login} = await import('@atonota/idpass/sdk/bootstrap')
    return login(clientId)
  },
})
