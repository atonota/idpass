// Browser entry. The settings come from the page, never from the address bar.
import Keycloak from 'keycloak-js'
import {mountLinkPage, ACCOUNT_PATH} from './page.mjs'

const setting = name => document.querySelector(`meta[name="${name}"]`).content
mountLinkPage(Keycloak, {
  url: setting('idpass-url'),
  realm: setting('idpass-realm'),
  clientId: setting('idpass-app'),
  returnTo: location.origin + ACCOUNT_PATH,
})
